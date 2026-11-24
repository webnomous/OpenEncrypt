import CryptoKit
import Darwin
import Foundation
import Synchronization

public struct EncryptOptions: Sendable {
    /// Give the encrypted file a random name; the real name is stored inside, encrypted.
    public var hideFileName: Bool
    /// Delete the original after the encrypted copy has been fully decrypted and compared.
    public var deleteOriginal: Bool
    public var kdf: KDFParameters

    public init(hideFileName: Bool = true, deleteOriginal: Bool = false, kdf: KDFParameters = .standard) {
        self.hideFileName = hideFileName
        self.deleteOriginal = deleteOriginal
        self.kdf = kdf
    }
}

public struct EncryptResult: Sendable {
    public let output: URL
    public let originalDeleted: Bool
    /// Why the original was kept although deleting it was requested.
    public let originalKeptReason: String?
}

public enum CryptoProgress: Sendable, Equatable {
    case derivingKey
    case processing(Double)
    case verifying(Double)
}

public final class CancellationToken: Sendable {
    private let flag = Atomic<Bool>(false)
    public init() {}
    public func cancel() { flag.store(true, ordering: .relaxed) }
    public var isCancelled: Bool { flag.load(ordering: .relaxed) }
}

public enum FileCrypter {
    public typealias ProgressHandler = @Sendable (CryptoProgress) -> Void

    /// True when the file is a regular file that starts with the OpenEncrypt magic bytes.
    /// Never blocks on pipes or devices.
    public static func isEncrypted(_ url: URL) -> Bool {
        var info = stat()
        guard stat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              let file = try? FileHandleFD(readingFrom: url.path),
              let prefix = try? file.read(upTo: Header.magic.count) else { return false }
        return [UInt8](prefix) == Header.magic
    }

    // MARK: Encrypt

    /// Encrypts a file, or a folder or package with everything inside it, into a new `.oenc`
    /// file in the selected output directory, or beside the input by default.
    public static func encrypt(
        _ input: URL,
        password: SecureBytes,
        options: EncryptOptions = EncryptOptions(),
        outputDirectory selectedDirectory: URL? = nil,
        progress: ProgressHandler = { _ in },
        cancel: CancellationToken = CancellationToken()
    ) throws -> EncryptResult {
        let source = input.resolvingSymlinksInPath()
        let outputDirectory = selectedDirectory ?? input.deletingLastPathComponent()
        var info = stat()
        guard stat(source.path, &info) == 0 else { throw OpenEncryptError.unreadable(String(cString: strerror(errno))) }
        if info.st_mode & S_IFMT == S_IFDIR {
            // A partial output inside its source would itself be enumerated by the archive.
            if selectedDirectory != nil {
                var ancestor = outputDirectory.resolvingSymlinksInPath().standardizedFileURL
                while true {
                    var parentInfo = stat()
                    if stat(ancestor.path, &parentInfo) == 0,
                       parentInfo.st_dev == info.st_dev, parentInfo.st_ino == info.st_ino {
                        throw OpenEncryptError.unsupportedItem("choose a destination outside the folder being encrypted")
                    }
                    let parent = ancestor.deletingLastPathComponent()
                    guard parent.path != ancestor.path, !parent.path.isEmpty else { break }
                    ancestor = parent
                }
            }
            return try encryptFolder(source, name: input.lastPathComponent, password: password,
                                     outputDirectory: outputDirectory, options: options,
                                     progress: progress, cancel: cancel)
        }

        var linkInfo = stat()
        let droppedSymlink = lstat(input.path, &linkInfo) == 0 && linkInfo.st_mode & S_IFMT == S_IFLNK
        let reader = try openRegularFile(source)
        defer { reader.close() }
        let before = try reader.status()
        let sealed = try seal(
            reader.read(upTo:), kind: .file, name: input.lastPathComponent, totalSize: UInt64(before.st_size),
            hashing: options.deleteOriginal, password: password, options: options,
            outputDirectory: outputDirectory, progress: progress, cancel: cancel
        )
        let after = try reader.status()
        reader.close()
        let output = sealed.output

        guard options.deleteOriginal, let expected = sealed.digest else {
            return EncryptResult(output: output, originalDeleted: false, originalKeptReason: nil)
        }
        func kept(_ reason: String) -> EncryptResult {
            EncryptResult(output: output, originalDeleted: false, originalKeptReason: reason)
        }
        if droppedSymlink { return kept("it's a symbolic link") }
        let unchanged = before.st_size == after.st_size
            && before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec
            && before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec
            && UInt64(after.st_size) == sealed.processed
        guard unchanged else { return kept("it changed while being encrypted") }

        // Make sure the encrypted copy is on stable storage, then prove it decrypts to exactly what was read.
        syncDirectory(outputDirectory)
        let actual: [UInt8]
        do {
            actual = try verify(output, cipher: sealed.cipher, header: sealed.header, progress: progress, cancel: cancel)
        } catch OpenEncryptError.cancelled {
            return kept("verification was cancelled")
        } catch {
            unlink(output.path)
            throw OpenEncryptError.verificationFailed
        }
        guard actual == expected else {
            unlink(output.path)
            throw OpenEncryptError.verificationFailed
        }
        if let reason = removeOriginal(input, matching: before) { return kept(reason) }
        return EncryptResult(output: output, originalDeleted: true, originalKeptReason: nil)
    }

    /// Streams the folder's archive straight into the encrypted file; no plaintext archive
    /// is ever written. Folders are never deleted afterwards, even when asked.
    private static func encryptFolder(
        _ source: URL, name: String, password: SecureBytes, outputDirectory: URL, options: EncryptOptions,
        progress: ProgressHandler, cancel: CancellationToken
    ) throws -> EncryptResult {
        let fd = open(source.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw OpenEncryptError.unreadable(String(cString: strerror(errno))) }
        let root = FileHandleFD(adopting: fd)
        defer { root.close() }

        // A first pass reads no content: it rejects what can't be archived before the slow key
        // derivation, and sizes the progress bar.
        let totalSize = try FolderArchive.archiveLength(root: root.fd, isCancelled: { cancel.isCancelled })
        let stream = try FolderArchiveStream(root: root.fd)
        defer { stream.close() }
        let sealed = try seal(
            stream.read(upTo:), kind: .folder, name: name, totalSize: totalSize, hashing: false,
            password: password, options: options, outputDirectory: outputDirectory,
            progress: progress, cancel: cancel
        )
        return EncryptResult(output: sealed.output, originalDeleted: false,
                             originalKeptReason: options.deleteOriginal ? "folders are never deleted" : nil)
    }

    private struct Sealed {
        let output: URL
        let cipher: ChunkCipher
        let header: Header
        let processed: UInt64
        let digest: [UInt8]?
    }

    /// Derives a key, seals the metadata and every chunk `read` returns into a hidden
    /// temporary file, then gives it its final name without replacing anything.
    private static func seal(
        _ read: (Int) throws -> Data, kind: ContainerLayout.ContentKind, name: String, totalSize: UInt64,
        hashing: Bool, password: SecureBytes, options: EncryptOptions, outputDirectory: URL,
        progress: ProgressHandler, cancel: CancellationToken
    ) throws -> Sealed {
        let chunkSize = Int(Header.defaultChunkSize)
        let header = Header.random(kdf: options.kdf)
        progress(.derivingKey)
        let cipher = try ChunkCipher(password: password, header: header, isCancelled: { cancel.isCancelled })

        let temp = outputDirectory.appendingPathComponent(".oenc-\(UUID().uuidString).partial")
        let writer = try FileHandleFD(creatingExclusively: temp.path)
        var committed = false
        defer {
            writer.close()
            if !committed { unlink(temp.path) }
        }

        try writer.write(header.encoded())
        var metadata = try ContainerLayout.metadataBlock(kind: kind, name: name)
        try writer.write(cipher.seal(metadata, index: 0, final: false))
        metadata.wipe()

        var digest: SHA256? = hashing ? SHA256() : nil
        var processed: UInt64 = 0
        var index: UInt64 = 1
        var current = Data(), next = Data()
        defer {
            current.wipe()
            next.wipe()
        }
        current = try read(chunkSize)
        while true {
            if cancel.isCancelled { throw OpenEncryptError.cancelled }
            next = current.count == chunkSize ? try read(chunkSize) : Data()
            let isFinal = next.isEmpty
            digest?.update(data: current)
            try writer.write(cipher.seal(current, index: index, final: isFinal))
            processed += UInt64(current.count)
            current.wipe()
            progress(.processing(totalSize == 0 ? 1 : min(1, Double(processed) / Double(totalSize))))
            if isFinal { break }
            swap(&current, &next)
            index += 1
        }

        FileHygiene.removeExtendedAttributes(fd: writer.fd)
        try writer.sync(full: options.deleteOriginal)
        writer.close()
        try FileHygiene.neutralizeDates(temp)

        let preferredName = options.hideFileName || name.utf8.count > 250
            ? FileHygiene.randomFileName()
            : name + ".oenc"
        let output = try moveIntoPlace(temp, directory: outputDirectory, name: preferredName) { attempt in
            options.hideFileName ? FileHygiene.randomFileName()
                : FileHygiene.numberedVariant(of: name, number: attempt) + ".oenc"
        }
        committed = true
        return Sealed(output: output, cipher: cipher, header: header, processed: processed,
                      digest: digest.map { Array($0.finalize()) })
    }

    // MARK: Decrypt

    /// Restores the file or folder inside an `.oenc` file, next to it (or in `outputDirectory`).
    /// Nothing appears under the final name until every chunk has been authenticated.
    public static func decrypt(
        _ input: URL,
        password: SecureBytes,
        outputDirectory: URL? = nil,
        progress: ProgressHandler = { _ in },
        cancel: CancellationToken = CancellationToken()
    ) throws -> URL {
        let reader = try openRegularFile(input.resolvingSymlinksInPath())
        defer { reader.close() }
        let fileSize = UInt64(try reader.status().st_size)
        // A downloaded .oenc is quarantined; its contents must stay subject to Gatekeeper too.
        let quarantine = FileHygiene.attributeValue(path: input.path, name: FileHygiene.quarantineAttribute)
        let header = try Header.parse([UInt8](try reader.read(upTo: Header.size)))
        let layout = try ContainerLayout.contentLayout(fileSize: fileSize, chunkSize: header.chunkSize)

        progress(.derivingKey)
        let cipher = try ChunkCipher(password: password, header: header, isCancelled: { cancel.isCancelled })

        // Authenticate the metadata before creating any output, so a wrong password leaves nothing behind.
        var block = try cipher.open(reader.read(exactly: ContainerLayout.sealedMetadataSize), index: 0, final: false)
        let metadata = try ContainerLayout.parseMetadata(block)
        block.wipe()
        let name = FileHygiene.sanitizedFileName(metadata.name)

        let directory = outputDirectory ?? input.deletingLastPathComponent()
        let temp = directory.appendingPathComponent(".oenc-\(UUID().uuidString).partial")
        func eachChunk(_ body: (Data) throws -> Void) throws {
            try forEachContentChunk(reader, layout: layout, chunkSize: header.chunkSize, cipher: cipher,
                                    cancel: cancel, report: { progress(.processing($0)) }, body)
        }
        func place() throws -> URL {
            try moveIntoPlace(temp, directory: directory, name: name) { attempt in
                FileHygiene.numberedVariant(of: name, number: attempt)
            }
        }

        switch metadata.kind {
        case .file:
            let writer = try FileHandleFD(creatingExclusively: temp.path)
            var committed = false
            defer {
                writer.close()
                if !committed { unlink(temp.path) }
            }
            try eachChunk { try writer.write($0) }
            FileHygiene.removeExtendedAttributes(fd: writer.fd)
            if let quarantine {
                FileHygiene.setAttribute(fd: writer.fd, name: FileHygiene.quarantineAttribute, value: quarantine)
            }
            try writer.sync()
            writer.close()
            let output = try place()
            committed = true
            return output

        case .folder:
            // Extracted into a hidden private folder; on any error or cancellation it is
            // removed with everything in it.
            guard mkdir(temp.path, 0o700) == 0 else {
                throw OpenEncryptError.writeFailed(String(cString: strerror(errno)))
            }
            do {
                let extractor = try FolderExtractor(root: temp, quarantine: quarantine)
                defer { extractor.close() }
                try eachChunk { try extractor.consume($0) }
                try extractor.finish()
                extractor.close()
                return try place()
            } catch {
                guard removeTemporaryFolder(temp) else {
                    throw OpenEncryptError.writeFailed(
                        "the hidden folder “\(temp.lastPathComponent)” next to it couldn't be fully removed; delete it")
                }
                throw error
            }
        }
    }

    // MARK: Helpers

    /// Deletes the original only if the name still refers to the very file that was read:
    /// same device and inode, regular file, same size and modification time. An editor or
    /// sync client that saved a new version in the meantime keeps its version.
    private static func removeOriginal(_ url: URL, matching read: stat) -> String? {
        let parent = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parent >= 0 else { return "its folder couldn't be opened" }
        defer { close(parent) }
        let name = url.lastPathComponent
        var current = stat()
        guard fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) == 0 else { return "it was moved or renamed" }
        guard current.st_mode & S_IFMT == S_IFREG,
              current.st_dev == read.st_dev, current.st_ino == read.st_ino,
              current.st_size == read.st_size,
              current.st_mtimespec.tv_sec == read.st_mtimespec.tv_sec,
              current.st_mtimespec.tv_nsec == read.st_mtimespec.tv_nsec
        else { return "it changed while being encrypted" }
        guard unlinkat(parent, name, 0) == 0 else {
            return "it couldn't be deleted (\(String(cString: strerror(errno))))"
        }
        return nil
    }

    private static func syncDirectory(_ url: URL) {
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { return }
        if fcntl(fd, F_FULLFSYNC) != 0 { fsync(fd) }
        close(fd)
    }

    private static func openRegularFile(_ url: URL) throws -> FileHandleFD {
        var info = stat()
        guard stat(url.path, &info) == 0 else { throw OpenEncryptError.unreadable(String(cString: strerror(errno))) }
        guard info.st_mode & S_IFMT == S_IFREG else { throw OpenEncryptError.unreadable("not a regular file") }
        return try FileHandleFD(readingFrom: url.path)
    }

    /// Opens content chunks 1...N in order and hands each authenticated plaintext to `body`,
    /// then wipes it.
    private static func forEachContentChunk(
        _ reader: FileHandleFD, layout: ContainerLayout.Content, chunkSize: UInt32, cipher: ChunkCipher,
        cancel: CancellationToken, report: (Double) -> Void, _ body: (Data) throws -> Void
    ) throws {
        let sealedChunk = Int(chunkSize) + ChunkCipher.overhead
        for index in 1...layout.chunks {
            if cancel.isCancelled { throw OpenEncryptError.cancelled }
            let isFinal = index == layout.chunks
            let sealed = try reader.read(exactly: isFinal ? layout.lastSealedLength : sealedChunk)
            var plaintext = try cipher.open(sealed, index: index, final: isFinal)
            defer { plaintext.wipe() }
            try body(plaintext)
            report(Double(index) / Double(layout.chunks))
        }
    }

    /// Decrypts `url` without writing anything and returns the SHA-256 of the plaintext.
    private static func verify(
        _ url: URL, cipher: ChunkCipher, header: Header,
        progress: ProgressHandler, cancel: CancellationToken
    ) throws -> [UInt8] {
        let reader = try FileHandleFD(readingFrom: url.path)
        defer { reader.close() }
        let fileSize = UInt64(try reader.status().st_size)
        guard try Header.parse([UInt8](reader.read(exactly: Header.size))) == header else {
            throw OpenEncryptError.verificationFailed
        }
        let layout = try ContainerLayout.contentLayout(fileSize: fileSize, chunkSize: header.chunkSize)
        var metadata = try cipher.open(reader.read(exactly: ContainerLayout.sealedMetadataSize), index: 0, final: false)
        metadata.wipe()

        var digest = SHA256()
        try forEachContentChunk(reader, layout: layout, chunkSize: header.chunkSize, cipher: cipher,
                                cancel: cancel, report: { progress(.verifying($0)) }) { digest.update(data: $0) }
        return Array(digest.finalize())
    }
}
