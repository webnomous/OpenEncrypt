import Foundation
import Testing
@testable import OpenEncryptCore

@Suite(.serialized)
struct FileCrypterTests {
    static let C = Int(Header.defaultChunkSize)
    static let fast = KDFParameters(memoryKiB: 64, iterations: 1, lanes: 1)
    static func options(hide: Bool = true, delete: Bool = false) -> EncryptOptions {
        EncryptOptions(hideFileName: hide, deleteOriginal: delete, kdf: fast)
    }
    static let password = SecureBytes("a long test passphrase")

    let dir: URL
    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("oe-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    func makeFile(_ name: String = "sample.bin", size: Int) throws -> URL {
        let url = dir.appendingPathComponent(name)
        try Data(patternBytes(size)).write(to: url)
        return url
    }

    func subdir(_ name: String) throws -> URL {
        let url = dir.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    @Test func selectedDestinationKeepsReadOnlyInputsInPlace() throws {
        let inputFolder = try subdir("read-only")
        let original = inputFolder.appendingPathComponent("sample.txt")
        let bytes = Data("Selected destination fixture".utf8)
        try bytes.write(to: original)
        #expect(chmod(original.path, 0o444) == 0)
        #expect(chmod(inputFolder.path, 0o555) == 0)
        defer { _ = chmod(inputFolder.path, 0o755) }
        let encryptedFolder = try subdir("encrypted")
        let restoredFolder = try subdir("restored")
        let encrypted = try FileCrypter.encrypt(original, password: Self.password, options: Self.options(),
                                                outputDirectory: encryptedFolder).output
        #expect(encrypted.deletingLastPathComponent().path == encryptedFolder.path)
        let restored = try FileCrypter.decrypt(encrypted, password: Self.password, outputDirectory: restoredFolder)
        #expect(try Data(contentsOf: restored) == bytes)
        #expect(try contents(inputFolder) == ["sample.txt"])
        let sealedFolder = try FileCrypter.encrypt(inputFolder, password: Self.password,
                                                   options: Self.options(), outputDirectory: encryptedFolder).output
        let restoredTree = try FileCrypter.decrypt(sealedFolder, password: Self.password, outputDirectory: restoredFolder)
        #expect(try Data(contentsOf: restoredTree.appendingPathComponent("sample.txt")) == bytes)
        #expect(try contents(inputFolder) == ["sample.txt"])
        for destination in [inputFolder, try subdir("nested-link")] {
            if destination != inputFolder {
                try FileManager.default.removeItem(at: destination)
                try FileManager.default.createSymbolicLink(at: destination, withDestinationURL: inputFolder)
            }
            #expect(throws: OpenEncryptError.self) {
                try FileCrypter.encrypt(inputFolder, password: Self.password, options: Self.options(),
                                        outputDirectory: destination)
            }
        }
    }

    func extendedAttributeNames(_ url: URL) -> [String] {
        let size = listxattr(url.path, nil, 0, 0)
        guard size > 0 else { return [] }
        var buffer = [CChar](repeating: 0, count: size)
        listxattr(url.path, &buffer, size, 0)
        return buffer.split(separator: 0).map { String(decoding: $0.map { UInt8(bitPattern: $0) }, as: UTF8.self) }
    }

    func contents(_ url: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: url.path).sorted()
    }

    @Test(arguments: [0, 1, C - 1, C, C + 1, 3 * C + 7])
    func roundTripsEverySize(_ size: Int) throws {
        let input = try makeFile(size: size)
        let result = try FileCrypter.encrypt(input, password: Self.password, options: Self.options())
        #expect(result.output.lastPathComponent.wholeMatch(of: /[a-z2-9]{20}\.oenc/) != nil)
        #expect(try Data(contentsOf: result.output).count ==
                Int(ContainerLayout.encryptedSize(plaintextSize: UInt64(size), chunkSize: Header.defaultChunkSize)))

        let out = try subdir("out")
        let decrypted = try FileCrypter.decrypt(result.output, password: Self.password, outputDirectory: out)
        #expect(decrypted.lastPathComponent == "sample.bin")
        #expect(try Data(contentsOf: decrypted) == Data(patternBytes(size)))
    }

    @Test func keepsReadableNameWhenNotHiding() throws {
        let input = try makeFile(size: 10)
        let result = try FileCrypter.encrypt(input, password: Self.password, options: Self.options(hide: false))
        #expect(result.output.lastPathComponent == "sample.bin.oenc")
    }

    @Test func wrongPasswordFailsAndLeavesNothing() throws {
        let input = try makeFile(size: 5000)
        let encrypted = try FileCrypter.encrypt(input, password: Self.password, options: Self.options()).output
        let out = try subdir("out")
        #expect(throws: OpenEncryptError.authenticationFailed) {
            try FileCrypter.decrypt(encrypted, password: SecureBytes("wrong"), outputDirectory: out)
        }
        #expect(try contents(out).isEmpty)
    }

    @Test func detectsTamperingTruncationAndAppending() throws {
        let input = try makeFile(size: 2 * Self.C + 100)
        let encrypted = try FileCrypter.encrypt(input, password: Self.password, options: Self.options()).output
        let original = try Data(contentsOf: encrypted)
        let out = try subdir("out")

        var flipped = original; flipped[original.count / 2] ^= 0x40
        var badHeader = original; badHeader[16] ^= 0x01 // iterations field
        let cases: [(String, Data)] = [
            ("bit flip", flipped),
            ("header change", badHeader),
            ("truncated tail", original.prefix(original.count - 10)),
            ("dropped final chunk", original.prefix(original.count - 132)),
            ("appended byte", original + Data([0])),
            ("dropped middle chunk", original.prefix(Header.size + 1056 + Self.C + 32)
                + original.suffix(from: Header.size + 1056 + 2 * (Self.C + 32))),
        ]
        for (label, data) in cases {
            try data.write(to: encrypted)
            #expect(throws: OpenEncryptError.self, "\(label)") {
                try FileCrypter.decrypt(encrypted, password: Self.password, outputDirectory: out)
            }
        }
        #expect(try contents(out).isEmpty)
    }

    @Test func encryptedOutputCarriesNoTraces() throws {
        let input = try makeFile("Quarterly Report.pdf", size: 3000)
        // Simulate download metadata on the original; it must not follow the encrypted copy.
        #expect(setxattr(input.path, "com.apple.metadata:kMDItemWhereFroms", "x", 1, 0, 0) == 0)

        let output = try FileCrypter.encrypt(input, password: Self.password, options: Self.options()).output
        let attributes = try FileManager.default.attributesOfItem(atPath: output.path)
        #expect((attributes[.posixPermissions] as? Int) == 0o600)
        #expect((attributes[.modificationDate] as? Date) == FileHygiene.neutralDate)
        #expect((attributes[.creationDate] as? Date) == FileHygiene.neutralDate)
        // com.apple.provenance is added by the macOS kernel when the *creating process* carries a
        // Gatekeeper provenance tag; no process can remove it. Everything else must be gone.
        #expect(extendedAttributeNames(output).filter { $0 != "com.apple.provenance" } == [])

        let bytes = try Data(contentsOf: output)
        for needle in ["Quarterly", NSUserName(), ProcessInfo.processInfo.hostName, "Claude", "claude"] where !needle.isEmpty {
            #expect(bytes.range(of: Data(needle.utf8)) == nil, "found \(needle)")
        }
    }

    @Test func deletesOriginalOnlyWhenAskedAndVerified() throws {
        let kept = try makeFile("keep.txt", size: 100)
        _ = try FileCrypter.encrypt(kept, password: Self.password, options: Self.options())
        #expect(FileManager.default.fileExists(atPath: kept.path))

        let removed = try makeFile("remove.txt", size: Self.C + 5)
        let result = try FileCrypter.encrypt(removed, password: Self.password, options: Self.options(delete: true))
        #expect(result.originalDeleted)
        #expect(!FileManager.default.fileExists(atPath: removed.path))
        let restored = try FileCrypter.decrypt(result.output, password: Self.password)
        #expect(restored.lastPathComponent == "remove.txt")
        #expect(try Data(contentsOf: restored) == Data(patternBytes(Self.C + 5)))
    }

    @Test func neverOverwritesExistingFiles() throws {
        let input = try makeFile("notes.txt", size: 50)
        let encrypted = try FileCrypter.encrypt(input, password: Self.password, options: Self.options()).output
        let first = try FileCrypter.decrypt(encrypted, password: Self.password)
        let second = try FileCrypter.decrypt(encrypted, password: Self.password)
        #expect(first.lastPathComponent == "notes 2.txt")
        #expect(second.lastPathComponent == "notes 3.txt")
        #expect(try Data(contentsOf: input) == Data(patternBytes(50)))
    }

    @Test func reportsEncryptedFiles() throws {
        let folder = try subdir("folder")
        #expect(!FileCrypter.isEncrypted(folder))
        let input = try makeFile(size: 10)
        let encrypted = try FileCrypter.encrypt(input, password: Self.password, options: Self.options()).output
        #expect(FileCrypter.isEncrypted(encrypted))
        #expect(!FileCrypter.isEncrypted(input))
        #expect(throws: OpenEncryptError.notEncrypted) {
            try FileCrypter.decrypt(input, password: Self.password)
        }
    }

    @Test func cancellationLeavesNoPartialFiles() throws {
        let input = try makeFile(size: 3 * Self.C)
        let token = CancellationToken()
        token.cancel()
        #expect(throws: OpenEncryptError.cancelled) {
            try FileCrypter.encrypt(input, password: Self.password, options: Self.options(), cancel: token)
        }
        #expect(try contents(dir) == ["sample.bin"])
    }

    @Test func sanitizesStoredNames() {
        #expect(FileHygiene.sanitizedFileName("../../etc/passwd") == ".._.._etc_passwd")
        #expect(FileHygiene.sanitizedFileName("a/b:c") == "a_b_c")
        #expect(FileHygiene.sanitizedFileName("") == "Decrypted file")
        #expect(FileHygiene.sanitizedFileName("..") == "Decrypted file")
        #expect(FileHygiene.sanitizedFileName("bad\u{0}\nname.txt") == "badname.txt")
        #expect(FileHygiene.sanitizedFileName(String(repeating: "é", count: 300)).utf8.count <= 255)
    }

    @Test func metadataRoundTripsAndPads() throws {
        let block = try ContainerLayout.metadataBlock(kind: .file, name: "résumé.pdf")
        #expect(block.count == ContainerLayout.metadataSize)
        #expect(try ContainerLayout.parseMetadata(block) == .init(kind: .file, name: "résumé.pdf"))
    }

    @Test func layoutHandlesFilesLargerThanFourGiB() throws {
        let chunk = Header.defaultChunkSize
        for plaintext: UInt64 in [0, 1, UInt64(chunk), (1 << 33) + 5, 1 << 40] {
            let size = ContainerLayout.encryptedSize(plaintextSize: plaintext, chunkSize: chunk)
            let layout = try ContainerLayout.contentLayout(fileSize: size, chunkSize: chunk)
            let expectedChunks = max(1, (plaintext + UInt64(chunk) - 1) / UInt64(chunk))
            #expect(layout.chunks == expectedChunks)
            #expect(layout.plaintextSize == plaintext)
        }
        #expect(throws: OpenEncryptError.truncated) {
            try ContainerLayout.contentLayout(fileSize: UInt64(Header.size + 1056 + 31), chunkSize: chunk)
        }
    }

    // MARK: Final-review regressions

    final class Flag: @unchecked Sendable { var fired = false; var value: Bool? }

    @Test func keepsOriginalWhenItIsReplacedDuringEncryption() throws {
        let original = try makeFile("report.txt", size: 3 * Self.C)
        let flag = Flag()
        let folder = dir
        let result = try FileCrypter.encrypt(original, password: Self.password, options: Self.options(delete: true),
                                             progress: { update in
            guard case .verifying = update, !flag.fired else { return }
            flag.fired = true
            // An editor autosave: write a new version beside it, then rename it over the original.
            let replacement = folder.appendingPathComponent("report.txt.autosave")
            try? Data("version 2".utf8).write(to: replacement)
            rename(replacement.path, original.path)
        })
        #expect(flag.fired)
        #expect(!result.originalDeleted)
        #expect(try Data(contentsOf: original) == Data("version 2".utf8))
    }

    @Test func neverDeletesThroughSymbolicLinks() throws {
        let elsewhere = try subdir("elsewhere"), links = try subdir("links")
        let target = elsewhere.appendingPathComponent("real.txt")
        try Data(patternBytes(100)).write(to: target)
        let link = links.appendingPathComponent("shortcut.txt")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)

        let result = try FileCrypter.encrypt(link, password: Self.password, options: Self.options(delete: true))
        #expect(!result.originalDeleted)
        #expect(FileManager.default.fileExists(atPath: target.path))
        #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: link.path)) != nil)
    }

    @Test func decryptedOutputKeepsTheDownloadQuarantine() throws {
        let input = try makeFile(size: 100)
        let encrypted = try FileCrypter.encrypt(input, password: Self.password, options: Self.options()).output
        let quarantine = "0083;00000000;Browser;"
        #expect(setxattr(encrypted.path, "com.apple.quarantine", quarantine, quarantine.utf8.count, 0, 0) == 0)
        let decrypted = try FileCrypter.decrypt(encrypted, password: Self.password, outputDirectory: try subdir("out"))
        var buffer = [UInt8](repeating: 0, count: 256)
        let length = getxattr(decrypted.path, "com.apple.quarantine", &buffer, buffer.count, 0, 0)
        #expect(length > 0 && String(decoding: buffer.prefix(max(length, 0)), as: UTF8.self) == quarantine)
    }

    @Test func namedPipesNeverHang() throws {
        let fifo = dir.appendingPathComponent("pipe")
        #expect(mkfifo(fifo.path, 0o600) == 0)
        let flag = Flag()
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            flag.value = FileCrypter.isEncrypted(fifo)
            done.signal()
        }
        let finished = done.wait(timeout: .now() + 3) == .success
        if !finished { // release the blocked open() so the thread can exit
            let fd = open(fifo.path, O_WRONLY | O_NONBLOCK)
            if fd >= 0 { close(fd) }
            _ = done.wait(timeout: .now() + 3)
        }
        #expect(finished)
        #expect(throws: OpenEncryptError.self) {
            try FileCrypter.encrypt(fifo, password: Self.password, options: Self.options())
        }
    }

    @Test func stripsInvisibleAndBidiCharactersFromNames() {
        #expect(FileHygiene.sanitizedFileName("invoice\u{202E}fdp.app") == "invoicefdp.app")
        #expect(FileHygiene.sanitizedFileName("a\u{200B}b\u{2066}.txt") == "ab.txt")
        #expect(FileHygiene.sanitizedFileName(".env") == ".env")
    }

    @Test func reportsWhyTheOriginalWasKept() throws {
        let original = try makeFile("report.txt", size: 100)
        let flag = Flag()
        let folder = dir
        let result = try FileCrypter.encrypt(original, password: Self.password, options: Self.options(delete: true),
                                             progress: { update in
            guard case .verifying = update, !flag.fired else { return }
            flag.fired = true
            let replacement = folder.appendingPathComponent("report.txt.autosave")
            try? Data("v2".utf8).write(to: replacement)
            rename(replacement.path, original.path)
        })
        #expect(result.originalKeptReason == "it changed while being encrypted")
    }

    @Test func fallbackMoveForVolumesWithoutExclusiveRename() throws {
        let existing = dir.appendingPathComponent("a.txt")
        try Data("keep me".utf8).write(to: existing)
        let temp = dir.appendingPathComponent("temp.partial")
        try Data("new".utf8).write(to: temp)
        let placed = try moveIntoPlace(temp, directory: dir, name: "a.txt", forceFallback: true) { "a \($0).txt" }
        #expect(placed.lastPathComponent == "a 2.txt")
        #expect(try Data(contentsOf: existing) == Data("keep me".utf8))
        #expect(try Data(contentsOf: placed) == Data("new".utf8))
        #expect(!FileManager.default.fileExists(atPath: temp.path))
    }

    @Test func detectsExtendedAttributes() throws {
        let file = try makeFile(size: 1)
        #expect(!FileHygiene.hasAttribute(path: file.path, name: "org.openencrypt.test"))
        #expect(setxattr(file.path, "org.openencrypt.test", "1", 1, 0, 0) == 0)
        #expect(FileHygiene.hasAttribute(path: file.path, name: "org.openencrypt.test"))
    }
}
