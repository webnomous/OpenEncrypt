import Foundation
import Testing
@testable import OpenEncryptCore

@Suite(.serialized)
struct FolderTests {
    static let C = Int(Header.defaultChunkSize)
    static let fast = KDFParameters(memoryKiB: 64, iterations: 1, lanes: 1)
    static func options(hide: Bool = true, delete: Bool = false) -> EncryptOptions {
        EncryptOptions(hideFileName: hide, deleteOriginal: delete, kdf: fast)
    }
    static let password = SecureBytes("a long test passphrase")

    let dir: URL
    let out: URL
    /// Hostile archives try to write here. It must stay empty.
    let outside: URL

    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("oe-folder-tests-\(UUID().uuidString)")
        out = dir.appendingPathComponent("out")
        outside = dir.appendingPathComponent("outside")
        for url in [dir, out, outside] {
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        }
    }

    // MARK: Fixtures

    enum Node: Equatable {
        case directory
        case file(Data, executable: Bool)
        case symlink(String)
    }

    func write(_ root: URL, _ path: String, _ data: Data, mode: Int = 0o644) throws {
        let url = root.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url)
        #expect(chmod(url.path, mode_t(mode)) == 0)
    }

    func mkdirs(_ root: URL, _ path: String) throws {
        try FileManager.default.createDirectory(at: root.appendingPathComponent(path), withIntermediateDirectories: true)
    }

    func link(_ root: URL, _ path: String, to target: String) throws {
        #expect(symlink(target, root.appendingPathComponent(path).path) == 0)
    }

    /// A bundle shaped like a real app: nested and empty folders, an empty file, executables,
    /// a file spanning several chunks, framework-style relative links, an absolute link and a
    /// dangling one.
    func makeAppBundle(_ name: String = "Sample.app") throws -> URL {
        let app = dir.appendingPathComponent(name)
        try write(app, "Contents/Info.plist", Data("<plist version=\"1.0\"><dict/></plist>".utf8))
        try write(app, "Contents/PkgInfo", Data("APPL????".utf8))
        try write(app, "Contents/MacOS/Sample", Data(patternBytes(2 * Self.C + 12_345)), mode: 0o755)
        try write(app, "Contents/Resources/empty.txt", Data())
        try mkdirs(app, "Contents/Resources/Empty Folder")
        try write(app, "Contents/Resources/Nested/Deeper/Deepest/note.txt", Data("deep".utf8))
        try write(app, "Contents/Resources/résumé.txt", Data("unicode".utf8))
        try write(app, "Contents/Resources/run.sh", Data("#!/bin/sh\necho hi\n".utf8), mode: 0o755)
        try write(app, "Contents/Frameworks/Lib.framework/Versions/A/Lib", Data(patternBytes(5000)), mode: 0o755)
        try write(app, "Contents/Frameworks/Lib.framework/Versions/A/Resources/info.txt", Data("framework".utf8))
        try link(app, "Contents/Frameworks/Lib.framework/Versions/Current", to: "A")
        try link(app, "Contents/Frameworks/Lib.framework/Lib", to: "Versions/Current/Lib")
        try link(app, "Contents/Frameworks/Lib.framework/Resources", to: "Versions/Current/Resources")
        try link(app, "Contents/absolute", to: outside.path)
        try link(app, "Contents/dangling", to: "nowhere/at/all")
        return app
    }

    /// Everything under `root`, without following links.
    func tree(_ root: URL) throws -> [String: Node] {
        var nodes: [String: Node] = [:]
        func visit(_ relative: String) throws {
            let url = relative.isEmpty ? root : root.appendingPathComponent(relative)
            for name in try FileManager.default.contentsOfDirectory(atPath: url.path) {
                let path = relative.isEmpty ? name : relative + "/" + name
                let full = root.appendingPathComponent(path)
                var info = stat()
                #expect(lstat(full.path, &info) == 0)
                switch info.st_mode & S_IFMT {
                case S_IFDIR:
                    nodes[path] = .directory
                    try visit(path)
                case S_IFLNK:
                    nodes[path] = .symlink(try FileManager.default.destinationOfSymbolicLink(atPath: full.path))
                default:
                    nodes[path] = .file(try Data(contentsOf: full), executable: info.st_mode & 0o111 != 0)
                }
            }
        }
        try visit("")
        return nodes
    }

    func mode(_ url: URL) -> mode_t {
        var info = stat()
        lstat(url.path, &info)
        return info.st_mode & 0o7777
    }

    func contents(_ url: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: url.path).sorted()
    }

    // MARK: Round trips

    @Test func roundTripsAnAppBundle() throws {
        let app = try makeAppBundle()
        let original = try tree(app)
        let result = try FileCrypter.encrypt(app, password: Self.password, options: Self.options())
        #expect(result.output.lastPathComponent.wholeMatch(of: /[a-z2-9]{20}\.oenc/) != nil)
        #expect(FileCrypter.isEncrypted(result.output))

        let restored = try FileCrypter.decrypt(result.output, password: Self.password, outputDirectory: out)
        #expect(restored.lastPathComponent == "Sample.app")
        #expect(try contents(out) == ["Sample.app"]) // no temporary folder left behind
        #expect(try tree(restored) == original)

        // Restored items are private to the user; the execute bit survives.
        #expect(mode(restored) == 0o700)
        #expect(mode(restored.appendingPathComponent("Contents/Resources/Empty Folder")) == 0o700)
        #expect(mode(restored.appendingPathComponent("Contents/MacOS/Sample")) == 0o700)
        #expect(mode(restored.appendingPathComponent("Contents/Resources/run.sh")) == 0o700)
        #expect(mode(restored.appendingPathComponent("Contents/Info.plist")) == 0o600)
        #expect(mode(restored.appendingPathComponent("Contents/Resources/empty.txt")) == 0o600)
        // Links were stored as links, never followed: nothing from the target was archived.
        #expect(try contents(outside).isEmpty)
    }

    @Test func roundTripsEmptyAndPlainFolders() throws {
        let empty = dir.appendingPathComponent("Nothing Here")
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
        let encrypted = try FileCrypter.encrypt(empty, password: Self.password, options: Self.options(hide: false))
        #expect(encrypted.output.lastPathComponent == "Nothing Here.oenc")
        let restored = try FileCrypter.decrypt(encrypted.output, password: Self.password, outputDirectory: out)
        #expect(restored.lastPathComponent == "Nothing Here")
        #expect(try tree(restored).isEmpty)

        let notes = dir.appendingPathComponent("Notes.rtfd")
        try write(notes, "TXT.rtf", Data("{\\rtf1 hello}".utf8))
        try write(notes, "image.png", Data(patternBytes(Self.C)))
        let sealed = try FileCrypter.encrypt(notes, password: Self.password, options: Self.options()).output
        let back = try FileCrypter.decrypt(sealed, password: Self.password, outputDirectory: out)
        #expect(back.lastPathComponent == "Notes.rtfd")
        #expect(try tree(back) == tree(notes))
    }

    @Test func encryptedFolderCarriesNoTraces() throws {
        let app = try makeAppBundle("Secret Project.app")
        #expect(setxattr(app.path, "com.apple.metadata:kMDItemWhereFroms", "x", 1, 0, 0) == 0)
        let output = try FileCrypter.encrypt(app, password: Self.password, options: Self.options()).output
        let attributes = try FileManager.default.attributesOfItem(atPath: output.path)
        #expect((attributes[.posixPermissions] as? Int) == 0o600)
        #expect((attributes[.modificationDate] as? Date) == FileHygiene.neutralDate)
        let bytes = try Data(contentsOf: output)
        for needle in ["Secret", "Contents", "Info.plist", "Versions/Current", NSUserName()] where !needle.isEmpty {
            #expect(bytes.range(of: Data(needle.utf8)) == nil, "found \(needle)")
        }
    }

    @Test func neverOverwritesAnExistingFolder() throws {
        let app = try makeAppBundle()
        let encrypted = try FileCrypter.encrypt(app, password: Self.password, options: Self.options()).output
        let first = try FileCrypter.decrypt(encrypted, password: Self.password)
        let second = try FileCrypter.decrypt(encrypted, password: Self.password)
        #expect(first.lastPathComponent == "Sample 2.app")
        #expect(second.lastPathComponent == "Sample 3.app")
        #expect(try tree(first) == tree(app))
    }

    @Test func neverDeletesFolders() throws {
        let app = try makeAppBundle()
        let before = try tree(app)
        let result = try FileCrypter.encrypt(app, password: Self.password, options: Self.options(delete: true))
        #expect(!result.originalDeleted)
        #expect(result.originalKeptReason == "folders are never deleted")
        #expect(try tree(app) == before)
    }

    @Test func wrongPasswordLeavesNothing() throws {
        let app = try makeAppBundle()
        let encrypted = try FileCrypter.encrypt(app, password: Self.password, options: Self.options()).output
        #expect(throws: OpenEncryptError.authenticationFailed) {
            try FileCrypter.decrypt(encrypted, password: SecureBytes("wrong"), outputDirectory: out)
        }
        #expect(try contents(out).isEmpty)
    }

    final class Box: @unchecked Sendable { var fired = false }

    @Test func cancellingMidwayLeavesNothing() throws {
        let app = try makeAppBundle()
        let encrypted = try FileCrypter.encrypt(app, password: Self.password, options: Self.options()).output

        let token = CancellationToken()
        #expect(throws: OpenEncryptError.cancelled) {
            try FileCrypter.decrypt(encrypted, password: Self.password, outputDirectory: out, progress: { update in
                if case .processing = update { token.cancel() } // after the first chunk was written
            }, cancel: token)
        }
        #expect(try contents(out).isEmpty)

        let encryptToken = CancellationToken()
        let listing = try contents(dir)
        #expect(throws: OpenEncryptError.cancelled) {
            try FileCrypter.encrypt(app, password: Self.password, options: Self.options(), progress: { update in
                if case .processing = update { encryptToken.cancel() }
            }, cancel: encryptToken)
        }
        #expect(try contents(dir) == listing)
    }

    @Test func refusesPipesInsideFoldersBeforeWritingAnything() throws {
        let folder = dir.appendingPathComponent("With Pipe")
        try write(folder, "a.txt", Data("a".utf8))
        #expect(mkfifo(folder.appendingPathComponent("pipe").path, 0o600) == 0)
        let listing = try contents(dir)
        #expect(throws: OpenEncryptError.unsupportedItem("“pipe” is a pipe, socket or device, not a file")) {
            try FileCrypter.encrypt(folder, password: Self.password, options: Self.options())
        }
        #expect(try contents(dir) == listing)
    }

    @Test func restoredFolderKeepsTheDownloadQuarantine() throws {
        let app = try makeAppBundle()
        let encrypted = try FileCrypter.encrypt(app, password: Self.password, options: Self.options()).output
        let quarantine = "0083;00000000;Browser;"
        #expect(setxattr(encrypted.path, "com.apple.quarantine", quarantine, quarantine.utf8.count, 0, 0) == 0)
        let restored = try FileCrypter.decrypt(encrypted, password: Self.password, outputDirectory: out)
        for path in ["", "Contents", "Contents/MacOS/Sample", "Contents/Resources/empty.txt"] {
            let url = path.isEmpty ? restored : restored.appendingPathComponent(path)
            #expect(FileHygiene.attributeValue(path: url.path, name: "com.apple.quarantine") == Array(quarantine.utf8),
                    "\(path)")
        }
    }

    @Test func fallbackMoveHandlesFolders() throws {
        try mkdirs(dir, "Taken.app/inside")
        let temp = dir.appendingPathComponent("temp.partial")
        try write(temp, "x.txt", Data("new".utf8))
        let placed = try moveIntoPlace(temp, directory: dir, name: "Taken.app", forceFallback: true) {
            FileHygiene.numberedVariant(of: "Taken.app", number: $0)
        }
        #expect(placed.lastPathComponent == "Taken 2.app")
        #expect(try contents(dir.appendingPathComponent("Taken.app")) == ["inside"])
        #expect(try Data(contentsOf: placed.appendingPathComponent("x.txt")) == Data("new".utf8))
        #expect(!FileManager.default.fileExists(atPath: temp.path))
    }

    @Test func metadataStoresTheKind() throws {
        for kind in [ContainerLayout.ContentKind.file, .folder] {
            let block = try ContainerLayout.metadataBlock(kind: kind, name: "Photos Library.photoslibrary")
            #expect(block.count == ContainerLayout.metadataSize)
            #expect(try ContainerLayout.parseMetadata(block) == .init(kind: kind, name: "Photos Library.photoslibrary"))
        }
        var unknown = try ContainerLayout.metadataBlock(kind: .file, name: "a")
        unknown[0] = 3
        #expect(throws: OpenEncryptError.self) { try ContainerLayout.parseMetadata(unknown) }
        var padded = try ContainerLayout.metadataBlock(kind: .file, name: "a")
        padded[100] = 1
        #expect(throws: OpenEncryptError.self) { try ContainerLayout.parseMetadata(padded) }
    }

    // MARK: Hostile archives

    func dirEntry(_ path: String) -> [UInt8] {
        FolderArchive.encodeHeader(.directory, mode: 0o755, path: Array(path.utf8))
    }

    func fileEntry(_ path: String, _ content: String = "pwned", mode: UInt16 = 0o644) -> [UInt8] {
        let bytes = Array(content.utf8)
        return FolderArchive.encodeHeader(.file, mode: mode, path: Array(path.utf8), size: UInt64(bytes.count)) + bytes
    }

    func linkEntry(_ path: String, _ target: String) -> [UInt8] {
        FolderArchive.encodeHeader(.symlink, mode: 0o755, path: Array(path.utf8), target: Array(target.utf8))
    }

    let end: [UInt8] = [0]

    /// Seals `archive` exactly as the encryptor would, so only the archive itself is hostile.
    func sealFolder(_ archive: [UInt8]) throws -> URL {
        let header = Header.random(kdf: Self.fast)
        let cipher = try ChunkCipher(password: Self.password, header: header)
        var data = Data(header.encoded())
        data += try cipher.seal(ContainerLayout.metadataBlock(kind: .folder, name: "Hostile"), index: 0, final: false)
        let size = Int(header.chunkSize)
        var pieces = stride(from: 0, to: archive.count, by: size).map { Data(archive[$0..<min($0 + size, archive.count)]) }
        if pieces.isEmpty { pieces = [Data()] }
        for (offset, piece) in pieces.enumerated() {
            data += try cipher.seal(piece, index: UInt64(offset + 1), final: offset == pieces.count - 1)
        }
        let url = dir.appendingPathComponent("hostile-\(UUID().uuidString).oenc")
        try data.write(to: url)
        return url
    }

    @Test func craftedArchivesStillRoundTrip() throws {
        // Sanity check for the helpers below: a well-formed crafted archive is accepted.
        let archive = dirEntry("a") + fileEntry("a/b.txt", "hello", mode: 0o755) + linkEntry("a/l", "b.txt") + end
        let restored = try FileCrypter.decrypt(try sealFolder(archive), password: Self.password, outputDirectory: out)
        #expect(try tree(restored) == ["a": .directory, "a/b.txt": .file(Data("hello".utf8), executable: true),
                                       "a/l": .symlink("b.txt")])
    }

    @Test func parsesHeadersSplitAcrossChunks() throws {
        // A padding file sized so the following entries start just before the chunk boundary;
        // the cut then falls at every offset inside a file header and a link header.
        let next = fileEntry("dir/name.txt", "split") + linkEntry("dir/link", "name.txt") + end
        for cut in 1...55 { // file header 25 bytes, content 5, link header 23
            let padHeader = FolderArchive.encodeHeader(.file, mode: 0o644, path: Array("pad".utf8), size: 0).count
            let padSize = Self.C - cut - padHeader - dirEntry("dir").count
            let archive = dirEntry("dir")
                + FolderArchive.encodeHeader(.file, mode: 0o644, path: Array("pad".utf8), size: UInt64(padSize))
                + [UInt8](repeating: 0x41, count: padSize) + next
            let target = out.appendingPathComponent("cut-\(cut)")
            try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
            let restored = try FileCrypter.decrypt(try sealFolder(archive), password: Self.password, outputDirectory: target)
            let nodes = try tree(restored)
            #expect(nodes["dir/name.txt"] == .file(Data("split".utf8), executable: false), "cut \(cut)")
            #expect(nodes["dir/link"] == .symlink("name.txt"), "cut \(cut)")
        }
    }

    @Test(arguments: [
        ("parent traversal", "../escape"),
        ("nested traversal", "a/../../escape"),
        ("dot component", "./x"),
        ("inner dot", "a/./x"),
        ("empty component", "a//x"),
        ("trailing slash", "a/"),
        ("NUL in name", "a/x\u{0}y"),
        ("undeclared parent", "missing/x"),
    ])
    func rejectsUnsafePaths(_ label: String, _ path: String) throws {
        try expectRejected(dirEntry("a") + fileEntry(path) + end, label)
    }

    @Test func rejectsAbsolutePaths() throws {
        try expectRejected(fileEntry(outside.appendingPathComponent("abs").path) + end, "absolute file")
        try expectRejected(dirEntry("/a") + end, "absolute folder")
    }

    @Test func neverWritesThroughSymbolicLinks() throws {
        // A link to a folder outside, then a file "inside" it.
        try expectRejected(linkEntry("link", outside.path) + fileEntry("link/pwned") + end, "file through absolute link")
        try expectRejected(linkEntry("up", "../..") + dirEntry("up/sub") + end, "folder through relative link")
        try expectRejected(dirEntry("a") + linkEntry("a/l", outside.path) + fileEntry("a/l/pwned") + end,
                           "file through nested link")
        // A link, then a real folder of the same name with a file in it: the folder is written,
        // then creating the link fails, and everything is removed.
        try expectRejected(linkEntry("x", outside.path) + dirEntry("x") + fileEntry("x/f") + end, "link shadowed by folder")
        // Two links where the second one's parent is the first.
        try expectRejected(dirEntry("d") + linkEntry("d/l", outside.path) + linkEntry("d/l/l2", "y") + end,
                           "link through link")
    }

    @Test func rejectsDuplicates() throws {
        try expectRejected(fileEntry("a") + fileEntry("a") + end, "file twice")
        try expectRejected(dirEntry("d") + dirEntry("d") + end, "folder twice")
        try expectRejected(fileEntry("a") + dirEntry("a") + end, "file then folder")
        try expectRejected(dirEntry("a") + fileEntry("a") + end, "folder then file")
        try expectRejected(fileEntry("a") + linkEntry("a", "b") + end, "file then link")
        try expectRejected(linkEntry("l", "a") + linkEntry("l", "b") + end, "link twice")
        try expectRejected(fileEntry("f") + fileEntry("f/x") + end, "file used as a folder")
        // On volumes that ignore case (the macOS default), names differing only in case collide.
        let caseSensitive = try out.resourceValues(forKeys: [.volumeSupportsCaseSensitiveNamesKey])
            .volumeSupportsCaseSensitiveNames ?? true
        if !caseSensitive {
            try expectRejected(fileEntry("Readme") + fileEntry("README") + end, "case variants")
            try expectRejected(dirEntry("d") + linkEntry("D", "x") + end, "case-variant link")
        }
        // APFS ignores Unicode normalization: precomposed and decomposed "é" are one name.
        try expectRejected(fileEntry("caf\u{00E9}") + fileEntry("cafe\u{0301}") + end, "Unicode variants")
    }

    @Test func rejectsTruncatedAndMalformedEntries() throws {
        let file = fileEntry("a.txt", "0123456789")
        let cases: [(String, [UInt8])] = [
            ("empty stream", []),
            ("no end marker", dirEntry("a")),
            ("header cut inside path", Array(dirEntry("abcdef").prefix(7))),
            ("header cut inside size", Array(file.prefix(5 + 5 + 4))),
            ("content shorter than size", Array(file.prefix(file.count - 3)) + end),
            ("content cut, no end", Array(file.prefix(file.count - 3))),
            ("data after end", dirEntry("a") + end + [0]),
            ("unknown type", [9, 0, 0, 1, 0, 0x61] + end),
            ("zero path length", [1, 0, 0, 0, 0] + end),
            ("path length too long", [1, 0, 0, 0xD0, 0x07] + Array(repeating: 0x61, count: 2000) + end),
            ("empty link target", FolderArchive.encodeHeader(.symlink, mode: 0, path: [0x6C]) + end),
            ("NUL in link target", linkEntry("l", "a\u{0}b") + end),
            ("huge size", FolderArchive.encodeHeader(.file, mode: 0, path: [0x61], size: .max) + Array("abc".utf8) + end),
        ]
        for (label, archive) in cases {
            try expectRejected(archive, label)
        }
    }

    @Test func removesEverythingEvenBeyondTheAbsolutePathLimit() throws {
        // Relative paths stay within 1023 bytes, but together with the output folder's own path
        // they exceed what path-based deletion can reach. Cleanup must still remove it all.
        let segment = String(repeating: "d", count: 195)
        var archive: [UInt8] = []
        var path = ""
        for _ in 0..<5 {
            path += (path.isEmpty ? "" : "/") + segment
            archive += dirEntry(path)
        }
        let deepest = path + "/plaintext.txt"
        archive += fileEntry(deepest, "secret") + fileEntry("shallow.txt", "secret")
        let temporaryName = ".oenc-\(UUID().uuidString).partial"
        #expect(deepest.utf8.count <= FolderArchive.maxPathLength)
        #expect(out.path.utf8.count + 1 + temporaryName.utf8.count + 1 + deepest.utf8.count > 1024)
        try expectRejected(archive + fileEntry("../escape") + end, "traversal after a deep tree")
    }

    @Test func keepsNamesLongerThan255Bytes() throws {
        // APFS limits names to 255 characters, not bytes: 100 CJK characters are 300 bytes.
        let folder = dir.appendingPathComponent("Long Names")
        let name = String(repeating: "漢", count: 100)
        try write(folder, name + "/" + name + ".txt", Data("long".utf8))
        let encrypted = try FileCrypter.encrypt(folder, password: Self.password, options: Self.options()).output
        let restored = try FileCrypter.decrypt(encrypted, password: Self.password, outputDirectory: out)
        #expect(try tree(restored) == tree(folder))
    }

    @Test func rejectsNamesTheFileSystemCantHold() throws {
        try expectRejected(fileEntry(String(repeating: "n", count: 1000)) + end, "1000-byte name", anyError: true)
    }

    @Test func rejectsAnEmptyFinalChunkAfterFullOnes() throws {
        // The encryptor never writes this shape, so a reader must not accept it either.
        let prefix = UInt64(Header.size + ContainerLayout.sealedMetadataSize)
        let full = UInt64(Self.C + ChunkCipher.overhead)
        #expect(throws: OpenEncryptError.truncated) {
            try ContainerLayout.contentLayout(fileSize: prefix + full + UInt64(ChunkCipher.overhead),
                                              chunkSize: Header.defaultChunkSize)
        }
        #expect(try ContainerLayout.contentLayout(fileSize: prefix + UInt64(ChunkCipher.overhead),
                                                  chunkSize: Header.defaultChunkSize).chunks == 1)
    }

    @Test func rejectsArchivesSpanningChunks() throws {
        // A big valid file followed by a traversal entry in a later chunk: the file already
        // written must be removed too.
        let big = FolderArchive.encodeHeader(.file, mode: 0o644, path: Array("big.bin".utf8), size: UInt64(Self.C + 10))
            + patternBytes(Self.C + 10)
        try expectRejected(big + fileEntry("../escape") + end, "traversal after a large file")
    }

    func expectRejected(
        _ archive: [UInt8], _ label: String, anyError: Bool = false, sourceLocation: SourceLocation = #_sourceLocation
    ) throws {
        let sealed = try sealFolder(archive)
        defer { unlink(sealed.path) }
        // Rejected as a malformed archive, not by some unrelated failure along the way.
        let error = #expect(throws: OpenEncryptError.self, "\(label)", sourceLocation: sourceLocation) {
            try FileCrypter.decrypt(sealed, password: Self.password, outputDirectory: out)
        }
        if anyError || error == nil {} else if case .invalidArchive = error {} else {
            Issue.record("\(label): unexpected \(String(describing: error))", sourceLocation: sourceLocation)
        }
        #expect(try contents(out).isEmpty, "\(label): output left behind", sourceLocation: sourceLocation)
        #expect(try contents(outside).isEmpty, "\(label): wrote outside", sourceLocation: sourceLocation)
        #expect(try contents(dir).filter { $0.hasSuffix(".partial") }.isEmpty, sourceLocation: sourceLocation)
    }
}
