import Darwin
import Foundation

/// The content stream of an encrypted folder or package (`.app`, `.rtfd`, `.photoslibrary`...).
///
/// A sequence of entries in pre-order (every folder before anything inside it), then an end
/// marker. All integers are little-endian.
///
///     type      1 byte     1 = folder, 2 = file, 3 = symbolic link, 0 = end of archive
///     mode      2 bytes    permission bits (st_mode & 0o777)
///     path_len  2 bytes    1 ... 1023
///     path      path_len   relative path, components separated by "/"
///     file:     size (8 bytes), then exactly `size` bytes of content
///     link:     target_len (2 bytes, 1 ... 1023), then the link's target
///
/// The end marker is the single byte 0 and must be the last byte of the stream. Owners,
/// group IDs, dates, extended attributes, ACLs and file flags are not stored.
///
/// The stream is produced and consumed on the fly, one chunk at a time, so no plaintext
/// archive ever exists on disk.
enum FolderArchive {
    enum EntryType: UInt8 {
        case end = 0
        case directory = 1
        case file = 2
        case symlink = 3
    }

    /// PATH_MAX - 1, so every path fits one `openat` call. There is no separate limit per
    /// name: APFS allows names longer than 255 bytes, so the file system decides.
    static let maxPathLength = 1023
    /// The longest possible entry header: type, mode, path, then a link's target.
    static let maxHeaderLength = 5 + maxPathLength + 2 + 1023
    static let maxLinkTargetLength = 1023
    /// Symbolic links are created after everything else, so they wait in memory until the
    /// end. This bounds that memory: paths plus targets plus 4 bytes per link.
    static let maxDeferredLinkBytes = 64 << 20

    static let slash: UInt8 = 0x2F
    static let dot: UInt8 = 0x2E

    static func encodeHeader(
        _ type: EntryType, mode: UInt16, path: [UInt8], size: UInt64 = 0, target: [UInt8] = []
    ) -> [UInt8] {
        var bytes: [UInt8] = [type.rawValue]
        guard type != .end else { return bytes }
        bytes.reserveCapacity(5 + path.count + 10 + target.count)
        bytes += le16(mode) + le16(UInt16(path.count)) + path
        switch type {
        case .file: bytes += (0..<8).map { UInt8(truncatingIfNeeded: size >> (8 * UInt64($0))) }
        case .symlink: bytes += le16(UInt16(target.count)) + target
        case .directory, .end: break
        }
        return bytes
    }

    /// The total length of the entry header that starts with `partial`, as far as `partial`
    /// tells. The header is complete when this equals `partial.count`. Throws as soon as a
    /// type or length field is out of range.
    static func headerLength(_ partial: [UInt8]) throws -> Int {
        guard let first = partial.first else { return 1 }
        guard let type = EntryType(rawValue: first) else { throw OpenEncryptError.invalidArchive("unknown item type") }
        if type == .end { return 1 }
        guard partial.count >= 5 else { return 5 }
        let pathLength = Int(readLE16(partial, 3))
        guard (1...maxPathLength).contains(pathLength) else { throw OpenEncryptError.invalidArchive("bad path length") }
        let base = 5 + pathLength
        switch type {
        case .directory, .end: return base
        case .file: return base + 8
        case .symlink:
            guard partial.count >= base + 2 else { return base + 2 }
            let targetLength = Int(readLE16(partial, base))
            guard (1...maxLinkTargetLength).contains(targetLength) else {
                throw OpenEncryptError.invalidArchive("bad link target length")
            }
            return base + 2 + targetLength
        }
    }

    /// Checks a stored path and splits off its last component. A path must be relative, with
    /// every component non-empty, without NUL, and never "." or "..".
    static func split(_ path: [UInt8]) throws -> (parent: ArraySlice<UInt8>, name: ArraySlice<UInt8>) {
        guard (1...maxPathLength).contains(path.count) else { throw OpenEncryptError.invalidArchive("bad path length") }
        guard path[0] != slash else { throw OpenEncryptError.invalidArchive("absolute path") }
        for component in path.split(separator: slash, omittingEmptySubsequences: false) {
            guard !component.isEmpty else { throw OpenEncryptError.invalidArchive("empty path component") }
            guard !component.contains(0) else { throw OpenEncryptError.invalidArchive("NUL in a name") }
            guard !component.elementsEqual([dot]), !component.elementsEqual([dot, dot]) else {
                throw OpenEncryptError.invalidArchive("path leaves its folder")
            }
        }
        let cut = path.lastIndex(of: slash)
        return cut.map { (path[..<$0], path[($0 + 1)...]) } ?? (path[0..<0], path[...])
    }

    static func display(_ path: some Collection<UInt8>) -> String {
        String(decoding: path, as: UTF8.self)
    }

    /// Walks the folder once without reading any content: rejects anything that can't be
    /// archived before a key is derived, and returns the archive's exact length for progress.
    static func archiveLength(root: Int32, isCancelled: () -> Bool) throws -> UInt64 {
        let walker = try TreeWalker(root: root)
        var total: UInt64 = 1 // end marker
        while let entry = try walker.next() {
            if isCancelled() { throw OpenEncryptError.cancelled }
            total += UInt64(5 + entry.path.count)
            switch entry.type {
            case .file: total += 8 + UInt64(entry.info.st_size)
            case .symlink: total += UInt64(2 + entry.target.count)
            case .directory, .end: break
            }
        }
        return total
    }
}

private func le16(_ value: UInt16) -> [UInt8] { [UInt8(value & 0xFF), UInt8(value >> 8)] }

private func readLE16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
    UInt16(bytes[offset]) | UInt16(bytes[offset + 1]) << 8
}

private func readLE64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
    (0..<8).reduce(0) { $0 | UInt64(bytes[offset + $1]) << (8 * UInt64($1)) }
}

private func errorText(_ code: Int32 = errno) -> String { String(cString: strerror(code)) }

/// Appends to a buffer of plaintext; when it has to grow, the old storage is wiped first
/// instead of being freed with its contents intact.
private func appendWiping(_ buffer: inout [UInt8], _ bytes: [UInt8]) {
    if buffer.count + bytes.count > buffer.capacity {
        var grown: [UInt8] = []
        grown.reserveCapacity(max(2 * buffer.capacity, buffer.count + bytes.count, 4096))
        grown += buffer
        wipe(&buffer)
        buffer = grown
    }
    buffer += bytes
}

// MARK: - Encrypting

/// Walks a folder in pre-order without following symbolic links. Names are sorted bytewise,
/// so the same tree always gives the same archive. Every path is opened relative to the
/// root with O_NOFOLLOW_ANY and O_RESOLVE_BENEATH, so a folder swapped for a link while
/// it's being read can't redirect the walk elsewhere.
final class TreeWalker {
    struct Entry {
        var type: FolderArchive.EntryType
        var path: [UInt8]
        var info: stat
        var target: [UInt8] = []
        var mode: UInt16 { UInt16(info.st_mode & 0o777) }
    }

    private struct Child {
        var name: [UInt8]
        var info: stat
        var target: [UInt8]
    }

    private struct Frame {
        var path: [UInt8]
        var children: [Child]
        var next = 0
    }

    private let root: Int32
    private var stack: [Frame] = []
    private var linkBytes = 0

    /// `root` stays owned by the caller.
    init(root: Int32) throws {
        self.root = root
        stack = [Frame(path: [], children: try list([]))]
    }

    func next() throws -> Entry? {
        while let top = stack.indices.last {
            guard stack[top].next < stack[top].children.count else {
                stack.removeLast()
                continue
            }
            let child = stack[top].children[stack[top].next]
            stack[top].next += 1
            let parent = stack[top].path
            let path = parent.isEmpty ? child.name : parent + [FolderArchive.slash] + child.name
            guard path.count <= FolderArchive.maxPathLength else {
                throw OpenEncryptError.unsupportedItem(
                    "the path of “\(FolderArchive.display(child.name))” inside it is longer than 1,023 bytes")
            }
            switch child.info.st_mode & S_IFMT {
            case S_IFDIR:
                stack.append(Frame(path: path, children: try list(path)))
                return Entry(type: .directory, path: path, info: child.info)
            case S_IFREG:
                return Entry(type: .file, path: path, info: child.info)
            case S_IFLNK:
                linkBytes += 4 + path.count + child.target.count
                guard linkBytes <= FolderArchive.maxDeferredLinkBytes else {
                    throw OpenEncryptError.unsupportedItem("it holds more symbolic links than can be restored")
                }
                return Entry(type: .symlink, path: path, info: child.info, target: child.target)
            default:
                throw OpenEncryptError.unsupportedItem(
                    "“\(FolderArchive.display(path))” is a pipe, socket or device, not a file")
            }
        }
        return nil
    }

    private func list(_ path: [UInt8]) throws -> [Child] {
        // A fresh descriptor even for the root: a dup would share its read position.
        let (fd, openError) = path.isEmpty
            ? (openat(root, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC), errno)
            : callWithCPath(path) { openat(root, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_RESOLVE_BENEATH | O_CLOEXEC) }
        guard fd >= 0 else { throw unreadable(path, openError) }
        guard let directory = fdopendir(fd) else {
            let failure = errno
            close(fd)
            throw unreadable(path, failure)
        }
        defer { closedir(directory) }
        let parent = dirfd(directory)

        var children: [Child] = []
        while true {
            errno = 0
            guard let entry = readdir(directory) else {
                if errno != 0 { throw unreadable(path, errno) }
                break
            }
            let length = Int(entry.pointee.d_namlen)
            let name = withUnsafeBytes(of: &entry.pointee.d_name) { Array($0.prefix(length)) }
            if name == [FolderArchive.dot] || name == [FolderArchive.dot, FolderArchive.dot] { continue }

            var info = stat()
            let (status, statError) = callWithCPath(name) { fstatat(parent, $0, &info, AT_SYMLINK_NOFOLLOW) }
            guard status == 0 else {
                if statError == ENOENT { continue } // deleted while the folder was being listed
                throw unreadable(path.isEmpty ? name : path + [FolderArchive.slash] + name, statError)
            }
            var target: [UInt8] = []
            if info.st_mode & S_IFMT == S_IFLNK {
                var buffer = [CChar](repeating: 0, count: FolderArchive.maxLinkTargetLength + 1)
                let count = withCPath(name) { readlinkat(parent, $0, &buffer, buffer.count) }
                guard count > 0, count <= FolderArchive.maxLinkTargetLength else {
                    throw OpenEncryptError.unsupportedItem(
                        "the symbolic link “\(FolderArchive.display(name))” can't be read")
                }
                target = buffer[0..<count].map { UInt8(bitPattern: $0) }
            }
            children.append(Child(name: name, info: info, target: target))
        }
        children.sort { $0.name.lexicographicallyPrecedes($1.name) }
        return children
    }

    private func unreadable(_ path: [UInt8], _ code: Int32) -> OpenEncryptError {
        path.isEmpty ? .unreadable(errorText(code))
            : .unreadable("“\(FolderArchive.display(path))”: \(errorText(code))")
    }
}

/// Produces a folder's archive on demand, one read at a time.
final class FolderArchiveStream {
    private let root: Int32
    private let walker: TreeWalker
    private var pending: [UInt8] = []
    private var pendingOffset = 0
    private var file: FileHandleFD?
    private var filePath: [UInt8] = []
    private var remaining: UInt64 = 0
    private var ended = false

    /// `root` stays owned by the caller.
    init(root: Int32) throws {
        self.root = root
        walker = try TreeWalker(root: root)
    }

    /// Returns exactly `count` bytes, or fewer only at the end of the archive.
    func read(upTo count: Int) throws -> Data {
        var out = Data(count: count)
        var filled = 0
        do {
            try fill(&out, count: count, filled: &filled)
        } catch {
            out.wipe()
            throw error
        }
        if filled < count { out.count = filled }
        return out
    }

    private func fill(_ out: inout Data, count: Int, filled: inout Int) throws {
        try out.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            while filled < count {
                if pendingOffset < pending.count {
                    let n = min(pending.count - pendingOffset, count - filled)
                    pending.withUnsafeBytes { source in
                        buffer.baseAddress!.advanced(by: filled)
                            .copyMemory(from: source.baseAddress!.advanced(by: pendingOffset), byteCount: n)
                    }
                    pendingOffset += n
                    filled += n
                    if pendingOffset == pending.count {
                        wipe(&pending)
                        pending = []
                        pendingOffset = 0
                    }
                } else if let file {
                    guard remaining > 0 else {
                        file.close()
                        self.file = nil
                        continue
                    }
                    let want = Int(min(remaining, UInt64(count - filled)))
                    let n = try file.read(into: UnsafeMutableRawBufferPointer(rebasing: buffer[filled..<(filled + want)]))
                    guard n > 0 else {
                        throw OpenEncryptError.unreadable(
                            "“\(FolderArchive.display(filePath))” got shorter while it was being read")
                    }
                    remaining -= UInt64(n)
                    filled += n
                } else if ended {
                    break
                } else {
                    try advance()
                }
            }
        }
    }

    func close() {
        file?.close()
        file = nil
        wipe(&pending)
    }

    private func advance() throws {
        guard let entry = try walker.next() else {
            pending = FolderArchive.encodeHeader(.end, mode: 0, path: [])
            ended = true
            return
        }
        switch entry.type {
        case .directory, .end:
            pending = FolderArchive.encodeHeader(.directory, mode: entry.mode, path: entry.path)
        case .symlink:
            pending = FolderArchive.encodeHeader(.symlink, mode: entry.mode, path: entry.path, target: entry.target)
        case .file:
            let (fd, openError) = callWithCPath(entry.path) {
                openat(root, $0, O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_RESOLVE_BENEATH | O_CLOEXEC)
            }
            guard fd >= 0 else {
                throw OpenEncryptError.unreadable("“\(FolderArchive.display(entry.path))”: \(errorText(openError))")
            }
            let handle = FileHandleFD(adopting: fd)
            let info = try handle.status()
            // The name must still refer to the regular file that was listed.
            guard info.st_mode & S_IFMT == S_IFREG, info.st_dev == entry.info.st_dev, info.st_ino == entry.info.st_ino
            else {
                handle.close()
                throw OpenEncryptError.unreadable(
                    "“\(FolderArchive.display(entry.path))” was replaced while the folder was being read")
            }
            file = handle
            filePath = entry.path
            remaining = UInt64(info.st_size) // a file that grows meanwhile is read up to this size
            pending = FolderArchive.encodeHeader(.file, mode: entry.mode, path: entry.path, size: remaining)
        }
    }
}

// MARK: - Decrypting

/// Recreates a folder from its archive inside `root`, a new, empty, private folder.
///
/// Every chunk is authenticated before it reaches `consume`, and the caller only moves the
/// folder into place after the final chunk. On top of that, the archive itself is treated
/// as hostile:
///
/// - Paths must be relative, with no empty, "." or ".." components and no NUL bytes,
///   and fit the length limits.
/// - An item's parent must be a folder created earlier from the same archive. Parents are
///   opened with O_NOFOLLOW_ANY and O_RESOLVE_BENEATH, so the kernel refuses any path that
///   passes through a symbolic link or leaves `root`.
/// - Folders are made with `mkdirat`, files with O_CREAT | O_EXCL | O_NOFOLLOW, links
///   with `symlinkat`: none of them ever opens or replaces something that exists, so a
///   duplicate name (including one that differs only in case or Unicode form on a volume
///   that ignores those) fails.
/// - Symbolic links are created last, after every file is written and closed, so nothing
///   is ever written through one.
///
/// Restored items are private to the user: folders 0700, files 0600, or 0700 when the
/// stored mode has an execute bit. Set-ID and sticky bits are never restored.
final class FolderExtractor {
    private var root: Int32
    private let quarantine: [UInt8]?
    private var header: [UInt8] = []
    private var file: FileHandleFD?
    private var fileIsExecutable = false
    private var remaining: UInt64 = 0
    private var ended = false
    /// Deferred links, packed: LE16 path length, path, LE16 target length, target.
    private var links: [UInt8] = []
    private var cachedParent: (path: [UInt8], fd: Int32)?

    init(root url: URL, quarantine: [UInt8]?) throws {
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw OpenEncryptError.writeFailed(errorText()) }
        root = fd
        self.quarantine = quarantine
        header.reserveCapacity(FolderArchive.maxHeaderLength) // never reallocated, so wiping it is enough
        if let quarantine { FileHygiene.setAttribute(fd: fd, name: FileHygiene.quarantineAttribute, value: quarantine) }
    }

    deinit { close() }

    func consume(_ data: Data) throws {
        try data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            var offset = 0
            while offset < bytes.count {
                guard !ended else { throw OpenEncryptError.invalidArchive("data after the end") }
                if let file {
                    let n = Int(min(remaining, UInt64(bytes.count - offset)))
                    try file.write(UnsafeRawBufferPointer(rebasing: bytes[offset..<(offset + n)]))
                    offset += n
                    remaining -= UInt64(n)
                    if remaining == 0 { try finishFile() }
                    continue
                }
                let needed = try FolderArchive.headerLength(header)
                if header.count < needed {
                    let take = min(needed - header.count, bytes.count - offset)
                    header.append(contentsOf: bytes[offset..<(offset + take)])
                    offset += take
                }
                if header.count == needed, try FolderArchive.headerLength(header) == needed {
                    try create(header)
                    wipe(&header)
                    header.removeAll(keepingCapacity: true)
                }
            }
        }
    }

    /// Checks that the archive ended cleanly, then creates the symbolic links.
    func finish() throws {
        guard ended, file == nil, header.isEmpty else {
            throw OpenEncryptError.invalidArchive("it ends in the middle of an item")
        }
        defer { wipe(&links) }
        var offset = 0
        while offset < links.count {
            let pathLength = Int(readLE16(links, offset))
            var path = Array(links[(offset + 2)..<(offset + 2 + pathLength)])
            defer { wipe(&path) }
            offset += 2 + pathLength
            let targetLength = Int(readLE16(links, offset))
            let target = links[(offset + 2)..<(offset + 2 + targetLength)]
            offset += 2 + targetLength

            let (parent, name) = try FolderArchive.split(path)
            let parentFD = try openParent(parent)
            let (created, error) = withCPath(target) { target in callWithCPath(name) { symlinkat(target, parentFD, $0) } }
            guard created == 0 else { throw creationError(error) }
        }
        closeCachedParent()
    }

    func close() {
        file?.close()
        file = nil
        closeCachedParent()
        if root >= 0 { Darwin.close(root) }
        root = -1
        wipe(&header)
        wipe(&links)
    }

    private func create(_ header: [UInt8]) throws {
        let type = FolderArchive.EntryType(rawValue: header[0])! // checked by headerLength
        if type == .end {
            ended = true
            return
        }
        let mode = readLE16(header, 1)
        let pathLength = Int(readLE16(header, 3))
        var path = Array(header[5..<(5 + pathLength)])
        defer { wipe(&path) }
        let (parent, name) = try FolderArchive.split(path)
        let parentFD = try openParent(parent)

        switch type {
        case .end:
            break
        case .directory:
            let (made, error) = callWithCPath(name) { mkdirat(parentFD, $0, 0o700) }
            guard made == 0 else { throw creationError(error) }
            if let quarantine {
                let (fd, openError) = callWithCPath(name) { openat(parentFD, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
                guard fd >= 0 else { throw OpenEncryptError.writeFailed(errorText(openError)) }
                FileHygiene.setAttribute(fd: fd, name: FileHygiene.quarantineAttribute, value: quarantine)
                Darwin.close(fd)
            }
        case .file:
            let (fd, error) = callWithCPath(name) {
                openat(parentFD, $0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            }
            guard fd >= 0 else { throw creationError(error) }
            file = FileHandleFD(adopting: fd)
            fileIsExecutable = mode & 0o111 != 0
            remaining = readLE64(header, 5 + pathLength)
            if remaining == 0 { try finishFile() }
        case .symlink:
            let targetLength = Int(readLE16(header, 5 + pathLength))
            let target = header[(5 + pathLength + 2)...]
            guard !target.contains(0) else { throw OpenEncryptError.invalidArchive("NUL in a link target") }
            guard links.count + 4 + pathLength + targetLength <= FolderArchive.maxDeferredLinkBytes else {
                throw OpenEncryptError.invalidArchive("too many symbolic links")
            }
            var record = le16(UInt16(pathLength)) + path + le16(UInt16(targetLength)) + target
            appendWiping(&links, record)
            wipe(&record)
        }
    }

    private func finishFile() throws {
        guard let file else { return }
        FileHygiene.removeExtendedAttributes(fd: file.fd)
        if let quarantine { FileHygiene.setAttribute(fd: file.fd, name: FileHygiene.quarantineAttribute, value: quarantine) }
        guard fchmod(file.fd, fileIsExecutable ? 0o700 : 0o600) == 0 else {
            throw OpenEncryptError.writeFailed(errorText())
        }
        // Not flushed file by file: an fsync per item would make large folders crawl, and the
        // .oenc is untouched, so a crash right after restoring loses nothing.
        file.close()
        self.file = nil
    }

    /// Opens the folder an item goes into. It must be a real folder under `root`, reached
    /// without passing through any symbolic link.
    private func openParent(_ parent: ArraySlice<UInt8>) throws -> Int32 {
        if parent.isEmpty { return root }
        if let cachedParent, cachedParent.path.elementsEqual(parent) { return cachedParent.fd }
        closeCachedParent()
        let (fd, error) = callWithCPath(parent) {
            openat(root, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_RESOLVE_BENEATH | O_CLOEXEC)
        }
        guard fd >= 0 else {
            switch error {
            case ENOENT, ENOTDIR, ELOOP, ENOTCAPABLE:
                throw OpenEncryptError.invalidArchive("an item isn't inside a folder from the archive")
            default:
                throw OpenEncryptError.writeFailed(errorText(error))
            }
        }
        cachedParent = (Array(parent), fd)
        return fd
    }

    private func closeCachedParent() {
        if var cachedParent {
            Darwin.close(cachedParent.fd)
            wipe(&cachedParent.path)
        }
        cachedParent = nil
    }

    private func creationError(_ code: Int32) -> OpenEncryptError {
        code == EEXIST ? .invalidArchive("two items have the same name") : .writeFailed(errorText(code))
    }
}
