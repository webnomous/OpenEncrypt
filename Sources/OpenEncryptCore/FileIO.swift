import Darwin
import Foundation

/// Thin POSIX wrappers: explicit permissions, no implicit metadata, EINTR-safe.
final class FileHandleFD {
    let fd: Int32
    private var closed = false

    init(readingFrom path: String) throws {
        fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw OpenEncryptError.unreadable(String(cString: strerror(errno))) }
    }

    /// Creates a new file that must not already exist, readable only by its owner.
    init(creatingExclusively path: String) throws {
        fd = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw OpenEncryptError.writeFailed(String(cString: strerror(errno))) }
    }

    /// Takes ownership of an open descriptor.
    init(adopting fd: Int32) {
        self.fd = fd
    }

    func status() throws -> stat {
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw OpenEncryptError.unreadable(String(cString: strerror(errno))) }
        return info
    }

    /// Reads up to `count` bytes, stopping early only at end of file.
    func read(upTo count: Int) throws -> Data {
        var data = Data(count: count)
        let filled = try data.withUnsafeMutableBytes { try read(into: $0) }
        if filled < count { data.count = filled }
        return data
    }

    /// Fills `buffer`, stopping early only at end of file. Returns the number of bytes read.
    func read(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
        guard let base = buffer.baseAddress else { return 0 }
        var filled = 0
        while filled < buffer.count {
            let n = Darwin.read(fd, base + filled, buffer.count - filled)
            if n > 0 {
                filled += n
            } else if n == 0 {
                break
            } else if errno != EINTR {
                throw OpenEncryptError.unreadable(String(cString: strerror(errno)))
            }
        }
        return filled
    }

    func read(exactly count: Int) throws -> Data {
        let data = try read(upTo: count)
        guard data.count == count else { throw OpenEncryptError.truncated }
        return data
    }

    func write(_ data: Data) throws {
        try data.withUnsafeBytes { try write($0) }
    }

    func write(_ buffer: UnsafeRawBufferPointer) throws {
        guard let base = buffer.baseAddress else { return }
        var written = 0
        while written < buffer.count {
            let n = Darwin.write(fd, base + written, buffer.count - written)
            if n >= 0 {
                written += n
            } else if errno != EINTR {
                throw OpenEncryptError.writeFailed(String(cString: strerror(errno)))
            }
        }
    }

    func write(_ bytes: [UInt8]) throws { try write(Data(bytes)) }

    /// `full` asks the drive itself to flush its cache (F_FULLFSYNC), not just the OS.
    func sync(full: Bool = false) throws {
        if full && fcntl(fd, F_FULLFSYNC) == 0 { return }
        guard fsync(fd) == 0 else { throw OpenEncryptError.writeFailed(String(cString: strerror(errno))) }
    }

    func close() {
        guard !closed else { return }
        closed = true
        Darwin.close(fd)
    }

    deinit { close() }
}

extension Data {
    /// Best-effort zeroing of a plaintext buffer before it is released.
    mutating func wipe() {
        withUnsafeMutableBytes { buffer in
            if let base = buffer.baseAddress { memset_s(base, buffer.count, 0, buffer.count) }
        }
    }
}

/// Moves `source` (a file or a folder) to `directory/name` without ever replacing an
/// existing item. On a name clash it asks `nextName` for an alternative (attempt numbers
/// start at 2).
///
/// APFS and HFS+ support an atomic exclusive rename. exFAT, FAT32 and many network
/// volumes don't; there the final name is first reserved with an exclusive create (an
/// empty folder when moving a folder, which rename may replace).
func moveIntoPlace(
    _ source: URL, directory: URL, name: String,
    forceFallback: Bool = false, nextName: (Int) -> String
) throws -> URL {
    var info = stat()
    let isFolder = lstat(source.path, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR
    var candidate = name
    var exclusiveRename = !forceFallback
    var attempt = 1
    while attempt < 10_000 {
        let destination = directory.appendingPathComponent(candidate)
        if exclusiveRename {
            if renamex_np(source.path, destination.path, UInt32(RENAME_EXCL)) == 0 { return destination }
            if errno == ENOTSUP || errno == EINVAL {
                exclusiveRename = false
                continue
            }
        } else if reserve(destination.path, folder: isFolder) {
            if rename(source.path, destination.path) == 0 { return destination }
            let failure = errno
            if isFolder { rmdir(destination.path) } else { unlink(destination.path) }
            throw OpenEncryptError.writeFailed(String(cString: strerror(failure)))
        }
        guard errno == EEXIST else { throw OpenEncryptError.writeFailed(String(cString: strerror(errno))) }
        attempt += 1
        candidate = nextName(attempt)
    }
    throw OpenEncryptError.writeFailed("no free file name")
}

/// Creates an empty placeholder that fails with EEXIST if anything already has the name.
private func reserve(_ path: String, folder: Bool) -> Bool {
    if folder { return mkdir(path, 0o700) == 0 }
    let placeholder = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
    guard placeholder >= 0 else { return false }
    Darwin.close(placeholder)
    return true
}

/// Deletes a hidden temporary folder this process created, and everything in it. Works with
/// paths relative to the folder, so the 1024-byte limit on absolute paths never gets in the
/// way, and never passes through a symbolic link or leaves the folder. Returns false if
/// anything is left behind.
@discardableResult
func removeTemporaryFolder(_ url: URL) -> Bool {
    let root = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard root >= 0 else { return errno == ENOENT }
    let emptied = removeContents(of: root, at: [])
    close(root)
    return emptied && rmdir(url.path) == 0
}

private func removeContents(of root: Int32, at path: [UInt8]) -> Bool {
    let beneath = O_NOFOLLOW_ANY | O_RESOLVE_BENEATH
    let fd = path.isEmpty
        ? openat(root, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        : withCPath(path) { openat(root, $0, O_RDONLY | O_DIRECTORY | beneath | O_CLOEXEC) }
    guard fd >= 0 else { return false }
    guard let directory = fdopendir(fd) else {
        close(fd)
        return false
    }
    var children: [(name: [UInt8], isFolder: Bool)] = []
    while let entry = readdir(directory) {
        let length = Int(entry.pointee.d_namlen)
        let name = withUnsafeBytes(of: &entry.pointee.d_name) { Array($0.prefix(length)) }
        if name == [0x2E] || name == [0x2E, 0x2E] { continue }
        var info = stat()
        let isFolder = withCPath(name) { fstatat(dirfd(directory), $0, &info, AT_SYMLINK_NOFOLLOW) } == 0
            && info.st_mode & S_IFMT == S_IFDIR
        children.append((name, isFolder))
    }
    closedir(directory)

    var removedAll = true
    for child in children {
        var childPath = path.isEmpty ? child.name : path + [0x2F] + child.name
        if child.isFolder && !removeContents(of: root, at: childPath) { removedAll = false }
        let flags = (child.isFolder ? AT_REMOVEDIR : 0) | AT_SYMLINK_NOFOLLOW_ANY | AT_RESOLVE_BENEATH
        if withCPath(childPath, { unlinkat(root, $0, flags) }) != 0 { removedAll = false }
        wipe(&childPath)
    }
    return removedAll
}

/// Runs a system call on `bytes` as a C path and returns its result together with the
/// `errno` it left, captured before the temporary path buffer is released.
func callWithCPath<R>(_ bytes: some Collection<UInt8>, _ call: (UnsafePointer<CChar>) -> R) -> (result: R, error: Int32) {
    withCPath(bytes) { path in
        let result = call(path)
        return (result, errno)
    }
}

/// Calls `body` with `bytes` as a NUL-terminated C path.
func withCPath<R>(_ bytes: some Collection<UInt8>, _ body: (UnsafePointer<CChar>) throws -> R) rethrows -> R {
    var buffer = Array(bytes)
    buffer.append(0)
    defer { wipe(&buffer) }
    return try buffer.withUnsafeBufferPointer { pointer in
        try pointer.withMemoryRebound(to: CChar.self) { try body($0.baseAddress!) }
    }
}
