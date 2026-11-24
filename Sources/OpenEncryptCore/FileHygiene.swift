import Darwin
import Foundation

/// Removes identifying traces from files OpenEncrypt writes.
public enum FileHygiene {
    /// Every encrypted file gets this creation/modification date (1980-01-01 00:00:00 UTC,
    /// the earliest date ZIP and FAT can store), so timestamps reveal nothing about when
    /// or where a file was encrypted.
    public static let neutralDate = Date(timeIntervalSince1970: 315_532_800)

    private static let nameAlphabet = Array("abcdefghijkmnpqrstuvwxyz23456789".utf8)

    /// A random 20-character name (100 bits) with the `.oenc` extension.
    static func randomFileName() -> String {
        let bytes = randomBytes(20)
        let chars = bytes.map { nameAlphabet[Int($0 & 31)] } // 256 is a multiple of 32: unbiased
        return String(decoding: chars, as: UTF8.self) + ".oenc"
    }

    /// Strips every extended attribute (quarantine, provenance, Finder info, download
    /// source, tags, ...) from an open file.
    static func removeExtendedAttributes(fd: Int32) {
        let size = flistxattr(fd, nil, 0, XATTR_SHOWCOMPRESSION)
        guard size > 0 else { return }
        var buffer = [CChar](repeating: 0, count: size)
        let read = flistxattr(fd, &buffer, size, XATTR_SHOWCOMPRESSION)
        guard read > 0 else { return }
        var start = 0
        for i in 0..<read where buffer[i] == 0 {
            let name = buffer[start..<i].withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
            _ = fremovexattr(fd, name, XATTR_SHOWCOMPRESSION)
            start = i + 1
        }
    }

    public static let quarantineAttribute = "com.apple.quarantine"
    public static let provenanceAttribute = "com.apple.provenance"

    public static func hasAttribute(path: String, name: String) -> Bool {
        getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW) >= 0
    }

    static func attributeValue(path: String, name: String) -> [UInt8]? {
        let size = getxattr(path, name, nil, 0, 0, 0)
        guard size > 0 else { return nil }
        var value = [UInt8](repeating: 0, count: size)
        guard getxattr(path, name, &value, size, 0, 0) == size else { return nil }
        return value
    }

    static func setAttribute(fd: Int32, name: String, value: [UInt8]) {
        _ = fsetxattr(fd, name, value, value.count, 0, 0)
    }

    /// Sets creation, modification and access dates to `neutralDate`.
    static func neutralizeDates(_ url: URL) throws {
        var values = URLResourceValues()
        values.creationDate = neutralDate
        values.contentModificationDate = neutralDate
        values.contentAccessDate = neutralDate
        var mutable = url
        try mutable.setResourceValues(values)
    }

    /// Makes a stored file name safe to create inside the output folder: no path
    /// separators, no control characters, never "." or "..", at most 255 UTF-8 bytes.
    public static func sanitizedFileName(_ raw: String) -> String {
        var scalars = String.UnicodeScalarView()
        // Drops control characters and invisible format characters (bidi overrides such as
        // U+202E, zero-width spaces), which can disguise a name's real extension.
        for scalar in raw.unicodeScalars
        where scalar.value >= 0x20 && scalar.value != 0x7F && scalar.properties.generalCategory != .format {
            scalars.append(scalar == "/" || scalar == ":" ? "_" : scalar)
        }
        var name = String(scalars).trimmingCharacters(in: .whitespaces)
        while name.utf8.count > 255 { name.removeLast() }
        if name.isEmpty || name == "." || name == ".." { name = "Decrypted file" }
        return name
    }

    /// "name.ext" -> "name 2.ext", "name 3.ext", ...
    static func numberedVariant(of name: String, number: Int) -> String {
        let base = (name as NSString).deletingPathExtension
        let ext = (name as NSString).pathExtension
        let stem = base.isEmpty ? name : base
        return ext.isEmpty || base.isEmpty ? "\(stem) \(number)" : "\(stem) \(number).\(ext)"
    }
}
