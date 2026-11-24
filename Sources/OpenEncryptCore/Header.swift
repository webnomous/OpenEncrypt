import Foundation

/// Argon2id cost parameters, stored in every file so decryption never has to guess.
public struct KDFParameters: Equatable, Sendable {
    public var memoryKiB: UInt32
    public var iterations: UInt32
    public var lanes: UInt32

    public init(memoryKiB: UInt32, iterations: UInt32, lanes: UInt32) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.lanes = lanes
    }

    /// 2 GiB of memory, 4 passes, 4 lanes.
    public static let standard = KDFParameters(memoryKiB: 2_097_152, iterations: 4, lanes: 4)

    // Upper bounds accepted when reading a file, so a hostile header can't exhaust the machine.
    static let maxMemoryKiB: UInt32 = 4_194_304 // 4 GiB
    static let maxIterations: UInt32 = 16
    static let maxLanes: UInt32 = 64
}

/// The fixed 60-byte file header (format version 1). All integers are little-endian.
///
///     offset  size  field
///      0       8    magic  4F 45 4E 43 0D 0A 1A 0A  ("OENC\r\n\x1a\n")
///      8       1    format version (1)
///      9       1    cipher suite (1 = AES-256-GCM inside ChaCha20-Poly1305)
///     10       1    KDF (1 = Argon2id v1.3)
///     11       1    reserved (0)
///     12       4    Argon2 memory in KiB
///     16       4    Argon2 iterations
///     20       4    Argon2 lanes
///     24       4    chunk size in bytes
///     28      32    random salt
///
/// The header contains no names, dates, usernames, hostnames or device identifiers.
public struct Header: Equatable, Sendable {
    public static let size = 60
    public static let magic: [UInt8] = [0x4F, 0x45, 0x4E, 0x43, 0x0D, 0x0A, 0x1A, 0x0A]
    public static let formatVersion: UInt8 = 1
    static let cipherSuite: UInt8 = 1
    static let kdfArgon2id: UInt8 = 1
    public static let defaultChunkSize: UInt32 = 1 << 20
    static let saltSize = 32

    public var kdf: KDFParameters
    public var salt: [UInt8]
    public var chunkSize: UInt32

    public init(kdf: KDFParameters, salt: [UInt8], chunkSize: UInt32 = Header.defaultChunkSize) {
        self.kdf = kdf
        self.salt = salt
        self.chunkSize = chunkSize
    }

    /// A header with a fresh random salt from the system CSPRNG.
    public static func random(kdf: KDFParameters = .standard) -> Header {
        Header(kdf: kdf, salt: randomBytes(saltSize))
    }

    public func encoded() -> [UInt8] {
        var bytes = Self.magic
        bytes += [Self.formatVersion, Self.cipherSuite, Self.kdfArgon2id, 0]
        bytes += le32(kdf.memoryKiB) + le32(kdf.iterations) + le32(kdf.lanes) + le32(chunkSize)
        bytes += salt
        return bytes
    }

    public static func parse(_ bytes: [UInt8]) throws -> Header {
        guard bytes.count >= size, Array(bytes[0..<8]) == magic else { throw OpenEncryptError.notEncrypted }
        guard bytes[8] == formatVersion else { throw OpenEncryptError.unsupportedVersion }
        guard bytes[9] == cipherSuite else { throw OpenEncryptError.invalidHeader("cipher suite") }
        guard bytes[10] == kdfArgon2id else { throw OpenEncryptError.invalidHeader("key derivation") }
        guard bytes[11] == 0 else { throw OpenEncryptError.invalidHeader("reserved byte") }

        let kdf = KDFParameters(
            memoryKiB: readLE32(bytes, 12), iterations: readLE32(bytes, 16), lanes: readLE32(bytes, 20)
        )
        guard (1...KDFParameters.maxLanes).contains(kdf.lanes) else { throw OpenEncryptError.invalidHeader("lanes") }
        guard (1...KDFParameters.maxIterations).contains(kdf.iterations) else {
            throw OpenEncryptError.invalidHeader("iterations")
        }
        guard kdf.memoryKiB >= 8 * kdf.lanes, kdf.memoryKiB <= KDFParameters.maxMemoryKiB else {
            throw OpenEncryptError.invalidHeader("memory")
        }
        let chunkSize = readLE32(bytes, 24)
        guard chunkSize >= 4096, chunkSize <= 1 << 26, chunkSize & (chunkSize - 1) == 0 else {
            throw OpenEncryptError.invalidHeader("chunk size")
        }
        return Header(kdf: kdf, salt: Array(bytes[28..<60]), chunkSize: chunkSize)
    }
}

func readLE32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8 | UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
}

/// Bytes from the system CSPRNG (arc4random_buf, kernel-seeded).
func randomBytes(_ count: Int) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: count)
    bytes.withUnsafeMutableBytes { arc4random_buf($0.baseAddress, count) }
    return bytes
}
