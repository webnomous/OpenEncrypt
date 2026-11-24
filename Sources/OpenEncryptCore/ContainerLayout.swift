import Foundation

/// Byte layout of an encrypted file:
///
///     [header: 60 bytes]
///     [chunk 0: metadata, 1024 bytes plaintext + 32 bytes tags]   never final
///     [chunk 1 ... N: content, chunkSize bytes each + 32]          chunk N is flagged final
///
/// The content is the file's bytes, or for a folder the `FolderArchive` entry stream.
/// The last content chunk holds 0...chunkSize bytes. An empty file is one empty final
/// chunk. A truncated, extended, or reordered file fails authentication because every
/// chunk's nonce encodes its index and whether it is the final one.
enum ContainerLayout {
    static let metadataSize = 1024
    static var sealedMetadataSize: Int { metadataSize + ChunkCipher.overhead }

    struct Content: Equatable {
        let chunks: UInt64
        let lastSealedLength: Int
        let plaintextSize: UInt64
    }

    static func encryptedSize(plaintextSize: UInt64, chunkSize: UInt32) -> UInt64 {
        let chunks = max(1, (plaintextSize + UInt64(chunkSize) - 1) / UInt64(chunkSize))
        return UInt64(Header.size + sealedMetadataSize) + plaintextSize + chunks * UInt64(ChunkCipher.overhead)
    }

    static func contentLayout(fileSize: UInt64, chunkSize: UInt32) throws -> Content {
        let prefix = UInt64(Header.size + sealedMetadataSize)
        let overhead = UInt64(ChunkCipher.overhead)
        guard fileSize >= prefix + overhead else { throw OpenEncryptError.truncated }
        let remaining = fileSize - prefix
        let sealedChunk = UInt64(chunkSize) + overhead
        let full = remaining / sealedChunk
        let rest = remaining % sealedChunk

        if rest == 0 {
            return Content(chunks: full, lastSealedLength: Int(sealedChunk),
                           plaintextSize: full * UInt64(chunkSize))
        }
        // The encryptor never writes an empty final chunk after full ones, so neither form of
        // a file's length is ambiguous.
        guard rest > overhead || (rest == overhead && full == 0) else { throw OpenEncryptError.truncated }
        return Content(chunks: full + 1, lastSealedLength: Int(rest),
                       plaintextSize: full * UInt64(chunkSize) + rest - overhead)
    }

    /// What the content chunks hold.
    enum ContentKind: UInt8, Equatable {
        /// The bytes of one regular file.
        case file = 1
        /// A folder or package, as a `FolderArchive` entry stream.
        case folder = 2
    }

    struct Metadata: Equatable {
        var kind: ContentKind
        var name: String
    }

    static let maxStoredNameLength = metadataSize - 3

    /// Metadata plaintext: 1-byte content kind, 2-byte little-endian name length, UTF-8
    /// name, zero padding to 1024 bytes. Padding hides the length of the original name.
    static func metadataBlock(kind: ContentKind, name: String) throws -> Data {
        var bytes = Array(name.utf8)
        if bytes.count > maxStoredNameLength { bytes = Array(bytes.prefix(maxStoredNameLength)) }
        var block = Data(count: metadataSize)
        block[0] = kind.rawValue
        block[1] = UInt8(bytes.count & 0xFF)
        block[2] = UInt8(bytes.count >> 8)
        block.replaceSubrange(3..<(3 + bytes.count), with: bytes)
        wipe(&bytes)
        return block
    }

    /// Rejects unknown kinds and non-zero padding, so every valid block has exactly one meaning.
    static func parseMetadata(_ block: Data) throws -> Metadata {
        var bytes = [UInt8](block)
        defer { wipe(&bytes) }
        guard bytes.count == metadataSize, let kind = ContentKind(rawValue: bytes[0]) else {
            throw OpenEncryptError.invalidHeader("metadata")
        }
        let length = Int(bytes[1]) | Int(bytes[2]) << 8
        guard length <= maxStoredNameLength, bytes[(3 + length)...].allSatisfy({ $0 == 0 }) else {
            throw OpenEncryptError.invalidHeader("metadata")
        }
        return Metadata(kind: kind, name: String(decoding: bytes[3..<(3 + length)], as: UTF8.self))
    }
}
