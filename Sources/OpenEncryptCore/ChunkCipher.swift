import CryptoKit
import Foundation

/// Seals and opens individual chunks with two independent 256-bit ciphers:
/// AES-256-GCM on the inside, ChaCha20-Poly1305 on the outside. Breaking the
/// encryption requires breaking both.
///
/// Keys: master = Argon2id(password, salt, header params, 64 bytes);
///       each cipher key = HKDF-SHA512(master, info = suite label).
/// Nonce (12 bytes) = chunk index (8 bytes LE) || 00 00 00 || final flag (00/01).
/// Associated data = the full 60-byte header, so any header change fails authentication.
/// A unique random salt per file gives every file unique keys, so counter nonces never repeat.
public struct ChunkCipher: Sendable {
    public static let overhead = 32 // two 16-byte authentication tags

    private let aesKey: SymmetricKey
    private let chachaKey: SymmetricKey
    private let associatedData: Data

    public init(password: SecureBytes, header: Header, isCancelled: () -> Bool = { false }) throws {
        var master: [UInt8]
        do {
            master = try Argon2.hash(
                password: password, salt: header.salt,
                memoryKiB: header.kdf.memoryKiB, iterations: header.kdf.iterations, lanes: header.kdf.lanes,
                tagLength: 64, variant: .id, isCancelled: isCancelled
            )
        } catch Argon2.Failure.cancelled {
            throw OpenEncryptError.cancelled
        } catch {
            throw OpenEncryptError.keyDerivationFailed
        }
        defer { wipe(&master) }

        let inputKey = SymmetricKey(data: master)
        aesKey = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: inputKey, info: Data("OpenEncrypt v1 AES-256-GCM".utf8), outputByteCount: 32
        )
        chachaKey = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: inputKey, info: Data("OpenEncrypt v1 ChaCha20-Poly1305".utf8), outputByteCount: 32
        )
        associatedData = Data(header.encoded())
    }

    static func nonce(index: UInt64, final: Bool) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 12)
        for i in 0..<8 { bytes[i] = UInt8(truncatingIfNeeded: index >> (8 * UInt64(i))) }
        bytes[11] = final ? 1 : 0
        return bytes
    }

    public func seal(_ plaintext: Data, index: UInt64, final: Bool) throws -> Data {
        let nonce = Self.nonce(index: index, final: final)
        let inner = try AES.GCM.seal(
            plaintext, using: aesKey, nonce: AES.GCM.Nonce(data: nonce), authenticating: associatedData
        )
        let outer = try ChaChaPoly.seal(
            Self.concatenate(inner.ciphertext, inner.tag), using: chachaKey,
            nonce: ChaChaPoly.Nonce(data: nonce), authenticating: associatedData
        )
        return Self.concatenate(outer.ciphertext, outer.tag)
    }

    /// CryptoKit hands back slices of a larger buffer (non-zero start index);
    /// return a fresh zero-based buffer so callers can index it normally.
    private static func concatenate(_ a: Data, _ b: Data) -> Data {
        var out = Data(capacity: a.count + b.count)
        out.append(a)
        out.append(b)
        return out
    }

    public func open(_ sealed: Data, index: UInt64, final: Bool) throws -> Data {
        guard sealed.count >= Self.overhead else { throw OpenEncryptError.authenticationFailed }
        let nonce = Self.nonce(index: index, final: final)
        do {
            let outerBox = try ChaChaPoly.SealedBox(
                nonce: ChaChaPoly.Nonce(data: nonce),
                ciphertext: sealed.prefix(sealed.count - 16), tag: sealed.suffix(16)
            )
            let inner = try ChaChaPoly.open(outerBox, using: chachaKey, authenticating: associatedData)
            let innerBox = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: inner.prefix(inner.count - 16), tag: inner.suffix(16)
            )
            return try AES.GCM.open(innerBox, using: aesKey, authenticating: associatedData)
        } catch {
            throw OpenEncryptError.authenticationFailed
        }
    }
}
