import CryptoKit
import Foundation

/// Published test vectors, checked at every launch. If any primitive doesn't reproduce
/// its reference output on this machine, OpenEncrypt refuses to encrypt.
public enum KnownAnswerTests {
    public static func run() -> Bool {
        argon2id() && aes256GCM() && chacha20Poly1305() && chunkRoundTrip()
    }

    /// RFC 9106 section 5.3.
    static func argon2id() -> Bool {
        let tag = try? Argon2.hash(
            password: [UInt8](repeating: 1, count: 32), salt: [UInt8](repeating: 2, count: 16),
            secret: [UInt8](repeating: 3, count: 8), associatedData: [UInt8](repeating: 4, count: 12),
            memoryKiB: 32, iterations: 3, lanes: 4, tagLength: 32, variant: .id
        )
        return tag == bytes("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    }

    /// The GCM specification (McGrew & Viega), test case 16: 256-bit key, with AAD.
    static func aes256GCM() -> Bool {
        let key = SymmetricKey(data: bytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"))
        let plaintext = bytes("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                              + "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        let aad = bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        guard let nonce = try? AES.GCM.Nonce(data: bytes("cafebabefacedbaddecaf888")),
              let box = try? AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad) else { return false }
        return [UInt8](box.ciphertext) == bytes("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                                                + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
            && [UInt8](box.tag) == bytes("76fc6ece0f4e1768cddf8853bb2d551b")
    }

    /// RFC 8439 section 2.8.2.
    static func chacha20Poly1305() -> Bool {
        let key = SymmetricKey(data: (0x80...0x9f).map { UInt8($0) })
        let plaintext = Array("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let aad = bytes("50515253c0c1c2c3c4c5c6c7")
        guard let nonce = try? ChaChaPoly.Nonce(data: bytes("070000004041424344454647")),
              let box = try? ChaChaPoly.seal(plaintext, using: key, nonce: nonce, authenticating: aad) else { return false }
        return [UInt8](box.ciphertext) == bytes(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
            + "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7"
            + "bc3ff4def08e4b7a9de576d26586cec64b6116")
            && [UInt8](box.tag) == bytes("1ae10b594f09e26a7e902ecbd0600691")
    }

    /// The full two-layer construction: round trip, and a flipped bit must be rejected.
    static func chunkRoundTrip() -> Bool {
        let header = Header(kdf: KDFParameters(memoryKiB: 64, iterations: 1, lanes: 1),
                            salt: [UInt8](repeating: 7, count: 32))
        guard let cipher = try? ChunkCipher(password: SecureBytes("self-test"), header: header) else { return false }
        let message = Data("OpenEncrypt self-test".utf8)
        guard var sealed = try? cipher.seal(message, index: 1, final: true),
              (try? cipher.open(sealed, index: 1, final: true)) == message else { return false }
        sealed[0] ^= 1
        return (try? cipher.open(sealed, index: 1, final: true)) == nil
    }

    private static func bytes(_ hex: String) -> [UInt8] {
        var result: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            result.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return result
    }
}
