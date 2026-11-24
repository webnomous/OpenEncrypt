import Foundation
import Testing
@testable import OpenEncryptCore

struct ContainerTests {
    static let fastKDF = KDFParameters(memoryKiB: 64, iterations: 1, lanes: 1)

    static func header(salt: UInt8 = 9) -> Header {
        Header(kdf: fastKDF, salt: [UInt8](repeating: salt, count: 32), chunkSize: 1 << 20)
    }

    static func cipher(_ password: String = "correct horse", header: Header = header()) throws -> ChunkCipher {
        try ChunkCipher(password: SecureBytes(password), header: header)
    }

    @Test func standardParametersAreTheStrongDefaults() {
        #expect(KDFParameters.standard == KDFParameters(memoryKiB: 2_097_152, iterations: 4, lanes: 4))
    }

    @Test func headerRoundTrips() throws {
        let h = Self.header()
        let bytes = h.encoded()
        #expect(bytes.count == Header.size)
        #expect(Header.size == 60)
        #expect(Array(bytes[0..<8]) == [0x4F, 0x45, 0x4E, 0x43, 0x0D, 0x0A, 0x1A, 0x0A])
        #expect(try Header.parse(bytes) == h)
    }

    @Test func headerRejectsGarbage() {
        var bytes = Self.header().encoded()
        #expect(throws: OpenEncryptError.notEncrypted) { try Header.parse(Array(bytes[0..<20])) }

        var badMagic = bytes; badMagic[0] = 0
        #expect(throws: OpenEncryptError.notEncrypted) { try Header.parse(badMagic) }

        var badVersion = bytes; badVersion[8] = 2
        #expect(throws: OpenEncryptError.unsupportedVersion) { try Header.parse(badVersion) }

        // Hostile cost parameters must be rejected before any memory is allocated.
        bytes.replaceSubrange(12..<16, with: le32(UInt32.max))
        #expect(throws: OpenEncryptError.self) { try Header.parse(bytes) }

        var zeroLanes = Self.header().encoded(); zeroLanes.replaceSubrange(20..<24, with: le32(0))
        #expect(throws: OpenEncryptError.self) { try Header.parse(zeroLanes) }

        var oddChunk = Self.header().encoded(); oddChunk.replaceSubrange(24..<28, with: le32(12345))
        #expect(throws: OpenEncryptError.self) { try Header.parse(oddChunk) }
    }

    @Test func chunkRoundTripAddsThirtyTwoBytes() throws {
        let c = try Self.cipher()
        let plaintext = Data(patternBytes(5000))
        let sealed = try c.seal(plaintext, index: 3, final: false)
        #expect(sealed.count == plaintext.count + ChunkCipher.overhead)
        #expect(ChunkCipher.overhead == 32)
        #expect(try c.open(sealed, index: 3, final: false) == plaintext)
    }

    @Test func chunkAuthenticationFailures() throws {
        let c = try Self.cipher()
        let sealed = try c.seal(Data(patternBytes(100)), index: 1, final: true)

        #expect(throws: OpenEncryptError.authenticationFailed) { try c.open(sealed, index: 2, final: true) }
        #expect(throws: OpenEncryptError.authenticationFailed) { try c.open(sealed, index: 1, final: false) }

        var flipped = sealed; flipped[10] ^= 0x01
        #expect(throws: OpenEncryptError.authenticationFailed) { try c.open(flipped, index: 1, final: true) }

        let wrongPassword = try Self.cipher("wrong horse")
        #expect(throws: OpenEncryptError.authenticationFailed) { try wrongPassword.open(sealed, index: 1, final: true) }

        let otherHeader = try Self.cipher(header: Self.header(salt: 10))
        #expect(throws: OpenEncryptError.authenticationFailed) { try otherHeader.open(sealed, index: 1, final: true) }

        #expect(throws: OpenEncryptError.authenticationFailed) { try c.open(Data([1, 2, 3]), index: 1, final: true) }
    }

    @Test func secureBytesNormalizesUnicode() {
        // "é" precomposed vs. "e" + combining acute must derive the same key.
        let composed = SecureBytes("caf\u{00E9}")
        let decomposed = SecureBytes("cafe\u{0301}")
        #expect(composed.withUnsafeBytes { Array($0) } == decomposed.withUnsafeBytes { Array($0) })
        #expect(SecureBytes("").count == 0)
    }

    @Test func publishedVectorsReproduce() {
        #expect(KnownAnswerTests.argon2id())
        #expect(KnownAnswerTests.aes256GCM())
        #expect(KnownAnswerTests.chacha20Poly1305())
        #expect(KnownAnswerTests.chunkRoundTrip())
        #expect(KnownAnswerTests.run())
    }
}
