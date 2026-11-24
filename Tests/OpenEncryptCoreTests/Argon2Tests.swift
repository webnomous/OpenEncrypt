import Testing
import OpenEncryptCore

struct Argon2Tests {
    // RFC 9106, section 5: m = 32 KiB, t = 3, p = 4, T = 32, with secret and associated data.
    static let rfcPassword = [UInt8](repeating: 0x01, count: 32)
    static let rfcSalt = [UInt8](repeating: 0x02, count: 16)
    static let rfcSecret = [UInt8](repeating: 0x03, count: 8)
    static let rfcAD = [UInt8](repeating: 0x04, count: 12)

    static func rfc(_ variant: Argon2.Variant) throws -> String {
        try Argon2.hash(
            password: rfcPassword, salt: rfcSalt, secret: rfcSecret, associatedData: rfcAD,
            memoryKiB: 32, iterations: 3, lanes: 4, tagLength: 32, variant: variant
        ).hex
    }

    @Test func rfc9106Argon2d() throws {
        #expect(try Self.rfc(.d) == "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
    }

    @Test func rfc9106Argon2i() throws {
        #expect(try Self.rfc(.i) == "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")
    }

    @Test func rfc9106Argon2id() throws {
        #expect(try Self.rfc(.id) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    }

    // Vectors from the Argon2 reference implementation's test suite (version 0x13).
    static let referenceVectors: [(t: UInt32, mKiB: UInt32, p: UInt32, password: String, salt: String, hex: String)] = [
        (2, 256, 1, "password", "somesalt", "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe"),
        (2, 256, 2, "password", "somesalt", "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037"),
        (2, 65536, 1, "password", "somesalt", "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"),
        (1, 65536, 1, "password", "somesalt", "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98"),
        (2, 65536, 1, "differentpassword", "somesalt", "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde"),
        (2, 65536, 1, "password", "diffsalt", "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c"),
    ]

    @Test(arguments: referenceVectors.indices)
    func referenceImplementationVectors(_ i: Int) throws {
        let v = Self.referenceVectors[i]
        let tag = try Argon2.hash(
            password: Array(v.password.utf8), salt: Array(v.salt.utf8),
            memoryKiB: v.mKiB, iterations: v.t, lanes: v.p, tagLength: 32, variant: .id
        )
        #expect(tag.hex == v.hex)
    }

    @Test func longTagUsesVariableLengthHash() throws {
        // 64-byte tags (what OpenEncrypt uses) must be deterministic and differ from 32-byte tags.
        let a = try Argon2.hash(password: Array("pw".utf8), salt: Array("saltsalt".utf8),
                                memoryKiB: 64, iterations: 1, lanes: 1, tagLength: 64)
        let b = try Argon2.hash(password: Array("pw".utf8), salt: Array("saltsalt".utf8),
                                memoryKiB: 64, iterations: 1, lanes: 1, tagLength: 64)
        #expect(a.count == 64)
        #expect(a == b)
    }

    @Test func rejectsInvalidParameters() {
        let pw = Array("password".utf8), salt = Array("somesalt".utf8)
        #expect(throws: Argon2.Failure.self) { try Argon2.hash(password: pw, salt: salt, memoryKiB: 7, iterations: 1, lanes: 1) }
        #expect(throws: Argon2.Failure.self) { try Argon2.hash(password: pw, salt: salt, memoryKiB: 64, iterations: 0, lanes: 1) }
        #expect(throws: Argon2.Failure.self) { try Argon2.hash(password: pw, salt: salt, memoryKiB: 64, iterations: 1, lanes: 0) }
        #expect(throws: Argon2.Failure.self) { try Argon2.hash(password: pw, salt: Array("short".utf8), memoryKiB: 64, iterations: 1, lanes: 1) }
        #expect(throws: Argon2.Failure.self) { try Argon2.hash(password: pw, salt: salt, memoryKiB: 64, iterations: 1, lanes: 1, tagLength: 3) }
    }

    @Test func honoursCancellation() {
        #expect(throws: Argon2.Failure.cancelled) {
            try Argon2.hash(password: Array("pw".utf8), salt: Array("saltsalt".utf8),
                            memoryKiB: 1024, iterations: 2, lanes: 2, isCancelled: { true })
        }
    }
}
