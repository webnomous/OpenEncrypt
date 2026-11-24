import Testing
@testable import OpenEncryptCore

struct Blake2bTests {
    @Test func emptyInput512() {
        #expect(Blake2b.hash([], outputLength: 64).hex ==
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce")
    }

    @Test func abc512() {
        #expect(Blake2b.hash(Array("abc".utf8), outputLength: 64).hex ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
    }

    // Reference values produced by Python's hashlib.blake2b(patternBytes(n), digest_size=outLen).
    static let vectors: [(outLen: Int, msgLen: Int, hex: String)] = [
        (1, 0, "2e"), (1, 127, "ef"), (1, 128, "f1"), (1, 129, "16"), (1, 1000, "ce"),
        (32, 0, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
        (32, 127, "c9ae3859964b35f04c54b36d33cf299d7290ee621005d28e51598a943560aaaa"),
        (32, 128, "f0501d06597880592bc49234eef100ec1ff349058d0e9d9b753504e24af86dd6"),
        (32, 129, "a34a4e1e03c541dfbf3099c4b6c143c022ced65c28bd7e8a10e0a098461aecf0"),
        (32, 1000, "d62b6c768ce1afc8367e0498ab2f8e3f7c178c35b1429f14c4604b545d200f52"),
        (48, 0, "b32811423377f52d7862286ee1a72ee540524380fda1724a6f25d7978c6fd3244a6caf0498812673c5e05ef583825100"),
        (48, 128, "3daa7b258609037db94a2d79c7259a4653ea1356bb8bf064e7dc58aad9559d14398a85342c023bd7b968eaea5a0ee231"),
        (48, 1000, "3910b84a1fe7f38f69f3cf3b0a217a0ac1a8865dd72e74a315d615e475039f6a7b7299bbfe070081f141f544620926b8"),
        (64, 127, "71546bbf9110ad184cc60f2eb120fcfd9b4dbbca7a7f1270045b8a23a6a4f4330f65c1f030dd2f5fabc6c57617242c37cf427bd90407fac5b9deffd3ae888c39"),
        (64, 128, "2d9e329f42afa3601d646692b81c13e87fcaff5bf15972e9813d7373cb6d181f9599f4d513d4af4fd6ebd37497aceb29aba5ee23ed764d8510b552bd088814fb"),
        (64, 129, "47889df9eb4d717afc5019df5c6a83df00a0b8677395e078cd5778ace0f338a618e68b7d9afb065d9e6a01ccd31d109447e7fae771c3ee3e105709194122ba2b"),
        (64, 1000, "4bdd2c9cf31d797a81d245c989ffb7515143ca345c66f73087dd5c58bf642bf083ba16894eab79e3b08d5126404d833e7510271b50be36a7b7cbbb46f5c89fac"),
    ]

    @Test(arguments: vectors.indices)
    func matchesReference(_ i: Int) {
        let v = Self.vectors[i]
        #expect(Blake2b.hash(patternBytes(v.msgLen), outputLength: v.outLen).hex == v.hex)
    }

    @Test func incrementalEqualsOneShot() {
        let message = patternBytes(1000)
        for split in [0, 1, 64, 127, 128, 129, 256, 999, 1000] {
            var hasher = Blake2b(outputLength: 64)
            hasher.update(Array(message[..<split]))
            hasher.update(Array(message[split...]))
            #expect(hasher.finalize() == Blake2b.hash(message, outputLength: 64), "split at \(split)")
        }
    }
}
