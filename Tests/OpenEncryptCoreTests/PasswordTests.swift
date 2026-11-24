import Testing
import OpenEncryptCore

struct PasswordTests {
    @Test func generatedPasswordsAreLongRandomAndReadable() {
        let a = PasswordGenerator.generate()
        let b = PasswordGenerator.generate()
        #expect(a.wholeMatch(of: /([a-z2-9]{5}-){5}[a-z2-9]{5}/) != nil)
        #expect(!a.contains { "01lo".contains($0) })
        #expect(a != b)
        #expect(PasswordGenerator.entropyBits == 150)
        #expect(PasswordStrength.estimate(a).level == .excellent)
    }

    @Test func shortPasswordsAreRejected() {
        #expect(PasswordStrength.estimate("").level == .tooShort)
        #expect(PasswordStrength.estimate("Tr0ub4dor&3").level == .tooShort)
        #expect(PasswordStrength.minimumLength == 12)
    }

    @Test func repetitiveAndCommonPasswordsAreWeak() {
        #expect(PasswordStrength.estimate("aaaaaaaaaaaaaaaa").level == .weak)
        #expect(PasswordStrength.estimate("abcdefghijklmnop").level == .weak)
        #expect(PasswordStrength.estimate("password12345678").level == .weak)
    }

    @Test func longPassphrasesAreStrong() {
        #expect(PasswordStrength.estimate("correct horse battery staple").level >= .strong)
    }

    @Test func addingCharactersNeverLowersTheEstimate() {
        var text = ""
        var previous = 0.0
        for c in "q7#Vx!m2Lp9$wZr4" {
            text.append(c)
            let bits = PasswordStrength.estimate(text).bits
            #expect(bits >= previous)
            previous = bits
        }
    }
}
