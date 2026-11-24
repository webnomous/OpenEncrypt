import Foundation

/// Generates passwords like `k7m2q-9xv4t-h3npa-wz8cd-r6fj2-e5ysb`:
/// 30 characters from a 32-symbol alphabet without look-alikes (0/o, 1/l), 150 bits.
public enum PasswordGenerator {
    private static let alphabet = Array("abcdefghijkmnpqrstuvwxyz23456789")
    public static let entropyBits = 150

    public static func generate() -> String {
        let bytes = randomBytes(30)
        var result = ""
        for (i, byte) in bytes.enumerated() {
            if i > 0 && i % 5 == 0 { result.append("-") }
            result.append(alphabet[Int(byte & 31)]) // 256 is a multiple of 32: unbiased
        }
        return result
    }
}

/// A deliberately conservative, offline password-strength estimate. It is a guide,
/// not a guarantee: a long random password or passphrase is what actually protects a file.
public enum PasswordStrength {
    public enum Level: Int, Comparable, Sendable {
        case tooShort, weak, fair, strong, excellent
        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
    }

    public static let minimumLength = 12

    private static let common = [
        "password", "passw0rd", "qwerty", "123456", "letmein", "welcome", "admin", "iloveyou",
        "monkey", "dragon", "football", "baseball", "sunshine", "princess", "trustno1", "abc123",
    ]

    public static func estimate(_ password: String) -> (bits: Double, level: Level) {
        let scalars = Array(password.unicodeScalars)
        guard !scalars.isEmpty else { return (0, .tooShort) }

        var pool = 0
        if scalars.contains(where: { ("a"..."z").contains($0) }) { pool += 26 }
        if scalars.contains(where: { ("A"..."Z").contains($0) }) { pool += 26 }
        if scalars.contains(where: { ("0"..."9").contains($0) }) { pool += 10 }
        if scalars.contains(where: { $0.isASCII && !CharacterSet.alphanumerics.contains($0) }) { pool += 33 }
        if scalars.contains(where: { !$0.isASCII }) { pool += 100 }

        // Repeated and sequential characters add little real entropy.
        var effectiveLength = 0.0
        for (i, scalar) in scalars.enumerated() {
            guard i > 0 else { effectiveLength += 1; continue }
            let delta = Int(scalar.value) - Int(scalars[i - 1].value)
            effectiveLength += delta == 0 ? 0.1 : abs(delta) == 1 ? 0.25 : 1
        }

        var bits = effectiveLength * log2(Double(max(pool, 2)))
        let lowered = password.lowercased()
        if common.contains(where: { lowered.contains($0) }) { bits = min(bits, 40) }

        let level: Level
        if password.count < minimumLength { level = .tooShort }
        else if bits < 50 { level = .weak }
        else if bits < 70 { level = .fair }
        else if bits < 100 { level = .strong }
        else { level = .excellent }
        return (bits, level)
    }
}
