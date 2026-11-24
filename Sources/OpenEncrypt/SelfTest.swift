import OpenEncryptCore

/// Known-answer tests run at every launch (see KnownAnswerTests in the core). If the
/// cryptography doesn't reproduce the published reference outputs on this machine,
/// the app refuses to encrypt anything.
enum SelfTest {
    static func run() -> Bool { KnownAnswerTests.run() }
}
