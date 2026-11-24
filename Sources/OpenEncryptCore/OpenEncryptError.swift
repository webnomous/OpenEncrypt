import Foundation

public enum OpenEncryptError: Error, Equatable, Sendable, LocalizedError {
    case notEncrypted
    case unsupportedVersion
    case invalidHeader(String)
    case authenticationFailed
    case truncated
    case cancelled
    case unsupportedItem(String)
    case invalidArchive(String)
    case unreadable(String)
    case writeFailed(String)
    case verificationFailed
    case keyDerivationFailed

    public var errorDescription: String? {
        switch self {
        case .notEncrypted:
            "This is not an OpenEncrypt file."
        case .unsupportedVersion:
            "This file was made by a newer version of OpenEncrypt."
        case .invalidHeader(let detail):
            "The file header is invalid (\(detail))."
        case .authenticationFailed:
            "Wrong password, or the file has been damaged or tampered with."
        case .truncated:
            "The file is incomplete or has been truncated."
        case .cancelled:
            "Cancelled."
        case .unsupportedItem(let detail):
            "This folder can't be encrypted: \(detail)."
        case .invalidArchive(let detail):
            "The encrypted folder is malformed (\(detail)), so nothing was restored."
        case .unreadable(let detail):
            "Couldn't read the file (\(detail))."
        case .writeFailed(let detail):
            "Couldn't write the output (\(detail))."
        case .verificationFailed:
            "Verification failed, so the original was kept."
        case .keyDerivationFailed:
            "Couldn't derive the key (not enough memory?)."
        }
    }
}
