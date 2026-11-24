// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "OpenEncrypt",
    platforms: [.macOS(.v26)],
    products: [
        .executable(name: "OpenEncrypt", targets: ["OpenEncrypt"]),
        .library(name: "OpenEncryptCore", targets: ["OpenEncryptCore"]),
    ],
    targets: [
        // Cryptography and file format. No UI, no networking, no third-party code.
        .target(name: "OpenEncryptCore"),
        // The drag-and-drop app.
        .executableTarget(name: "OpenEncrypt", dependencies: ["OpenEncryptCore"]),
        .testTarget(name: "OpenEncryptCoreTests", dependencies: ["OpenEncryptCore"]),
    ]
)
