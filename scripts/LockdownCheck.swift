// Runtime verification of the protections OpenEncrypt applies at launch.
// Compiled and run by scripts/audit.sh together with the real Lockdown and core sources.
import Foundation

@main
struct LockdownCheck {
    static var failures = 0

    static func report(_ ok: Bool, _ message: String) {
        print("\(ok ? "PASS" : "FAIL")  \(message)")
        if !ok { failures += 1 }
    }

    static func main() throws {
        let work = URL(fileURLWithPath: CommandLine.arguments[1])

        report(!Lockdown.networkIsBlocked(), "before lockdown the network probe sees an open network (probe is meaningful)")
        let status = Lockdown.engage()
        report(status.sandboxApplied, "kernel sandbox applied")
        report(status.networkBlocked, "network probe reports blocked")

        // Outbound TCP to a public address must be refused by the kernel.
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(443).bigEndian
        inet_pton(AF_INET, "1.1.1.1", &address.sin_addr)
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        report(connected != 0 && errno == EPERM, "outbound TCP connection refused (\(String(cString: strerror(errno))))")
        close(fd)

        var results: UnsafeMutablePointer<addrinfo>?
        report(getaddrinfo("example.com", "443", nil, &results) != 0, "DNS lookups fail")

        for path in Lockdown.traceLocations() {
            let created = mkdir(path, 0o700) == 0
            if created { rmdir(path) }
            report(!created, "cannot create \(path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))")
        }

        // Normal folders still work: full encrypt/decrypt round trip inside the sandbox.
        let input = work.appendingPathComponent("roundtrip.txt")
        try Data("OpenEncrypt lockdown check".utf8).write(to: input)
        let password = SecureBytes("lockdown check password")
        let fast = KDFParameters(memoryKiB: 64, iterations: 1, lanes: 1)
        let encrypted = try FileCrypter.encrypt(input, password: password, options: EncryptOptions(kdf: fast))
        let out = work.appendingPathComponent("out")
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let decrypted = try FileCrypter.decrypt(encrypted.output, password: password, outputDirectory: out)
        report(try Data(contentsOf: decrypted) == Data(contentsOf: input), "encrypt and decrypt still work in normal folders")

        // Folders and packages too: extraction creates folders and symbolic links.
        let package = work.appendingPathComponent("Package.app")
        let contents = package.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
        try Data("inside a package".utf8).write(to: contents.appendingPathComponent("file.txt"))
        symlink("file.txt", contents.appendingPathComponent("link").path)
        let sealedPackage = try FileCrypter.encrypt(package, password: password, options: EncryptOptions(kdf: fast))
        let restored = try FileCrypter.decrypt(sealedPackage.output, password: password, outputDirectory: out)
            .appendingPathComponent("Contents")
        let link = try? FileManager.default.destinationOfSymbolicLink(atPath: restored.appendingPathComponent("link").path)
        report(try Data(contentsOf: restored.appendingPathComponent("file.txt")) == Data("inside a package".utf8)
               && link == "file.txt", "folders and packages encrypt and restore in normal folders")

        exit(failures == 0 ? 0 : 1)
    }
}
