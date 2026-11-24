import Darwin
import Foundation
#if APP_STORE
import Security
#endif

struct LockdownStatus: Sendable {
    /// The kernel sandbox (no networking, no writes to the app's own state/cache folders) was applied.
    let sandboxApplied: Bool
    /// Verified after applying: the kernel refuses to let this process address any host.
    let networkBlocked: Bool
}

/// Process-wide protections applied once at launch, before any UI exists.
enum Lockdown {
    static func engage() -> LockdownStatus {
        disableCoreDumps()
        keepPreferencesInMemory()
        #if APP_STORE
        // macOS applies App Sandbox before main. A Store build never installs a custom profile.
        guard let task = SecTaskCreateFromSelf(nil) else {
            return LockdownStatus(sandboxApplied: false, networkBlocked: false)
        }
        func enabled(_ key: String) -> Bool {
            SecTaskCopyValueForEntitlement(task, key as CFString, nil) as? Bool == true
        }
        let sandboxed = enabled("com.apple.security.app-sandbox")
        let offline = sandboxed && !enabled("com.apple.security.network.client")
            && !enabled("com.apple.security.network.server") && networkIsBlocked()
        return LockdownStatus(sandboxApplied: sandboxed, networkBlocked: offline)
        #else
        let traces = traceLocations()
        removeTraces(traces) // left over from a crash or an older version
        let applied = applySandbox(denyingWritesTo: traces)
        return LockdownStatus(sandboxApplied: applied, networkBlocked: networkIsBlocked())
        #endif
    }

    #if !APP_STORE

    /// Seatbelt profile: everything a normal app may do, except
    ///  - any networking: connecting, listening or sending on any socket (TCP, UDP, IP,
    ///    Unix-domain), which also rules out DNS lookups, and
    ///  - writing to the places where macOS frameworks would otherwise keep per-app
    ///    state, caches or cookies (saved window state, Metal shader cache, HTTP storage...).
    /// Enforced by the kernel and irreversible for the life of the process.
    static func profile(denyingWritesTo paths: [String]) -> String {
        var profile = """
        (version 1)
        (allow default)
        (deny network*)
        """
        if !paths.isEmpty {
            let filters = paths.map { "(subpath \"\(escape($0))\")" }.joined(separator: " ")
            profile += "\n(deny file-write* \(filters))"
        }
        return profile
    }

    /// Per-app folders that system frameworks create on their own. OpenEncrypt never needs them.
    static func traceLocations() -> [String] {
        let id = Bundle.main.bundleIdentifier ?? "org.openencrypt.OpenEncrypt"
        var paths: [String] = []
        if let cache = systemDirectory(_CS_DARWIN_USER_CACHE_DIR) {
            paths.append("\(cache)/\(id)")
        }
        if let temp = systemDirectory(_CS_DARWIN_USER_TEMP_DIR) {
            paths.append("\(temp)/\(id)")
            paths.append("\(temp)/\(id).savedState")
        }
        let library = (NSHomeDirectory() as NSString).appendingPathComponent("Library")
        for relative in [
            "Saved Application State/\(id).savedState", "Caches/\(id)", "HTTPStorages/\(id)",
            "HTTPStorages/\(id).binarycookies", "Cookies/\(id).binarycookies", "WebKit/\(id)",
            "Application Support/\(id)", "Logs/\(id)",
        ] {
            paths.append((library as NSString).appendingPathComponent(relative))
        }
        return paths
    }

    private static func removeTraces(_ paths: [String]) {
        for path in paths where FileManager.default.fileExists(atPath: path) {
            try? FileManager.default.removeItem(atPath: path)
        }
    }

    /// `sandbox_init` is deprecated API but still enforced by the kernel. It is looked up
    /// at runtime so the app keeps working (and says so) if a future macOS removes it.
    private static func applySandbox(denyingWritesTo paths: [String]) -> Bool {
        typealias SandboxInit = @convention(c) (
            UnsafePointer<CChar>, UInt64, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
        ) -> Int32
        guard let handle = dlopen(nil, RTLD_NOW), let symbol = dlsym(handle, "sandbox_init") else { return false }
        let sandboxInit = unsafeBitCast(symbol, to: SandboxInit.self)
        var error: UnsafeMutablePointer<CChar>?
        let result = profile(denyingWritesTo: paths).withCString { sandboxInit($0, 0, &error) }
        if let error { free(error) }
        return result == 0
    }

    #endif

    /// Asks the kernel for permission to address the loopback interface. A UDP "connect"
    /// sends no packets; it only fails with EPERM when the sandbox forbids networking.
    static func networkIsBlocked() -> Bool {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return errno == EPERM || errno == EACCES }
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(9).bigEndian // discard
        address.sin_addr.s_addr = in_addr_t(0x7F00_0001).bigEndian // 127.0.0.1
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return result != 0 && (errno == EPERM || errno == EACCES)
    }

    /// A crash must never write process memory (keys, plaintext) to disk.
    private static func disableCoreDumps() {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &limit)
    }

    /// Registration-domain defaults live only in memory. These turn off AppKit's "Resume"
    /// machinery so no window or app state is saved or restored.
    private static func keepPreferencesInMemory() {
        UserDefaults.standard.register(defaults: [
            "ApplePersistence": false,
            "ApplePersistenceIgnoreState": true,
            "NSQuitAlwaysKeepsWindows": false,
            "NSAutomaticTextCompletionEnabled": false,
        ])
    }

    #if !APP_STORE
    /// Resolves a per-user system folder (e.g. /var/folders/…/C) to its real path,
    /// which is what the kernel sandbox matches against.
    private static func systemDirectory(_ name: Int32) -> String? {
        let length = confstr(name, nil, 0)
        guard length > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: length)
        guard confstr(name, &buffer, length) > 0, let resolved = realpath(buffer, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    private static func escape(_ path: String) -> String {
        path.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    }
    #endif
}
