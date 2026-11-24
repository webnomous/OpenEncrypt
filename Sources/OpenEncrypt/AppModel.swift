import AppKit
import Observation
import OpenEncryptCore
import Synchronization

@MainActor
@Observable
final class AppModel {
    enum Mode { case encrypt, decrypt }

    enum State: Equatable {
        case pending
        case derivingKey
        case working(Double, verifying: Bool)
        case done(URL, originalDeleted: Bool, keptReason: String?)
        case failed(String)
        case cancelled

        var isFinished: Bool {
            switch self {
            case .done, .failed, .cancelled: true
            default: false
            }
        }
    }

    struct Item: Identifiable {
        let id = UUID()
        let url: URL
        let mode: Mode
        var isFolder = false
        var state: State
        var selection: FileSelection? = nil
    }

    // Everything here lives in memory only and is gone when the app quits.
    var items: [Item] = []
    var password = ""
    var confirmation = ""
    var revealPassword = false
    var hideFileNames = true
    var deleteOriginals = false
    var isDropTargeted = false
    var confirmingDelete = false
    private(set) var isRunning = false
    private(set) var passwordJustCleared = false

    let lockdown: LockdownStatus
    let selfTestPassed: Bool
    /// macOS has tagged this copy of the app, so it also tags every file the app writes.
    let provenanceTagged: Bool

    private var cancellation: CancellationToken?
    private var onIdle: (() -> Void)?
    private var copiedChangeCount: Int?

    init(lockdown: LockdownStatus, selfTestPassed: Bool) {
        self.lockdown = lockdown
        self.selfTestPassed = selfTestPassed
        provenanceTagged = Bundle.main.executablePath.map {
            FileHygiene.hasAttribute(path: $0, name: FileHygiene.provenanceAttribute)
        } ?? false
    }

    // MARK: Queue

    var pendingItems: [Item] { items.filter { $0.state == .pending } }
    var encryptCount: Int { pendingItems.filter { $0.mode == .encrypt }.count }
    var decryptCount: Int { pendingItems.filter { $0.mode == .decrypt }.count }
    var needsConfirmation: Bool { encryptCount > 0 }
    var hasFinishedItems: Bool { items.contains { $0.state.isFinished } }

    private enum Classification: Sendable {
        case encrypt(folder: Bool)
        case decrypt
        case rejected(String)
    }

    func add(_ urls: [URL], fromOpenPanel: Bool = false) {
        passwordJustCleared = false
        let fresh = urls.map { FileSelection($0, fromOpenPanel: fromOpenPanel) }.filter { selection in
            selection.url.isFileURL && !items.contains { $0.url == selection.url && !$0.state.isFinished }
        }
        guard !fresh.isEmpty else { return }
        // Reading a file's first bytes can block (network volumes, files still in iCloud),
        // so files are classified off the main thread.
        Task.detached(priority: .userInitiated) { [weak self] in
            let classified = fresh.map { ($0, Self.classify($0.url)) }
            await self?.append(classified)
        }
    }

    private func append(_ classified: [(FileSelection, Classification)]) {
        for (selection, kind) in classified where !items.contains(where: { $0.url == selection.url && !$0.state.isFinished }) {
            let url = selection.url
            switch kind {
            case .encrypt(let folder): items.append(Item(url: url, mode: .encrypt, isFolder: folder, state: .pending, selection: selection))
            case .decrypt: items.append(Item(url: url, mode: .decrypt, state: .pending, selection: selection))
            case .rejected(let reason): items.append(Item(url: url, mode: .encrypt, state: .failed(reason)))
            }
        }
    }

    nonisolated private static func classify(_ url: URL) -> Classification {
        var info = stat()
        guard stat(url.path, &info) == 0 else {
            return .rejected("Couldn't read the file (\(String(cString: strerror(errno)))).")
        }
        switch info.st_mode & S_IFMT {
        case S_IFDIR: return .encrypt(folder: true) // folders and packages (.app, .rtfd, ...)
        case S_IFREG: return FileCrypter.isEncrypted(url) ? .decrypt : .encrypt(folder: false)
        default: return .rejected("Only files and folders can be encrypted, not pipes, devices or sockets.")
        }
    }

    func remove(_ id: Item.ID) {
        guard !isRunning else { return }
        items.removeAll { $0.id == id }
    }

    func clearFinished() {
        items.removeAll { $0.state.isFinished }
    }

    // MARK: Password

    var strength: (bits: Double, level: PasswordStrength.Level) { PasswordStrength.estimate(password) }

    /// Why the main button is disabled, or nil when ready.
    var blockingReason: String? {
        #if APP_STORE
        if !lockdown.networkBlocked { return "Offline protection is unavailable. File operations are disabled." }
        #endif
        if !selfTestPassed { return "Self-test failed. Encryption is disabled on this machine." }
        if pendingItems.isEmpty { return items.isEmpty ? "Drop files or folders to begin." : "Drop more to continue." }
        if password.isEmpty { return "Enter a password." }
        if needsConfirmation {
            if password.count < PasswordStrength.minimumLength {
                return "Use at least \(PasswordStrength.minimumLength) characters."
            }
            if confirmation.isEmpty { return "Confirm the password." }
            if password != confirmation { return "Passwords don't match." }
        }
        return nil
    }

    var canStart: Bool { !isRunning && blockingReason == nil }

    var actionTitle: String {
        if isRunning { return "Cancel" }
        let e = encryptCount, d = decryptCount
        let noun = pendingItems.contains(where: \.isFolder) ? "Item" : "File"
        func files(_ n: Int) -> String { n == 1 ? "1 \(noun)" : "\(n) \(noun)s" }
        switch (e, d) {
        case (0, 0): return "Encrypt"
        case (_, 0): return "Encrypt \(files(e))"
        case (0, _): return "Decrypt \(files(d))"
        default: return "Encrypt \(e) · Decrypt \(d)"
        }
    }

    func generatePassword() {
        let generated = PasswordGenerator.generate()
        password = generated
        confirmation = generated
        revealPassword = true
    }

    /// Copies the password for this Mac only (no Universal Clipboard), marked as concealed
    /// so clipboard managers skip it, and clears it after 60 seconds if still there.
    func copyPassword() {
        guard !password.isEmpty else { return }
        let pasteboard = NSPasteboard.general
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.setString(password, forType: .string)
        pasteboard.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let changeCount = pasteboard.changeCount
        copiedChangeCount = changeCount
        Task {
            try? await Task.sleep(for: .seconds(60))
            if pasteboard.changeCount == changeCount { pasteboard.clearContents() }
        }
    }

    /// Called at quit: a copied password must not outlive the app.
    func clearCopiedPassword() {
        let pasteboard = NSPasteboard.general
        if let copiedChangeCount, pasteboard.changeCount == copiedChangeCount { pasteboard.clearContents() }
    }

    // MARK: Run

    #if APP_STORE
    func chooseInputs() {
        guard !isRunning else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.prompt = "Add"
        panel.message = "Choose files or folders to encrypt, or .oenc files to restore."
        if panel.runModal() == .OK { add(panel.urls, fromOpenPanel: true) }
    }
    #endif

    func start() {
        guard canStart else { return }
        #if APP_STORE
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.prompt = "Use Folder"
        panel.message = "Choose where to save this batch of encrypted or restored files."
        panel.directoryURL = pendingItems.first?.url.deletingLastPathComponent()
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let destination: FileSelection? = FileSelection(url, fromOpenPanel: true)
        #else
        let destination: FileSelection? = nil
        #endif
        let secret = SecureBytes(password)
        // Drop the UI's copies of the password right away.
        password = ""
        confirmation = ""
        revealPassword = false

        let token = CancellationToken()
        cancellation = token
        isRunning = true
        let options = EncryptOptions(hideFileName: hideFileNames, deleteOriginal: deleteOriginals)
        let jobs = pendingItems.map { (id: $0.id, url: $0.url, mode: $0.mode) }

        Task.detached(priority: .userInitiated) { [weak self] in
            for job in jobs {
                if token.isCancelled {
                    await self?.set(.cancelled, for: job.id)
                    continue
                }
                let relay = ProgressRelay()
                let progress: FileCrypter.ProgressHandler = { [weak self] update in
                    guard relay.shouldForward(update) else { return }
                    Task { @MainActor in self?.apply(update, to: job.id) }
                }
                let state: State
                do {
                    switch job.mode {
                    case .encrypt:
                        let result = try FileCrypter.encrypt(job.url, password: secret, options: options,
                                                             outputDirectory: destination?.url, progress: progress, cancel: token)
                        state = .done(result.output, originalDeleted: result.originalDeleted,
                                      keptReason: result.originalKeptReason)
                    case .decrypt:
                        let output = try FileCrypter.decrypt(job.url, password: secret,
                                                             outputDirectory: destination?.url, progress: progress, cancel: token)
                        state = .done(output, originalDeleted: false, keptReason: nil)
                    }
                } catch OpenEncryptError.cancelled {
                    state = .cancelled
                } catch {
                    state = .failed(error.localizedDescription)
                }
                await self?.set(state, for: job.id)
            }
            withExtendedLifetime(destination) {}
            await self?.finishRun()
        }
    }

    func cancel(then completion: (() -> Void)? = nil) {
        if let completion { onIdle = completion } // never drop a pending quit
        cancellation?.cancel()
    }

    private func set(_ state: State, for id: Item.ID) {
        guard let index = items.firstIndex(where: { $0.id == id }) else { return }
        items[index].state = state
        if state.isFinished { items[index].selection = nil }
    }

    private func apply(_ update: CryptoProgress, to id: Item.ID) {
        guard let index = items.firstIndex(where: { $0.id == id }), !items[index].state.isFinished else { return }
        switch update {
        case .derivingKey: items[index].state = .derivingKey
        case .processing(let fraction): items[index].state = .working(fraction, verifying: false)
        case .verifying(let fraction): items[index].state = .working(fraction, verifying: true)
        }
    }

    private func finishRun() {
        isRunning = false
        cancellation = nil
        passwordJustCleared = true
        onIdle?()
        onIdle = nil
    }
}

/// Forwards at most ~20 progress updates per second to the UI.
private final class ProgressRelay: Sendable {
    private let last = Mutex<ContinuousClock.Instant?>(nil)

    func shouldForward(_ update: CryptoProgress) -> Bool {
        let now = ContinuousClock.now
        return last.withLock { previous in
            let isBoundary: Bool
            switch update {
            case .derivingKey: isBoundary = true
            case .processing(let f), .verifying(let f): isBoundary = f >= 1
            }
            if isBoundary || previous.map({ now - $0 > .milliseconds(50) }) ?? true {
                previous = now
                return true
            }
            return false
        }
    }
}
