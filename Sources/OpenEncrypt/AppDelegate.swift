import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private let model: AppModel
    private var window: NSWindow?

    init(lockdown: LockdownStatus) {
        model = AppModel(lockdown: lockdown, selfTestPassed: SelfTest.run())
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.mainMenu = makeMainMenu()
        makeWindow()
        NSApp.activate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        model.clearCopiedPassword()
    }

    // Opting in silences AppKit's warning; restoration itself is disabled per window.
    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool { true }

    /// Never quit mid-file: cancel, let partial output be removed, then exit.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard model.isRunning else { return .terminateNow }
        model.cancel {
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    private func makeWindow() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: ContentView.size.width, height: ContentView.size.height),
            styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.title = "OpenEncrypt"
        window.isMovableByWindowBackground = true
        window.isOpaque = false
        window.backgroundColor = .clear
        window.isRestorable = false // no saved window state on disk
        window.tabbingMode = .disallowed
        window.collectionBehavior.insert(.fullScreenNone)

        let glass = NSGlassEffectView()
        glass.style = .clear
        glass.cornerRadius = 26
        glass.contentView = NSHostingView(rootView: ContentView(model: model))
        window.contentView = glass

        window.center()
        window.makeKeyAndOrderFront(nil)
        self.window = window
    }

    private func makeMainMenu() -> NSMenu {
        let main = NSMenu()

        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About OpenEncrypt",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        #if APP_STORE
        let notice = appMenu.addItem(withTitle: "Privacy Policy", action: #selector(showPrivacyPolicy), keyEquivalent: "")
        notice.target = self
        #endif
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Hide OpenEncrypt", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "Quit OpenEncrypt", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        main.addItem(submenuItem(appMenu))

        #if APP_STORE
        let file = NSMenu(title: "File")
        let open = file.addItem(withTitle: "Choose Files or Folders…", action: #selector(chooseInputs), keyEquivalent: "o")
        open.target = self
        main.addItem(submenuItem(file))
        #endif

        // Only the basic editing commands: no spelling/substitution toggles that persist settings.
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        main.addItem(submenuItem(edit))

        let windowMenu = NSMenu(title: "Window")
        windowMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        main.addItem(submenuItem(windowMenu))
        return main
    }

    #if APP_STORE
    @objc private func chooseInputs() { model.chooseInputs() }

    @objc private func showPrivacyPolicy() {
        let alert = NSAlert()
        alert.messageText = "OpenEncrypt Privacy Policy"
        alert.informativeText = """
        Webnomous, LLC collects no data from OpenEncrypt. The app encrypts and restores the files and folders you select on your Mac. It has no account, analytics, advertising, or network access. Webnomous never receives your files, filenames, or passwords.

        OpenEncrypt saves output in the folder you choose. It keeps no file history. If you copy a generated password, it is available on this Mac’s clipboard and is cleared after 60 seconds if it is still there. macOS may maintain its own system records.

        If you email info@webnomous.com for support, Webnomous receives your message and email address. Keep passwords and private files out of support messages.
        """
        alert.addButton(withTitle: "Done")
        alert.runModal()
    }
    #endif

    private func submenuItem(_ menu: NSMenu) -> NSMenuItem {
        let item = NSMenuItem()
        item.submenu = menu
        return item
    }
}
