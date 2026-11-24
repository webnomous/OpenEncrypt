import AppKit
import Foundation
import XCTest

@MainActor
final class SelectedFolderTests: XCTestCase {
    override func setUp() {
        super.setUp()
        continueAfterFailure = false
    }

    private func choose(_ path: URL, in app: XCUIApplication, confirm: String) throws {
        app.activate()
        let button = app.buttons[confirm].firstMatch
        XCTAssertTrue(button.waitForExistence(timeout: 15), "File panel missing")
        app.typeKey("g", modifierFlags: [.command, .shift])
        app.typeText(path.path)
        app.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(button.waitForExistence(timeout: 10))
        app.activate()
        button.click()
        let closed = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: button)
        XCTAssertEqual(XCTWaiter.wait(for: [closed], timeout: 10), .completed)
    }

    func testFinderDragProvidesAccessToTheSelectedFile() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("OpenEncrypt-Drop-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let source = folder.appendingPathComponent("OpenEncrypt drop fixture")
        try Data("Harmless Finder drop fixture".utf8).write(to: source)
        let app = XCUIApplication()
        app.launch()
        defer { app.terminate() }
        let drop = app.buttons["Choose files or folders"]
        XCTAssertTrue(drop.waitForExistence(timeout: 12))

        let finder = XCUIApplication(bundleIdentifier: "com.apple.finder")
        finder.activate()
        finder.typeKey("n", modifierFlags: .command)
        finder.typeKey("g", modifierFlags: [.command, .shift])
        finder.typeText(folder.path)
        finder.typeKey(.return, modifierFlags: [])
        let window = finder.windows[folder.lastPathComponent]
        XCTAssertTrue(window.waitForExistence(timeout: 12))
        defer { if window.exists { window.buttons[XCUIIdentifierCloseWindow].click() } }

        // Keep the disposable Finder window clear of the app's drop target.
        let titleBar = window.coordinate(withNormalizedOffset: CGVector(dx: 0.4, dy: 0))
            .withOffset(CGVector(dx: 0, dy: 14))
        let desiredRightEdge = drop.frame.midX - 80
        titleBar.click(forDuration: 0.2, thenDragTo: titleBar.withOffset(
            CGVector(dx: desiredRightEdge - window.frame.maxX, dy: 0)
        ))
        app.activate()
        finder.activate()
        let file = window.descendants(matching: .any).matching(
            NSPredicate(format: "label == %@ OR value == %@ OR title == %@", source.lastPathComponent,
                        source.lastPathComponent, source.lastPathComponent)
        ).firstMatch
        XCTAssertTrue(file.waitForExistence(timeout: 12))
        let center = CGVector(dx: 0.5, dy: 0.5)
        file.coordinate(withNormalizedOffset: center).click(
            forDuration: 0.3, thenDragTo: drop.coordinate(withNormalizedOffset: center)
        )
        XCTAssertTrue(app.secureTextFields.element(boundBy: 1).waitForExistence(timeout: 12))
        XCTAssertTrue(app.buttons["Encrypt 1 File"].exists)
    }

    func testEncryptAndRestoreReadOnlyInputUsingSelectedFolders() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("OpenEncrypt-UI-" + UUID().uuidString)
        let source = root.appendingPathComponent("read-only")
        let encrypted = root.appendingPathComponent("encrypted")
        let restored = root.appendingPathComponent("restored")
        for url in [source, encrypted, restored] {
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        }
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: source.path)
            try? FileManager.default.removeItem(at: root)
        }
        let original = source.appendingPathComponent("example.txt")
        let bytes = Data("Harmless Store GUI fixture".utf8)
        try bytes.write(to: original)
        try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: original.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: source.path)
        let app = XCUIApplication()
        app.launch()
        defer { app.terminate() }
        XCTAssertTrue(app.staticTexts["Offline"].waitForExistence(timeout: 12))
        let password = "a safe public test passphrase"
        app.typeKey("o", modifierFlags: .command)
        try choose(original, in: app, confirm: "Add")
        let fields = app.secureTextFields
        XCTAssertTrue(fields.element(boundBy: 1).waitForExistence(timeout: 15))
        let screenshot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())
        screenshot.name = "OpenEncrypt-Store-window"
        screenshot.lifetime = .keepAlways
        add(screenshot)
        for i in 0..<2 {
            let field = fields.element(boundBy: i)
            field.click()
            field.typeText(password)
        }
        let encrypt = app.buttons["Encrypt 1 File"]
        XCTAssertTrue(encrypt.isEnabled)
        app.activate()
        app.typeKey(.return, modifierFlags: [])
        try choose(encrypted, in: app, confirm: "Use Folder")
        let clear = app.buttons["Clear Finished"]
        XCTAssertTrue(clear.waitForExistence(timeout: 60))
        let entries = try FileManager.default.contentsOfDirectory(at: encrypted, includingPropertiesForKeys: nil)
        XCTAssertEqual(entries.count, 1)
        let sealed = try XCTUnwrap(entries.first)
        XCTAssertEqual(sealed.pathExtension, "oenc")
        clear.click()
        app.typeKey("o", modifierFlags: .command)
        try choose(sealed, in: app, confirm: "Add")
        let field = fields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10))
        field.click()
        field.typeText(password)
        let decrypt = app.buttons["Decrypt 1 File"]
        XCTAssertTrue(decrypt.isEnabled)
        app.activate()
        app.typeKey(.return, modifierFlags: [])
        try choose(restored, in: app, confirm: "Use Folder")
        XCTAssertTrue(clear.waitForExistence(timeout: 60))
        XCTAssertEqual(try Data(contentsOf: restored.appendingPathComponent(original.lastPathComponent)), bytes)
        XCTAssertEqual(try Data(contentsOf: original), bytes)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: source.path), ["example.txt"])
    }
}
