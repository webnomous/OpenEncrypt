import OpenEncryptCore
import SwiftUI

struct ContentView: View {
    static let size = CGSize(width: 460, height: 748)

    @Bindable var model: AppModel

    var body: some View {
        GlassEffectContainer(spacing: 16) {
            VStack(spacing: 14) {
                header
                if !model.selfTestPassed {
                    Banner(text: "Self-test failed. The cryptography didn't produce its reference results on this Mac, so encryption is disabled.",
                           symbol: "xmark.octagon.fill", tint: .red)
                } else if !model.lockdown.networkBlocked {
                    Banner(text: "The kernel network lock couldn't be applied. OpenEncrypt never uses the network, but this Mac can't enforce it.",
                           symbol: "exclamationmark.triangle.fill", tint: .orange)
                } else if model.provenanceTagged {
                    Banner(text: "macOS has tagged this copy of OpenEncrypt (com.apple.provenance) and adds the same tag to every file it writes on this Mac. Build it from source in Terminal to avoid this.",
                           symbol: "tag.fill", tint: .orange)
                }
                DropZone(isTargeted: model.isDropTargeted, compact: !model.items.isEmpty)
                if !model.items.isEmpty {
                    QueueList(model: model)
                }
                PasswordSection(model: model)
                OptionsSection(model: model)
                actionArea
                StatusFooter(lockdown: model.lockdown)
                BrandMark()
            }
            .padding(.horizontal, 26)
            .padding(.top, 34)
            .padding(.bottom, 16)
        }
        .frame(width: Self.size.width, height: Self.size.height)
        .contentShape(Rectangle())
        .dropDestination(for: URL.self) { urls, _ in
            guard !model.isRunning else { return false }
            model.add(urls)
            return !urls.isEmpty
        } isTargeted: { model.isDropTargeted = $0 }
        .animation(.spring(duration: 0.35), value: model.items.isEmpty)
        .animation(.spring(duration: 0.35), value: model.needsConfirmation)
        .alert("Delete originals after encrypting?", isPresented: $model.confirmingDelete) {
            Button("Delete Originals", role: .destructive) { model.deleteOriginals = true }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Each original file is deleted only after its encrypted copy has been fully decrypted and checked against it. Folders and packages are always kept.\n\nIf you forget the password, those files are gone for good. On SSDs, deleted data can't be guaranteed to be erased, so keep FileVault turned on.")
        }
    }

    private var header: some View {
        VStack(spacing: 4) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 34, weight: .semibold))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(.tint)
            Text("OpenEncrypt")
                .font(.system(size: 24, weight: .bold, design: .rounded))
            Text("Drop files or folders to encrypt. Drop .oenc files to decrypt.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .padding(.top, 2)
    }

    private var actionArea: some View {
        VStack(spacing: 6) {
            Button {
                if model.isRunning { model.cancel() } else { model.start() }
            } label: {
                Label(model.actionTitle, systemImage: model.isRunning ? "stop.fill"
                      : model.encryptCount == 0 && model.decryptCount > 0 ? "lock.open.fill" : "lock.fill")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
            }
            .buttonStyle(.glassProminent)
            .controlSize(.large)
            .disabled(!model.isRunning && !model.canStart)
            .keyboardShortcut(model.isRunning ? nil : .defaultAction)

            Group {
                if model.isRunning {
                    Text("Working… Keep OpenEncrypt open until it finishes.")
                } else if model.passwordJustCleared && model.pendingItems.isEmpty {
                    Text("Done. The password has been cleared from the app.")
                } else if let reason = model.blockingReason {
                    Text(reason)
                } else {
                    Text("Ready. There's no way to recover a forgotten password.")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
    }
}
