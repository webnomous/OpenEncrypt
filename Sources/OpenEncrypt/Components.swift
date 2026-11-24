import AppKit
import OpenEncryptCore
import SwiftUI

struct DropZone: View {
    let isTargeted: Bool
    let compact: Bool

    var body: some View {
        VStack(spacing: compact ? 4 : 10) {
            Image(systemName: isTargeted ? "arrow.down.circle.fill" : "arrow.down.doc")
                .font(.system(size: compact ? 24 : 38, weight: .light))
                .foregroundStyle(isTargeted ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                .symbolEffect(.bounce, value: isTargeted)
                .contentTransition(.symbolEffect(.replace))
            #if APP_STORE
            Text(isTargeted ? "Release to add" : compact ? "Choose or drop more" : "Choose or drop files or folders")
                .font(compact ? .subheadline.weight(.semibold) : .headline)
            #else
            Text(isTargeted ? "Release to add" : compact ? "Drop more" : "Drop files or folders here")
                .font(compact ? .subheadline.weight(.semibold) : .headline)
            #endif
            if !compact {
                Text("Any file or folder · Any size · Never leaves this Mac")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity)
        .frame(minHeight: compact ? 84 : 168, maxHeight: compact ? 84 : .infinity)
        .overlay {
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .strokeBorder(style: StrokeStyle(lineWidth: 1.5, dash: [7, 6]))
                .foregroundStyle(isTargeted ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary.opacity(0.45)))
                .padding(6)
        }
        .background(isTargeted ? Color.accentColor.opacity(0.18) : Color.clear,
                    in: .rect(cornerRadius: 22, style: .continuous))
        .glassEffect(.regular.interactive(), in: .rect(cornerRadius: 22, style: .continuous))
        .scaleEffect(isTargeted ? 1.015 : 1)
        .animation(.spring(duration: 0.3), value: isTargeted)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Drop zone. Drop files or folders here to encrypt them, or .oenc files to decrypt them.")
    }
}

struct QueueList: View {
    let model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Files").font(.subheadline.weight(.semibold))
                Text("\(model.items.count)").font(.subheadline).foregroundStyle(.secondary)
                Spacer()
                if model.hasFinishedItems && !model.isRunning {
                    Button("Clear Finished") { model.clearFinished() }
                        .buttonStyle(.plain)
                        .font(.caption)
                        .foregroundStyle(.tint)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 10)
            .padding(.bottom, 4)

            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(model.items) { item in
                        QueueRow(item: item, canRemove: !model.isRunning) { model.remove(item.id) }
                    }
                }
                .padding(.horizontal, 6)
                .padding(.bottom, 6)
            }
            .scrollIndicators(.automatic)
        }
        .frame(maxHeight: .infinity)
        .glassEffect(.regular, in: .rect(cornerRadius: 18, style: .continuous))
    }
}

struct QueueRow: View {
    let item: AppModel.Item
    let canRemove: Bool
    let onRemove: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: item.mode == .encrypt ? "lock.fill" : "lock.open.fill")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(item.mode == .encrypt ? Color.accentColor : Color.green)
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 3) {
                Text(item.url.lastPathComponent)
                    .font(.callout)
                    .lineLimit(1)
                    .truncationMode(.middle)
                status
            }

            Spacer(minLength: 4)

            if case .done(let output, _, _) = item.state {
                Button {
                    NSWorkspace.shared.activateFileViewerSelecting([output])
                } label: {
                    Image(systemName: "magnifyingglass")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .help("Show in Finder")
            } else if canRemove {
                Button(action: onRemove) {
                    Image(systemName: "xmark")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .help("Remove from list")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
    }

    @ViewBuilder private var status: some View {
        switch item.state {
        case .pending:
            Text(item.mode == .encrypt ? "Ready to encrypt" : "Ready to decrypt")
                .font(.caption).foregroundStyle(.secondary)
        case .derivingKey:
            HStack(spacing: 6) {
                ProgressView().controlSize(.mini)
                Text("Deriving key (Argon2id)…").font(.caption).foregroundStyle(.secondary)
            }
        case .working(let fraction, let verifying):
            HStack(spacing: 8) {
                ProgressView(value: fraction).progressViewStyle(.linear)
                Text(verifying ? "Verifying" : "\(Int(fraction * 100))%")
                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    .frame(width: 52, alignment: .trailing)
            }
        case .done(let output, let originalDeleted, let keptReason):
            VStack(alignment: .leading, spacing: 1) {
                Label(originalDeleted ? "\(output.lastPathComponent) · original deleted" : output.lastPathComponent,
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let keptReason {
                    Text("Original kept: \(keptReason).").foregroundStyle(.orange).lineLimit(2)
                }
            }
            .font(.caption)
        case .failed(let message):
            Label(message, systemImage: "exclamationmark.circle.fill")
                .font(.caption)
                .foregroundStyle(.red)
                .lineLimit(2)
        case .cancelled:
            Text("Cancelled").font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct PasswordSection: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                PasswordField(title: "Password", text: $model.password, reveal: model.revealPassword)
                Button {
                    model.revealPassword.toggle()
                } label: {
                    Image(systemName: model.revealPassword ? "eye.slash" : "eye").frame(width: 16)
                }
                .buttonStyle(.glass)
                .help(model.revealPassword ? "Hide password" : "Show password")

                if model.revealPassword && !model.password.isEmpty {
                    Button(action: model.copyPassword) {
                        Image(systemName: "doc.on.doc").frame(width: 16)
                    }
                    .buttonStyle(.glass)
                    .help("Copy for 60 seconds (this Mac only)")
                }
            }

            if model.needsConfirmation {
                HStack(spacing: 8) {
                    PasswordField(title: "Confirm password", text: $model.confirmation, reveal: model.revealPassword)
                    Button(action: model.generatePassword) {
                        Image(systemName: "wand.and.stars").frame(width: 16)
                    }
                    .buttonStyle(.glass)
                    .help("Generate a strong random password")
                }
                StrengthMeter(password: model.password)
            }
        }
        .disabled(model.isRunning)
    }
}

struct PasswordField: View {
    let title: String
    @Binding var text: String
    let reveal: Bool

    var body: some View {
        Group {
            if reveal {
                TextField(title, text: $text)
                    .font(.callout.monospaced())
            } else {
                SecureField(title, text: $text)
            }
        }
        .textFieldStyle(.plain)
        .autocorrectionDisabled()
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .glassEffect(.regular.interactive(), in: .capsule)
    }
}

struct StrengthMeter: View {
    let password: String

    var body: some View {
        let estimate = PasswordStrength.estimate(password)
        HStack(spacing: 8) {
            HStack(spacing: 3) {
                ForEach(1...4, id: \.self) { segment in
                    Capsule()
                        .fill(segment <= estimate.level.rawValue ? color(estimate.level) : Color.secondary.opacity(0.2))
                        .frame(height: 4)
                }
            }
            .frame(width: 120)
            Text(label(estimate))
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .padding(.horizontal, 6)
        .animation(.easeOut(duration: 0.2), value: estimate.level)
        .accessibilityElement(children: .combine)
    }

    private func label(_ estimate: (bits: Double, level: PasswordStrength.Level)) -> String {
        switch estimate.level {
        case .tooShort: password.isEmpty ? "At least \(PasswordStrength.minimumLength) characters"
            : "Too short (\(password.count)/\(PasswordStrength.minimumLength))"
        case .weak: "Weak · ~\(Int(estimate.bits)) bits"
        case .fair: "Fair · ~\(Int(estimate.bits)) bits"
        case .strong: "Strong · ~\(Int(estimate.bits)) bits"
        case .excellent: "Excellent · ~\(Int(estimate.bits)) bits"
        }
    }

    private func color(_ level: PasswordStrength.Level) -> Color {
        switch level {
        case .tooShort, .weak: .red
        case .fair: .orange
        case .strong: .green
        case .excellent: .mint
        }
    }
}

struct OptionsSection: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle(isOn: $model.hideFileNames) {
                OptionLabel(title: "Hide file names",
                            detail: "Encrypted files get random names. The real name is sealed inside.")
            }
            Toggle(isOn: Binding(
                get: { model.deleteOriginals },
                set: { newValue in
                    if newValue { model.confirmingDelete = true } else { model.deleteOriginals = false }
                }
            )) {
                OptionLabel(title: "Delete originals after encrypting",
                            detail: "Only after the encrypted copy is decrypted and verified. Folders are kept.")
            }
        }
        .toggleStyle(.switch)
        .controlSize(.small)
        .disabled(model.isRunning)
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .glassEffect(.regular, in: .rect(cornerRadius: 18, style: .continuous))
    }
}

private struct OptionLabel: View {
    let title: String
    let detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).font(.callout)
            Text(detail).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct StatusFooter: View {
    let lockdown: LockdownStatus

    var body: some View {
        HStack(spacing: 12) {
            if lockdown.networkBlocked {
                Label("Offline", systemImage: "wifi.slash")
                    .help("Networking is blocked for this app by the macOS kernel sandbox.")
            } else {
                Label("Network lock unavailable", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            }
            #if APP_STORE
            Label("No history", systemImage: "externaldrive.badge.xmark")
                .help("OpenEncrypt keeps no history of your files or passwords.")
            #else
            Label("Nothing saved", systemImage: "externaldrive.badge.xmark")
                .help("No settings, history, logs or caches are written to disk.")
            #endif
            Label("Argon2id · AES-256 + ChaCha20", systemImage: "checkmark.shield")
                .help("Argon2id (2 GiB) key derivation; each chunk sealed with AES-256-GCM and ChaCha20-Poly1305.")
        }
        .font(.caption2)
        .foregroundStyle(.secondary)
        .labelStyle(.titleAndIcon)
        .lineLimit(1)
    }
}

struct Banner: View {
    let text: String
    let symbol: String
    let tint: Color

    var body: some View {
        Label(text, systemImage: symbol)
            .font(.caption)
            .foregroundStyle(tint)
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(tint.opacity(0.12), in: .rect(cornerRadius: 14, style: .continuous))
            .glassEffect(.regular, in: .rect(cornerRadius: 14, style: .continuous))
    }
}

/// The Webnomous mark: the gradient "W" wave and the wordmark, as on webnomous.com.
struct BrandMark: View {
    var body: some View {
        HStack(spacing: 5) {
            WebnomousWave()
                .stroke(LinearGradient(colors: [Color(red: 0x38 / 255, green: 0x7B / 255, blue: 1),
                                                Color(red: 0x75 / 255, green: 0xEA / 255, blue: 1)],
                                       startPoint: .topLeading, endPoint: UnitPoint(x: 1, y: 0.6)),
                        style: StrokeStyle(lineWidth: 2.5, lineCap: .round, lineJoin: .round))
                .frame(width: 20, height: 16)
            // The site uses Geist; the system font at the same weight and tight tracking matches it.
            Text("webnomous")
                .font(.system(size: 15, weight: .semibold))
                .tracking(-1.05)
                .foregroundStyle(.primary)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Made by Webnomous")
    }
}

/// The wave from webnomous.com's logo (viewBox 80 × 64, drawn with a stroke 10 wide).
struct WebnomousWave: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 80, sy = rect.height / 64
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy) }
        var path = Path()
        path.move(to: p(7, 11))
        path.addCurve(to: p(20, 52), control1: p(7, 34), control2: p(7, 52))
        path.addCurve(to: p(40, 12), control1: p(32, 52), control2: p(32, 12))
        path.addCurve(to: p(60, 52), control1: p(48, 12), control2: p(48, 52))
        path.addCurve(to: p(73, 11), control1: p(73, 52), control2: p(73, 34))
        return path
    }
}
