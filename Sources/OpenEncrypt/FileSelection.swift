import Foundation
#if APP_STORE
import AppKit
import SwiftUI
#endif

/// Retains user-selected access while an item is classified, queued, or processed.
final class FileSelection: Sendable {
    let url: URL
    #if APP_STORE
    private let releaseScope: Bool
    #endif

    init(_ url: URL, fromOpenPanel: Bool = false) {
        self.url = url
        #if APP_STORE
        // AppKit has already started the scope of a URL returned by NSOpenPanel.
        releaseScope = fromOpenPanel || url.startAccessingSecurityScopedResource()
        #endif
    }

    deinit {
        #if APP_STORE
        if releaseScope { url.stopAccessingSecurityScopedResource() }
        #endif
    }
}

#if APP_STORE
/// Read file URLs directly from Finder's pasteboard, preserving its sandbox extensions.
struct StoreDropZone: NSViewRepresentable {
    let model: AppModel

    final class Host: NSHostingView<AnyView> {
        weak var model: AppModel?

        override func draggingEntered(_ sender: any NSDraggingInfo) -> NSDragOperation {
            guard let model, !model.isRunning,
                  sender.draggingPasteboard.availableType(from: [.fileURL]) != nil else { return [] }
            model.isDropTargeted = true
            return .copy
        }

        override func draggingExited(_ sender: (any NSDraggingInfo)?) {
            model?.isDropTargeted = false
        }

        override func performDragOperation(_ sender: any NSDraggingInfo) -> Bool {
            guard let model else { return false }
            model.isDropTargeted = false
            guard !model.isRunning, let urls = sender.draggingPasteboard.readObjects(
                forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]
            ) as? [URL], !urls.isEmpty else { return false }
            model.add(urls)
            return true
        }
    }

    func makeNSView(context: Context) -> Host {
        let host = Host(rootView: content)
        host.model = model
        host.registerForDraggedTypes([.fileURL])
        return host
    }

    func updateNSView(_ view: Host, context: Context) {
        view.rootView = content
    }

    private var content: AnyView {
        AnyView(Button(action: model.chooseInputs) {
            DropZone(isTargeted: model.isDropTargeted, compact: !model.items.isEmpty)
        }.buttonStyle(.plain)
            .accessibilityLabel("Choose files or folders")
            .disabled(model.isRunning))
    }
}
#endif
