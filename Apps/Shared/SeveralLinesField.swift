import SwiftUI

/// A value of several lines.
struct SeveralLinesField: View {
    let name: String
    @Binding var text: String
    /// `EditorRow.isTypedExactly`.
    let isExact: Bool
    let identifier: String

    var body: some View {
        #if os(macOS)
            if isExact {
                ExactTextView(name: name, text: $text, identifier: identifier).frame(height: 88)
            } else {
                editor
            }
        #else
            editor
        #endif
    }

    private var editor: some View {
        TextEditor(text: $text)
            .typedAsIs(exactly: isExact)
            .font(.system(.body, design: .monospaced))
            .frame(minHeight: 88)
            .accessibilityLabel(name)
            .accessibilityIdentifier(identifier)
    }
}

#if os(macOS)
    /// AppKit's text view with every substitution off. "Use smart quotes and dashes" in the Mac's settings makes two
    /// hyphens a dash in a text view, and SwiftUI has no setting against it (docs/02-architecture.md §15).
    private struct ExactTextView: NSViewRepresentable {
        let name: String
        @Binding var text: String
        let identifier: String

        func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

        func makeNSView(context: Context) -> NSScrollView {
            let scroll = NSTextView.scrollableTextView()
            guard let view = scroll.documentView as? NSTextView else { return scroll }
            view.isRichText = false
            view.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
            // Colours that follow Dark Mode, each said: AppKit's reference names no default for a view made in code.
            view.textColor = .textColor
            view.insertionPointColor = .textInsertionPointColor
            view.drawsBackground = true
            view.backgroundColor = .textBackgroundColor
            view.isAutomaticDashSubstitutionEnabled = false
            view.isAutomaticQuoteSubstitutionEnabled = false
            view.isAutomaticTextReplacementEnabled = false
            view.isAutomaticSpellingCorrectionEnabled = false
            view.isContinuousSpellCheckingEnabled = false
            view.isGrammarCheckingEnabled = false
            view.smartInsertDeleteEnabled = false
            view.inlinePredictionType = .no
            if #available(macOS 15, *) { view.writingToolsBehavior = .none }
            view.allowsUndo = true
            show(in: view, enabled: context.environment.isEnabled)
            view.delegate = context.coordinator
            return scroll
        }

        func updateNSView(_ scroll: NSScrollView, context: Context) {
            context.coordinator.text = $text
            guard let view = scroll.documentView as? NSTextView else { return }
            show(in: view, enabled: context.environment.isEnabled)
        }

        /// - Parameter enabled: SwiftUI's `disabled` stops its own controls, and says so to this one.
        private func show(in view: NSTextView, enabled: Bool) {
            view.isEditable = enabled
            view.setAccessibilityLabel(name)
            view.setAccessibilityIdentifier(identifier)
            // Only what was changed elsewhere: setting it moves the caret.
            if view.string != text { view.string = text }
        }

        @MainActor
        final class Coordinator: NSObject, NSTextViewDelegate {
            var text: Binding<String>

            init(text: Binding<String>) { self.text = text }

            func textDidChange(_ notification: Notification) {
                guard let view = notification.object as? NSTextView else { return }
                text.wrappedValue = view.string
            }
        }
    }
#endif
