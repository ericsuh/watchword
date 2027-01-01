import SwiftUI

/// For a box that appears because of what the person just did, and that they type in next
/// (docs/02-architecture.md §15). It asks for the focus itself, and only in a view update after the one that made it:
/// asked for in the same one, SwiftUI now and then drops the request without a word, and what is typed for the new box
/// goes where the focus stayed. Why it does is not documented.
struct TakesFocus<Box: Hashable>: ViewModifier {
    let box: Box
    let focus: FocusState<Box?>.Binding
    /// The box that is to take the focus, until it has asked.
    @Binding var wanted: Box?
    @State private var hasAppeared = false

    func body(content: Content) -> some View {
        let isDue = hasAppeared && wanted == box
        content
            .focused(focus, equals: box)
            .onAppear { hasAppeared = true }
            .onChange(of: isDue) {
                guard isDue else { return }
                wanted = nil
                focus.wrappedValue = box
            }
    }
}
