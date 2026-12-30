#if DEBUG
    import SwiftUI
    import WatchwordAppleServices
    import WatchwordAutoFill
    import WatchwordKit
    import WatchwordMatching
    import WatchwordModel
    import WatchwordPresentation
    import WatchwordStore

    /// The app's own store and Keychain in a `--uitest` launch, for the extension's vault to be opened over a second
    /// time, as the extension's process would (docs/02-architecture.md §10).
    struct UITestAutoFill: Sendable {
        let store: InMemoryRecordStore
        let keychain: InMemoryKeychainStore

        func openVault() -> any AutoFillVault {
            VaultSession.autoFillVault(
                store: store, keychain: keychain, biometrics: UnavailableBiometricGate(),
                appVersion: AppEnvironment.appVersion, autoLock: .default(for: AppBuild.deviceClass))
        }
    }

    /// Stands in for the system in front of the AutoFill extension's screen (docs/04-test-plan.md §5): a button for each
    /// request a page can cause, the extension's own view over a vault of its own, and the answer in words, which are
    /// never the password. An XCUITest cannot open the real extension without a signed build turned on in Settings.
    struct UITestAutoFillView: View {
        @Environment(AppModel.self) private var app
        @State private var model: AutoFillRequestModel
        @State private var answer: String?

        private struct Page: Identifiable {
            let id: String
            let title: String
            let address: String?

            var identifiers: [ServiceIdentifier] { address.map { [ServiceIdentifier($0, kind: .url)] } ?? [] }
        }

        /// For the item the tests save, at `citylibrary.org`. `AutoFillRequestModelTests` holds what each comes to.
        private static let pages = [
            Page(
                id: AccessibilityID.AutoFill.askSaved, title: "The saved site",
                address: "https://www.citylibrary.org/login"),
            Page(
                id: AccessibilityID.AutoFill.askLookAlike, title: "A look-alike",
                address: "https://city1ibrary.org/login"),
            Page(
                id: AccessibilityID.AutoFill.askInsecure, title: "Over http", address: "http://citylibrary.org/login"),
            Page(id: AccessibilityID.AutoFill.askUnnamed, title: "No site named", address: nil),
        ]

        init(ports: UITestAutoFill) {
            _model = State(initialValue: AutoFillRequestModel(openVault: { ports.openVault() }))
        }

        var body: some View {
            // Not a `Group`, which hands `onAppear` and `onDisappear` to whichever view it holds: a request would end
            // as its first screen replaced the buttons.
            VStack(spacing: 0) {
                if model.screen == .blank { requests } else { AutoFillRequestView(model: model) }
            }
            .navigationTitle("Fill a password (UI test)")
            .onAppear { model.appeared() }
            .onDisappear { model.hostWentAway() }
            .closesSheet()
        }

        private var requests: some View {
            Form {
                Section("UI test: what the system asks") {
                    ForEach(Self.pages) { page in
                        Button(page.title) { begin(.list(page.identifiers)) }.accessibilityIdentifier(page.id)
                    }
                    Button("A suggestion") { Task { await suggest(user: nil) } }
                        .accessibilityIdentifier(AccessibilityID.AutoFill.askSuggestion)
                    Button("A suggestion out of date") { Task { await suggest(user: "someone else") } }
                        .accessibilityIdentifier(AccessibilityID.AutoFill.askStale)
                }
                if let answer {
                    Text(verbatim: "Answered: \(answer)").accessibilityIdentifier(AccessibilityID.AutoFill.answer)
                }
            }
            .formStyle(.grouped)
        }

        /// The suggestion the system would hold for the first item, or for another user name than it has now.
        private func suggest(user: String?) async {
            guard let item = try? await app.screenContext?.session.items().items.first, let scope = item.scopes.first
            else {
                answer = "no item to suggest"
                return
            }
            begin(
                .identity(
                    PasswordIdentityRequest(
                        serviceIdentifier: ServiceIdentifier(scope.host, kind: .domain),
                        user: user ?? item.fields.first { $0.kind == .username }?.value ?? "",
                        recordIdentifier: RecordIdentifier(itemID: item.id).text)))
        }

        private func begin(_ request: AutoFillRequest) {
            answer = nil
            model.begin(request) { reply in
                switch reply {
                case .credential(let credential): answer = "a password for \(credential.user)"
                case .cancel(let cancellation): answer = "\(cancellation)"
                }
            }
        }
    }
#endif
