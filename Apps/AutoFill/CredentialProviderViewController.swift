import AuthenticationServices
import SwiftUI
import WatchwordAppleServices
import WatchwordAutoFill
import WatchwordMatching
import WatchwordPresentation

#if os(iOS)
    import UIKit
#else
    import AppKit
#endif

/// The AutoFill extension (docs/02-architecture.md §9.3). It hands what the system asks to `AutoFillRequestModel` and
/// the model's one answer back, and decides nothing. This version fills passwords: Info.plist names no other
/// capability, and any other request is refused.
///
/// `Tests/ScriptTests` holds these sources to a list of imports and refuses names with no business here: a session, a
/// store, a network client, a log.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = AutoFillRequestModel(openVault: {
        try AutoFillServices.openVault(info: Bundle.main.infoDictionary)
    })

    // MARK: Requests

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        begin(.list(serviceIdentifiers.compactMap(Self.identifier)))
    }

    /// The system asks this way where the page also wants a passkey. This version has none to offer.
    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        prepareCredentialList(for: serviceIdentifiers)
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        model.answerWithoutInterface(to: Self.request(credentialRequest)) { [weak self] in self?.answer($0) }
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        begin(Self.request(credentialRequest))
    }

    private func begin(_ request: AutoFillRequest) {
        model.begin(request) { [weak self] in self?.answer($0) }
    }

    private static func request(_ request: any ASCredentialRequest) -> AutoFillRequest {
        let identity = request.credentialIdentity
        guard request.type == .password, let service = identifier(identity.serviceIdentifier) else {
            return .unsupported
        }
        return .identity(
            PasswordIdentityRequest(
                serviceIdentifier: service, user: identity.user, recordIdentifier: identity.recordIdentifier ?? ""))
    }

    /// `nil` for an app's own ID, which names no site. A kind this version does not know may be the one the page's rule
    /// needs, so it is passed on as a name that cannot be read, and a broader name after it does not count.
    private static func identifier(_ identifier: ASCredentialServiceIdentifier) -> ServiceIdentifier? {
        if #available(iOS 26.2, macOS 26.2, *), identifier.type == .app { return nil }
        switch identifier.type {
        case .domain: return ServiceIdentifier(identifier.identifier, kind: .domain)
        case .URL: return ServiceIdentifier(identifier.identifier, kind: .url)
        default: return ServiceIdentifier("", kind: .domain)
        }
    }

    // MARK: The answer

    private func answer(_ reply: AutoFillReply) {
        switch reply {
        case .credential(let credential):
            extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: credential.user, password: credential.password),
                completionHandler: nil)
        case .cancel(let cancellation):
            extensionContext.cancelRequest(
                withError: NSError(domain: ASExtensionErrorDomain, code: Self.code(cancellation).rawValue))
        }
    }

    private static func code(_ cancellation: AutoFillCancellation) -> ASExtensionError.Code {
        switch cancellation {
        case .userCanceled: return .userCanceled
        case .userInteractionRequired: return .userInteractionRequired
        case .credentialIdentityNotFound: return .credentialIdentityNotFound
        case .failed: return .failed
        }
    }

    // MARK: The view

    #if os(iOS)
        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .systemBackground
            let host = UIHostingController(rootView: AutoFillRequestView(model: model))
            addChild(host)
            host.view.frame = view.bounds
            host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            view.addSubview(host.view)
            host.didMove(toParent: self)
            let center = NotificationCenter.default
            watch(UIApplication.protectedDataWillBecomeUnavailableNotification, from: center)
            // One process can serve several hosts; the notification's object is the context of the one that left
            // (developer.apple.com/documentation/foundation/nsnotification/name-swift.struct/nsextensionhostdidenterbackground).
            // Compared with this controller's own when it arrives, so that nothing rests on the controller keeping one.
            center.addObserver(forName: .NSExtensionHostDidEnterBackground, object: nil, queue: .main) {
                [weak self] notification in
                let host = (notification.object as? NSExtensionContext).map { ObjectIdentifier($0) }
                MainActor.assumeIsolated {
                    guard let self, host == ObjectIdentifier(self.extensionContext) else { return }
                    _ = self.model.hostWentAway()
                }
            }
        }

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            model.appeared()
        }

        override func viewDidDisappear(_ animated: Bool) {
            super.viewDidDisappear(animated)
            model.hostWentAway()
        }
    #else
        override func loadView() {
            view = NSHostingView(rootView: AutoFillRequestView(model: model).frame(minWidth: 420, minHeight: 420))
        }

        override func viewDidLoad() {
            super.viewDidLoad()
            let workspace = NSWorkspace.shared.notificationCenter
            watch(NSWorkspace.willSleepNotification, from: workspace)
            watch(NSWorkspace.screensDidSleepNotification, from: workspace)
            watch(Notification.Name("com.apple.screenIsLocked"), from: DistributedNotificationCenter.default())
        }

        override func viewDidAppear() {
            super.viewDidAppear()
            model.appeared()
        }

        override func viewDidDisappear() {
            super.viewDidDisappear()
            model.hostWentAway()
        }
    #endif

    /// The person is leaving: the vault is locked and the request ends (PRD F5.5). An observer outlives this
    /// controller, and then does nothing.
    private func watch(_ name: Notification.Name, from center: NotificationCenter) {
        center.addObserver(forName: name, object: nil, queue: .main) { [weak model = self.model] _ in
            MainActor.assumeIsolated { _ = model?.hostWentAway() }
        }
    }
}
