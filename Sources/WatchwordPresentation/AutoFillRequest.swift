import Foundation
import WatchwordAutoFill
import WatchwordMatching

// The one screen of the AutoFill extension, as values (docs/02-architecture.md §9.3): what the system asked, what the
// person sees, and the one answer that goes back.

/// What the system asked the extension for. The view controller makes one from each entry point and decides nothing.
///
/// Prints as its kind only: a page's address can carry a token in its query, and an identity names an account.
public enum AutoFillRequest: Hashable, Sendable, CustomStringConvertible, CustomReflectable {
    /// Logins for the page or app the system named (`prepareCredentialList(for:)`). Empty when it named none.
    case list([ServiceIdentifier])
    /// A suggestion the person tapped. It names no page (§9.1, "Published identities").
    case identity(PasswordIdentityRequest)
    /// Anything this version does not answer: a passkey, a one-time code.
    case unsupported

    public var description: String {
        switch self {
        case .list: return "AutoFillRequest.list"
        case .identity: return "AutoFillRequest.identity"
        case .unsupported: return "AutoFillRequest.unsupported"
        }
    }

    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .enum) }
}

/// The codes of `ASExtensionError` this version answers with.
public enum AutoFillCancellation: Hashable, Sendable {
    case userCanceled
    case userInteractionRequired
    case credentialIdentityNotFound
    case failed
}

/// The one answer to a request.
public enum AutoFillReply: Equatable, Sendable {
    case credential(PasswordCredential)
    case cancel(AutoFillCancellation)
}

/// One login of the list. It holds nothing secret, so a row's accessibility label cannot either.
public struct AutoFillEntry: Hashable, Sendable, Identifiable {
    /// The item and the user name chosen: one item can be listed under two names.
    public let id: PasswordChoice
    public let title: String
    /// Empty when the login has no user name.
    public let userName: String
    /// The saved address that matched, in ASCII (F11.2).
    public let host: String
    /// The vault's name when other people write it too. A member can make a row that looks like the person's own in
    /// everything else (review finding Z60).
    public let sharedVault: String?

    init(_ entry: PasswordEntry) {
        id = PasswordChoice(itemID: entry.itemID, userName: entry.userName)
        title = entry.title.isEmpty ? "Untitled" : entry.title
        userName = entry.userName
        host = HostText.ascii(entry.matchedHost)
        sharedVault = entry.vault.isShared ? entry.vault.name : nil
    }
}

public struct AutoFillUnlockScreen: Hashable, Sendable {
    /// Why the person is asked, or asked again.
    public var message: String?
    public var offersBiometrics: Bool
}

public struct AutoFillListScreen: Hashable, Sendable {
    /// The first name the system gave, in ASCII: the page's host, or an app's first domain.
    public var host: String
    /// What the gate would release, in its order. None is chosen for the person (F11.5).
    public var entries: [AutoFillEntry]
    /// Why the last choice was not filled.
    public var message: String?

    static let searchFrom = 9

    public var offersSearch: Bool { entries.count >= Self.searchFrom }
}

/// In place of a list, for a host that resembles a saved site and is not it (F11.3). It names no way on.
public struct AutoFillLookAlikeScreen: Hashable, Sendable {
    /// The name that resembles a saved site, in ASCII: the page's host, or one of an app's domains.
    public var host: String
    /// The saved addresses it resembles, in ASCII, at most three. Empty when the address only cannot be verified by eye.
    public var resembles: [String]
    public var explanation: String
}

/// A sentence and one button, which answers the request with `closing`.
public struct AutoFillMessage: Hashable, Sendable {
    public var title: String
    public var text: String
    public var closing: AutoFillCancellation
}

public enum AutoFillScreen: Hashable, Sendable {
    /// No request, or it has been answered.
    case blank
    /// The vault or the list is being read.
    case opening
    case unlock(AutoFillUnlockScreen)
    case list(AutoFillListScreen)
    case lookAlike(AutoFillLookAlikeScreen)
    case message(AutoFillMessage)
}
