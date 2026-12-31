import Foundation

/// One request as a transport sends it (docs/02-architecture.md §13.8): complete, so that the transport adds nothing
/// and chooses nothing. Only `TransportHTTPClient` makes one in a shipped build.
///
/// It has nowhere to put a body, because no request of this module has one.
public struct HTTPTransportRequest: Hashable, Sendable {
    public struct Header: Hashable, Sendable {
        public let name: String
        public let value: String

        package init(_ name: String, _ value: String) {
            self.name = name
            self.value = value
        }
    }

    public let method: HTTPRequest.Method
    public let url: HTTPSURL
    /// Every header to send, in this order.
    public let headers: [Header]
    /// How long the answer may go without a byte.
    public let idleTimeout: TimeInterval
    /// The most bytes of decoded body to read; never negative.
    public let maximumResponseBytes: Int

    package init(
        method: HTTPRequest.Method = .get, url: HTTPSURL, headers: [Header], idleTimeout: TimeInterval,
        maximumResponseBytes: Int
    ) {
        self.method = method
        self.url = url
        self.headers = headers
        self.idleTimeout = idleTimeout
        self.maximumResponseBytes = max(0, maximumResponseBytes)
    }

    /// The URL to open: `https`, on the host this request names, on no port of its own.
    ///
    /// - Throws: `HTTPTransportError.invalidRequest` for any other. `HTTPSURL` rules that out; it is checked all the
    ///   same, since this is the last step before the network.
    public func foundationURL() throws -> URL {
        guard let url = URL(string: url.absoluteString), url.scheme == "https",
            url.host(percentEncoded: false) == self.url.host.name, url.port == nil
        else { throw HTTPTransportError.invalidRequest }
        return url
    }

    /// Whether an answer that says it came from `url` answers this request: over `https`, from the host, the port, the
    /// path and the query asked, with no user named. No other does, a redirect that the loading system followed by
    /// itself among them.
    public func isAnswered(from url: URL?) -> Bool {
        guard let url, let asked = try? foundationURL() else { return false }
        return url.scheme == "https" && url.host(percentEncoded: false) == asked.host(percentEncoded: false)
            && url.port == asked.port && url.user == nil && url.password == nil && url.path == asked.path
            && url.query(percentEncoded: true) == asked.query(percentEncoded: true)
    }
}

/// A header value may be the person's API key and a path their email address: neither prints (PRD N5).
extension HTTPTransportRequest: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        let names = headers.map(\.name).joined(separator: ", ")
        return "\(method.rawValue) https://\(url.host.name) (path withheld) [\(names)]"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}

extension HTTPTransportRequest.Header: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "\(name) (value withheld)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["name": name], displayStyle: .struct) }
}

/// What a transport itself refuses. None carries a URL.
public enum HTTPTransportError: Error, Equatable, Sendable {
    /// The request's URL cannot be opened as it stands (`HTTPTransportRequest.foundationURL()`).
    case invalidRequest
    /// The decoded body passed `maximumResponseBytes`; reading stopped there.
    case responseTooLarge
    /// The answer was not HTTP, or not from the URL asked (`HTTPTransportRequest.isAnswered(from:)`).
    case unexpectedResponse
}

/// The network as this module needs it (docs/02-architecture.md §13.8; ADR 0012, D1): send this request, return its
/// answer. What to send, how long to wait and what an answer means are `TransportHTTPClient`'s and its callers'.
///
/// What a transport owes, because nothing above it can check it. `HTTPTransportContract` checks these:
/// - it sends the request once, whatever becomes of it (a loading system may repeat one on a lost connection, below what
///   a transport or the contract sees), and exactly: this method, this URL, these headers, no body. A header the
///   contract's server sees beyond those is a documented constant of the type;
/// - it follows no redirect: a 3xx is an answer like any other;
/// - it counts the decoded body while it arrives, stops one byte past `maximumResponseBytes` and throws
///   `responseTooLarge`;
/// - it answers only from the URL asked, and otherwise throws `unexpectedResponse`;
/// - a body that breaks off is an error, never a shorter answer;
/// - it ends, by throwing, when its task is cancelled, and sends nothing if that came first. `TransportHTTPClient`
///   waits for the end at its deadline;
/// - it does not send with one request, nor answer it with, what came with an earlier answer.
///
/// And these, which no contract can see and the test of its settings or its review must hold:
/// - a silence longer than `idleTimeout` is an error (the contract sees only that the time is passed on);
/// - it keeps nothing of a request anywhere: no cookie, credential or cached answer, in memory or on disk;
/// - it logs nothing.
///
/// Its own refusals are `HTTPTransportError`; any other error of the loading system passes through as it is.
public protocol HTTPTransport: Sendable {
    func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse
}
