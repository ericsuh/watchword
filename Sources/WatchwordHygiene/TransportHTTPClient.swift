import Foundation

/// Why a request did not complete. The hygiene clients treat every thrown error alike, as "try again later"
/// (`HTTPClient`), so these exist for tests and for the reason a developer reads; none carries a URL.
public enum TransportHTTPClientError: Error, Equatable, Sendable {
    /// The request's URL is not `https` on the host it names (cannot happen through `HTTPSURL`; checked anyway).
    case invalidRequest
    /// The decoded body passed `HTTPRequest.maximumResponseBytes`.
    case responseTooLarge
    /// The whole exchange took longer than `Limits.totalTimeout`.
    case timedOut
    /// The answer was not an HTTP response from the URL asked, over `https`.
    case unexpectedResponse
}

/// The production `HTTPClient` (docs/02-architecture.md §13.8): everything about an exchange that is a decision, over
/// an `HTTPTransport` that moves the bytes, so that all of it runs in every platform's tests.
///
/// - **The request**: exactly the caller's headers, with a `User-Agent` of `Watchword` if it names none, and
///   `Accept-Language: *` if it names none, where a platform would otherwise send its own name and the device's
///   languages.
/// - **The time**: an idle timeout, which the transport keeps, and an overall deadline of its own, at which the
///   exchange is cancelled. Both are held to `Limits.range`.
/// - **The size**: the transport stops reading at the limit; a longer body that comes back all the same is refused
///   here.
public struct TransportHTTPClient: HTTPClient {
    public struct Limits: Sendable, Hashable {
        /// Every time limit is held to this range: a limit of zero, a negative one, NaN or infinity must neither trap
        /// converting it nor switch the limit off.
        public static let range: ClosedRange<TimeInterval> = 0.001...600

        /// The longest a response may go without a byte. Within `range`.
        public let idleTimeout: TimeInterval
        /// The longest one exchange may take, connection to last byte. Within `range`.
        public let totalTimeout: TimeInterval

        public init(idleTimeout: TimeInterval = 15, totalTimeout: TimeInterval = 30) {
            self.idleTimeout = Self.clamped(idleTimeout)
            self.totalTimeout = Self.clamped(totalTimeout)
        }

        /// `seconds` within `range`; NaN is the upper bound.
        static func clamped(_ seconds: TimeInterval) -> TimeInterval {
            guard !seconds.isNaN else { return range.upperBound }
            return min(max(seconds, range.lowerBound), range.upperBound)
        }

        /// `totalTimeout` in nanoseconds, which cannot overflow: at most 600 s.
        public var totalNanoseconds: UInt64 {
            UInt64(totalTimeout * 1_000_000_000)
        }
    }

    /// Returns when the exchange's overall time is up. The default sleeps for `Limits.totalTimeout`; tests pass one
    /// that returns when they say.
    public typealias Deadline = @Sendable (Limits) async -> Void

    public static let standardDeadline: Deadline = { limits in
        try? await Task.sleep(nanoseconds: limits.totalNanoseconds)
    }

    public let limits: Limits
    package let transport: any HTTPTransport
    private let deadline: Deadline

    /// - Parameter makeTransport: Makes the transport from the client's own limits, so that a timeout the transport
    ///   sets on its loading system and the client's deadline cannot disagree.
    public init(limits: Limits = Limits(), over makeTransport: (Limits) -> any HTTPTransport) {
        self.init(limits: limits, deadline: Self.standardDeadline, over: makeTransport)
    }

    package init(limits: Limits, deadline: @escaping Deadline, over makeTransport: (Limits) -> any HTTPTransport) {
        self.limits = limits
        self.deadline = deadline
        transport = makeTransport(limits)
    }

    public func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        let outgoing = transportRequest(for: request)
        let response = try await withThrowingTaskGroup(of: HTTPResponse.self) { [transport, deadline, limits] group in
            group.addTask { try await Self.exchange(outgoing, over: transport) }
            group.addTask {
                await deadline(limits)
                try Task.checkCancellation()
                throw TransportHTTPClientError.timedOut
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else { throw TransportHTTPClientError.timedOut }
            return first
        }
        guard response.body.count <= outgoing.maximumResponseBytes else {
            throw TransportHTTPClientError.responseTooLarge
        }
        return response
    }

    /// The caller's request with what every request of the app carries.
    func transportRequest(for request: HTTPRequest) -> HTTPTransportRequest {
        var headers = request.headers.names.map { HTTPTransportRequest.Header($0, request.headers[$0] ?? "") }
        for (name, value) in [("User-Agent", "Watchword"), ("Accept-Language", "*")]
        where !headers.contains(where: { $0.name.lowercased() == name.lowercased() }) {
            headers.append(HTTPTransportRequest.Header(name, value))
        }
        return HTTPTransportRequest(
            method: request.method, url: request.url, headers: headers, idleTimeout: limits.idleTimeout,
            maximumResponseBytes: request.maximumResponseBytes)
    }

    /// The transport's answer, with its own refusals as this client's.
    private static func exchange(
        _ request: HTTPTransportRequest, over transport: any HTTPTransport
    ) async throws -> HTTPResponse {
        do {
            return try await transport.send(request)
        } catch let refusal as HTTPTransportError {
            switch refusal {
            case .invalidRequest: throw TransportHTTPClientError.invalidRequest
            case .responseTooLarge: throw TransportHTTPClientError.responseTooLarge
            case .unexpectedResponse: throw TransportHTTPClientError.unexpectedResponse
            }
        }
    }
}
