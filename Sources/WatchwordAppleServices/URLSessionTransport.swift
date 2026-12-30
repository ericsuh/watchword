#if canImport(Darwin)
    import Foundation
    import Security
    import WatchwordHygiene

    /// The `HTTPTransport` that ships (docs/02-architecture.md §13.8): `URLSession`, configured to do nothing a request
    /// does not say. What is asked, for how long and what an answer means are `TransportHTTPClient`'s.
    ///
    /// - **Ephemeral**, with no cookie storage (and cookies neither sent nor accepted), no credential storage and no
    ///   cache, so nothing about one request is kept for the next or written to disk.
    /// - **No redirects**: the session's and the task's delegate refuse every one, so the 3xx response is returned as
    ///   it is and nothing, headers included, goes to a host the request does not name. A response from any URL but the
    ///   one asked is refused.
    /// - **TLS only**: the URL must be `https` on the request's host, with the system's own certificate validation
    ///   (no challenge handler) and TLS 1.2 at least.
    /// - **Bounded**: the decoded body is counted as it arrives and reading stops one byte past `maximumResponseBytes`
    ///   (URLSession decodes `Content-Encoding`, so a compressed response cannot expand past it); the request's idle
    ///   timeout, and the client's limits as the session's own timeouts.
    /// - **Quiet**: nothing is logged.
    /// - **Once**, as far as this type goes: it never sends a request again. URLSession may, by itself, on a connection
    ///   that was lost, and has no setting against it.
    ///
    /// None of it is an option: there is no other Apple transport, and no way to make this one with less.
    ///
    /// A proxy the system or a device-management profile configures is used, as for any app: it sees the host, and,
    /// if it is trusted to intercept TLS, the five-character prefix (§13.8). The decompression limit is enforced on the
    /// decoded bytes URLSession hands over, but no test shows it against a compressed body: a URL-loading stub's bytes
    /// are not decoded by URLSession's HTTP stack.
    ///
    /// The A1 cases (oversized, stalling, redirecting servers) are the adversarial suite "HTTP transport", run on a
    /// Mac.
    public final class URLSessionTransport: HTTPTransport {
        /// The headers URLSession may have added to a request by the time a URL-loading class sees it, which is what
        /// the contract allows. Not every header that goes out: `Host`, `Connection` and what else CFNetwork writes is
        /// added after that, where no test here sees it.
        public static let platformAddedHeaders = ["Accept", "Accept-Encoding"]

        package let limits: TransportHTTPClient.Limits
        private let session: URLSession
        private let redirects: RedirectRefusal

        public convenience init(limits: TransportHTTPClient.Limits) {
            self.init(limits: limits, protocolClasses: nil)
        }

        /// - Parameter protocolClasses: A test's stub, as the only URL-loading class of the session: it sees what would
        ///   be sent and answers as a hostile server would, in place of the network. `nil` leaves URLSession's own
        ///   alone.
        package init(limits: TransportHTTPClient.Limits, protocolClasses: [AnyClass]?) {
            self.limits = limits
            redirects = RedirectRefusal()
            session = URLSession(
                configuration: Self.configuration(limits: limits, protocolClasses: protocolClasses),
                delegate: redirects, delegateQueue: nil)
        }

        deinit {
            // A session holds its delegate until invalidated.
            session.invalidateAndCancel()
        }

        package static func configuration(
            limits: TransportHTTPClient.Limits, protocolClasses: [AnyClass]?
        ) -> URLSessionConfiguration {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.httpCookieStorage = nil
            configuration.httpCookieAcceptPolicy = .never
            configuration.httpShouldSetCookies = false
            configuration.urlCredentialStorage = nil
            configuration.urlCache = nil
            configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            configuration.timeoutIntervalForRequest = limits.idleTimeout
            configuration.timeoutIntervalForResource = limits.totalTimeout
            configuration.waitsForConnectivity = false
            configuration.httpShouldUsePipelining = false
            configuration.httpMaximumConnectionsPerHost = 2
            configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
            configuration.httpAdditionalHeaders = nil
            // No proxy of its own: the system's still applies.
            configuration.connectionProxyDictionary = nil
            if let protocolClasses { configuration.protocolClasses = protocolClasses }
            return configuration
        }

        /// The request exactly as given: its method, its URL and its headers, no body, no cookies, no cache.
        package static func urlRequest(for request: HTTPTransportRequest) throws -> URLRequest {
            var urlRequest = URLRequest(
                url: try request.foundationURL(), cachePolicy: .reloadIgnoringLocalAndRemoteCacheData,
                timeoutInterval: request.idleTimeout)
            urlRequest.httpMethod = request.method.rawValue
            urlRequest.httpShouldHandleCookies = false
            urlRequest.httpShouldUsePipelining = false
            for header in request.headers {
                urlRequest.setValue(header.value, forHTTPHeaderField: header.name)
            }
            return urlRequest
        }

        public func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse {
            // Cancelled already, nothing goes out: what `URLSession` does with a task started then is its own affair.
            try Task.checkCancellation()
            let (bytes, response) = try await session.bytes(for: Self.urlRequest(for: request), delegate: redirects)
            guard let http = response as? HTTPURLResponse, request.isAnswered(from: http.url) else {
                bytes.task.cancel()
                throw HTTPTransportError.unexpectedResponse
            }
            var body: [UInt8] = []
            body.reserveCapacity(min(request.maximumResponseBytes, 64 << 10))
            for try await byte in bytes {
                guard body.count < request.maximumResponseBytes else {
                    bytes.task.cancel()
                    throw HTTPTransportError.responseTooLarge
                }
                body.append(byte)
            }
            // A sequence that a cancellation ended early would pass for a whole body.
            try Task.checkCancellation()
            return HTTPResponse(status: http.statusCode, headers: Self.headers(of: http), body: body)
        }

        private static func headers(of response: HTTPURLResponse) -> [String: String] {
            var headers: [String: String] = [:]
            for (key, value) in response.allHeaderFields {
                if let name = key as? String, let value = value as? String { headers[name] = value }
            }
            return headers
        }
    }

    /// Refuses every redirect, as the session's delegate and as each task's: the 3xx response is the answer.
    private final class RedirectRefusal: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest
        ) async -> URLRequest? {
            nil
        }
    }
#endif
