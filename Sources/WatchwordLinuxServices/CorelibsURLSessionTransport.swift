#if os(Linux)
    import Foundation
    import FoundationNetworking
    import SecureMemory
    import WatchwordHygiene

    /// The `HTTPTransport` of a Linux build, over corelibs' `URLSession`. For tests: it holds the port's contract to a
    /// second loading system, and nothing ships it.
    ///
    /// It keeps what the contract asks but one part (`mise-tasks/test/contract-runs.txt`): corelibs ends the process
    /// when a URL-loading class reports a redirect, before any delegate is asked. It lacks what corelibs cannot express
    /// of `URLSessionTransport`'s configuration: a lowest TLS version, and not waiting for connectivity.
    public final class CorelibsURLSessionTransport: HTTPTransport {
        /// The headers its platform adds to a request: none.
        public static let platformAddedHeaders: [String] = []

        private let limits: TransportHTTPClient.Limits
        private let protocolClasses: [AnyClass]?

        public convenience init(limits: TransportHTTPClient.Limits) {
            self.init(limits: limits, protocolClasses: nil)
        }

        /// - Parameter protocolClasses: The only URL-loading classes it uses: a test's stub, in place of the network.
        ///   `nil` leaves the loading system's own alone.
        package init(limits: TransportHTTPClient.Limits, protocolClasses: [AnyClass]?) {
            self.limits = limits
            self.protocolClasses = protocolClasses
        }

        /// A session for each exchange, so nothing of one is there for the next.
        public func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse {
            try Task.checkCancellation()
            let urlRequest = try Self.urlRequest(for: request)
            let exchange = Exchange(request)
            let session = URLSession(configuration: configuration(), delegate: exchange, delegateQueue: nil)
            defer { session.finishTasksAndInvalidate() }
            let task = session.dataTask(with: urlRequest)
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    exchange.begin(continuation)
                    task.resume()
                }
            } onCancel: {
                exchange.end(.failure(CancellationError()))
                task.cancel()
            }
        }

        private func configuration() -> URLSessionConfiguration {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.httpCookieStorage = nil
            configuration.httpCookieAcceptPolicy = .never
            configuration.httpShouldSetCookies = false
            configuration.urlCredentialStorage = nil
            configuration.urlCache = nil
            configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            configuration.timeoutIntervalForRequest = limits.idleTimeout
            configuration.timeoutIntervalForResource = limits.totalTimeout
            configuration.httpMaximumConnectionsPerHost = 2
            configuration.httpAdditionalHeaders = nil
            configuration.connectionProxyDictionary = nil
            if let protocolClasses { configuration.protocolClasses = protocolClasses }
            return configuration
        }

        private static func urlRequest(for request: HTTPTransportRequest) throws -> URLRequest {
            var urlRequest = URLRequest(
                url: try request.foundationURL(), cachePolicy: .reloadIgnoringLocalAndRemoteCacheData,
                timeoutInterval: request.idleTimeout)
            urlRequest.httpMethod = request.method.rawValue
            urlRequest.httpShouldHandleCookies = false
            for header in request.headers {
                urlRequest.setValue(header.value, forHTTPHeaderField: header.name)
            }
            return urlRequest
        }
    }

    /// One exchange as its session's delegate. It ends once: with the first of an answer, a refusal, an error and a
    /// cancellation.
    private final class Exchange: NSObject, URLSessionDataDelegate {
        private struct State: Sendable {
            var continuation: CheckedContinuation<HTTPResponse, any Error>?
            var response = HTTPResponse(status: 0)
            /// How it ended.
            var outcome: Result<HTTPResponse, any Error>?
        }

        private let request: HTTPTransportRequest
        private let state = LockedValue(State())

        init(_ request: HTTPTransportRequest) {
            self.request = request
        }

        /// - Parameter continuation: Resumed when the exchange ends, at once if it was cancelled before it began.
        func begin(_ continuation: CheckedContinuation<HTTPResponse, any Error>) {
            let outcome = state.withLock { state in
                if state.outcome == nil { state.continuation = continuation }
                return state.outcome
            }
            if let outcome { continuation.resume(with: outcome) }
        }

        func end(_ outcome: Result<HTTPResponse, any Error>) {
            let continuation = state.withLock { state in
                guard state.outcome == nil else { return nil as CheckedContinuation<HTTPResponse, any Error>? }
                state.outcome = outcome
                defer { state.continuation = nil }
                return state.continuation
            }
            continuation?.resume(with: outcome)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
            completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
        ) {
            guard let http = response as? HTTPURLResponse, request.isAnswered(from: http.url) else {
                end(.failure(HTTPTransportError.unexpectedResponse))
                completionHandler(.cancel)
                return
            }
            var headers: [String: String] = [:]
            for (key, value) in http.allHeaderFields {
                if let name = key as? String, let value = value as? String { headers[name] = value }
            }
            let answer = HTTPResponse(status: http.statusCode, headers: headers)
            state.withLock { $0.response = answer }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let fits = state.withLock { state in
                guard state.outcome == nil else { return true }
                guard data.count <= request.maximumResponseBytes - state.response.body.count else { return false }
                state.response.body += data
                return true
            }
            guard !fits else { return }
            end(.failure(HTTPTransportError.responseTooLarge))
            dataTask.cancel()
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
            if let error { return end(.failure(error)) }
            let response = state.withLock { $0.response }
            end(response.status == 0 ? .failure(HTTPTransportError.unexpectedResponse) : .success(response))
        }
    }
#endif
