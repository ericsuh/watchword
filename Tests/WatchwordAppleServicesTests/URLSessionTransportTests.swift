#if canImport(Darwin)
    import Foundation
    import Security
    import Testing
    import WatchwordAppleServices
    import WatchwordHygiene
    import WatchwordTestSupport

    /// `URLSessionTransport`, the transport that ships (docs/02-architecture.md §13.8): the port's contract, through a
    /// real `URLSession` with `StubURLProtocol` for the network, and the settings of its session, most of which no stub
    /// can show at work. Hostile servers are the adversarial suite's ("HTTP transport").
    @Suite("URLSession transport")
    struct URLSessionTransportTests {
        /// Timers as long as the limits allow, so a loaded runner's scheduling decides nothing.
        @Test("meets the contract")
        func contract() async throws {
            let transport = URLSessionTransport(
                limits: TransportHTTPClient.Limits(idleTimeout: 600, totalTimeout: 600),
                protocolClasses: [StubURLProtocol.self])
            let found = try await HTTPTransportContract.violations(
                HTTPTransportContract.Subject(
                    transport, server: StubURLProtocol.server,
                    platformAddedHeaders: URLSessionTransport.platformAddedHeaders))
            #expect(found == [])
        }

        @Test("the session stores nothing: ephemeral, no cookies, credentials or cache, TLS 1.2 at least, bounded")
        func configuration() {
            let limits = TransportHTTPClient.Limits(idleTimeout: 9, totalTimeout: 21)
            let configuration = URLSessionTransport.configuration(
                limits: limits, protocolClasses: [StubURLProtocol.self])
            #expect(configuration.httpCookieStorage == nil)
            #expect(configuration.httpCookieAcceptPolicy == .never)
            #expect(configuration.httpShouldSetCookies == false)
            #expect(configuration.urlCredentialStorage == nil)
            #expect(configuration.urlCache == nil)
            #expect(configuration.requestCachePolicy == .reloadIgnoringLocalAndRemoteCacheData)
            #expect(configuration.timeoutIntervalForRequest == 9)
            #expect(configuration.timeoutIntervalForResource == limits.totalTimeout)
            #expect(configuration.tlsMinimumSupportedProtocolVersion.rawValue >= tls_protocol_version_t.TLSv12.rawValue)
            #expect(configuration.waitsForConnectivity == false)
            #expect(configuration.httpShouldUsePipelining == false)
            #expect(configuration.httpMaximumConnectionsPerHost == 2)
            #expect(configuration.httpAdditionalHeaders == nil)
            #expect(configuration.connectionProxyDictionary == nil)
            #expect(
                configuration.protocolClasses?.map { ObjectIdentifier($0) } == [ObjectIdentifier(StubURLProtocol.self)])
        }

        @Test("with no stub, URLSession's own URL-loading classes are left alone")
        func loadingClasses() {
            let own = URLSessionConfiguration.ephemeral.protocolClasses?.map { ObjectIdentifier($0) }
            let configuration = URLSessionTransport.configuration(limits: .init(), protocolClasses: nil)
            #expect(configuration.protocolClasses?.map { ObjectIdentifier($0) } == own)
        }

        @Test(
            "the request carries the URL and the headers it was given and nothing else, and no cookie or cached answer")
        func requestShape() throws {
            let url = HTTPScriptServer().rangeRequest(answering: .stall).url
            let request = try URLSessionTransport.urlRequest(
                for: HTTPTransportRequest(
                    url: url, headers: [.init("Accept-Language", "*"), .init("User-Agent", "Watchword/1.0")],
                    idleTimeout: 5, maximumResponseBytes: 1))
            #expect(request.url?.absoluteString == "https://api.pwnedpasswords.com/range/00001")
            #expect(request.httpMethod == "GET")
            #expect(request.allHTTPHeaderFields == ["Accept-Language": "*", "User-Agent": "Watchword/1.0"])
            #expect(request.httpBody == nil && request.httpBodyStream == nil)
            #expect(request.timeoutInterval == 5)
            #expect(request.httpShouldHandleCookies == false)
            #expect(request.httpShouldUsePipelining == false)
            #expect(request.cachePolicy == .reloadIgnoringLocalAndRemoteCacheData)
        }
    }
#endif
