#if canImport(Darwin)
    import Testing
    import WatchwordAppleServices
    import WatchwordTestSupport

    /// `URLSessionTransport`, the transport that ships, against a hostile server (docs/02-architecture.md §13.8): the
    /// cases and their threats are `AdversarialHTTPTransport`'s. Required on macOS by its `darwin:` line in
    /// `adversarial-suites.txt`.
    @Suite("Adversarial: HTTP transport", .tags(.adversarial))
    struct AdversarialHTTPTransportTests {
        static func transport() -> URLSessionTransport {
            URLSessionTransport(limits: AdversarialHTTPTransport.limits, protocolClasses: [StubURLProtocol.self])
        }

        @Test("a body over the limit is refused, however large, without waiting for its end")
        func oversized() async {
            await AdversarialHTTPTransport.oversized(Self.transport())
        }

        @Test("a server that never answers, or answers and stalls, is given up on when it is cancelled")
        func slow() async {
            await AdversarialHTTPTransport.slow(Self.transport())
        }

        @Test("an answer from anywhere but the URL asked is refused")
        func anotherSource() async {
            await AdversarialHTTPTransport.anotherSource(Self.transport())
        }

        @Test("a body that breaks off is an error, never a shorter answer")
        func brokenOff() async {
            await AdversarialHTTPTransport.brokenOff(Self.transport())
        }

        @Test("a redirect's status is the answer, and its location is not opened")
        func redirectStatus() async throws {
            try await AdversarialHTTPTransport.redirectStatus(Self.transport())
        }

        @Test("the transport brings nothing of an answer to the next request")
        func remembered() async throws {
            try await AdversarialHTTPTransport.remembered(Self.transport())
        }

        @Test("a redirect the loading system reports is never followed, to another host or to plain HTTP")
        func reportedRedirect() async {
            await AdversarialHTTPTransport.reportedRedirect(Self.transport())
        }
    }
#endif
