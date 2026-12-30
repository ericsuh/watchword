#if os(Linux)
    import Testing
    import WatchwordLinuxServices
    import WatchwordTestSupport

    /// `CorelibsURLSessionTransport`, the tests' transport, against a hostile server (docs/02-architecture.md §13.8):
    /// the cases and their threats are `AdversarialHTTPTransport`'s. It ships nowhere; what it shows is that the cases
    /// hold over a second loading system, on every pull request. Required on Linux by its `linux:` line in
    /// `adversarial-suites.txt`.
    @Suite("Adversarial: HTTP transport, Linux", .tags(.adversarial))
    struct AdversarialHTTPTransportLinuxTests {
        static func transport() -> CorelibsURLSessionTransport {
            CorelibsURLSessionTransport(
                limits: AdversarialHTTPTransport.limits, protocolClasses: [StubURLProtocol.self])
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

        /// Corelibs ends the process before any code of the transport could refuse, so nothing follows the redirect
        /// here either; the run is a process of its own (ADR 0012, D2).
        @Test("a redirect the loading system reports ends the process and is not followed")
        func reportedRedirect() async throws {
            let result = await #expect(processExitsWith: .failure, observing: [\.standardErrorContent]) {
                await AdversarialHTTPTransport.reportedRedirect(AdversarialHTTPTransportLinuxTests.transport())
            }
            let said = String(decoding: try #require(result).standardErrorContent, as: UTF8.self)
            #expect(said.contains("doesn't currently handle redirects directly"), "\(said)")
        }
    }
#endif
