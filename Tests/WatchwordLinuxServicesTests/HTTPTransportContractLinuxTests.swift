#if os(Linux)
    import Foundation
    import Testing
    import WatchwordHygiene
    import WatchwordLinuxServices
    import WatchwordTestSupport

    /// The `HTTPTransport` contract over corelibs' `URLSession`, with `StubURLProtocol` for the network
    /// (docs/02-architecture.md §13.8; ADR 0012, D2).
    @Suite("corelibs URLSession transport")
    struct HTTPTransportContractLinuxTests {
        /// As long as the limits allow, so a loaded machine's scheduling decides nothing.
        static func subject() -> HTTPTransportContract.Subject<CorelibsURLSessionTransport> {
            HTTPTransportContract.Subject(
                CorelibsURLSessionTransport(
                    limits: TransportHTTPClient.Limits(idleTimeout: 600, totalTimeout: 600),
                    protocolClasses: [StubURLProtocol.self]),
                server: StubURLProtocol.server,
                platformAddedHeaders: CorelibsURLSessionTransport.platformAddedHeaders)
        }

        @Test("meets the contract but for a reported redirect, which it declares")
        func contract() async throws {
            let reason =
                "corelibs ends the process on a redirect a URL-loading class reports, before it asks any delegate"
            let found = try await HTTPTransportContract.violations(
                Self.subject(), reportedRedirects: .declared(.unmet(reason: reason)))
            #expect(found == [])
        }

        /// The declared obligation, run in a process of its own: corelibs ends it before any delegate is asked. The day
        /// it no longer does, this fails, and the declaration goes.
        @Test("a reported redirect ends the process, in corelibs")
        func reportedRedirect() async throws {
            let result = await #expect(processExitsWith: .failure, observing: [\.standardErrorContent]) {
                _ = await HTTPTransportContract.refusesReportedRedirect(HTTPTransportContractLinuxTests.subject())
            }
            let said = String(decoding: try #require(result).standardErrorContent, as: UTF8.self)
            #expect(said.contains("doesn't currently handle redirects directly"), "\(said)")
        }
    }
#endif
