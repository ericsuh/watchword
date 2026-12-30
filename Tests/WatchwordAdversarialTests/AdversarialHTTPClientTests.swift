import Foundation
import Testing
import WatchwordHygiene
import WatchwordTestSupport

/// `TransportHTTPClient`, the HTTP client that ships, against a hostile server and a transport that does not do its
/// part (docs/02-architecture.md §13.2, §13.8). Its transports are "HTTP transport"'s.
///
/// Threat model: **A1 on the network path or at the service**: a compromised or impersonated Pwned Passwords endpoint
/// (inside TLS: a mis-issued certificate, a CDN, the operator), able to answer any request with any status, headers and
/// body, at any pace. It must not be able to exhaust memory, hold a scan open, or send the request, with the prefix and
/// the API key's header, anywhere else.
@Suite("Adversarial: HTTP client", .tags(.adversarial))
struct AdversarialHTTPClientTests {
    /// A transport that hands back the whole body whatever the limit.
    private struct UnboundedTransport: HTTPTransport {
        let size: Int
        func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse {
            HTTPResponse(status: 200, body: Array(repeating: 0x30, count: size))
        }
    }

    private static func scripted(
        _ server: HTTPScriptServer, deadline: @escaping TransportHTTPClient.Deadline = AdversarialHTTPTransport.never
    ) -> TransportHTTPClient {
        TransportHTTPClient(limits: .init(), deadline: deadline) { _ in ScriptedHTTPTransport(server: server) }
    }

    /// A1 sends more than the limit, and the transport does not stop: the client refuses the body all the same, so what
    /// parses it is never handed more than it was written for.
    @Test("a body past the limit that a transport hands back anyway is refused", arguments: [1, 14 << 20])
    func unboundedTransport(_ excess: Int) async throws {
        let request = HTTPScriptServer().rangeRequest(answering: .stall)
        let limit = request.maximumResponseBytes
        #expect(limit == 2 << 20)
        func client(_ size: Int) -> TransportHTTPClient {
            TransportHTTPClient(limits: .init(), deadline: AdversarialHTTPTransport.never) { _ in
                UnboundedTransport(size: size)
            }
        }
        #expect(try await client(limit).send(request).body.count == limit)
        await #expect(throws: TransportHTTPClientError.responseTooLarge) {
            try await client(limit + excess).send(request)
        }
    }

    /// A1 accepts the connection and never answers, or sends the headers and a few bytes and then nothing: the client
    /// gives up at its deadline rather than holding the scan open, and the exchange is cancelled. The deadline is
    /// injected (it passes once the request arrived), so no test waits on a clock.
    @Test(
        "a server that never answers, or answers and stalls, is given up on at the deadline",
        arguments: [.stall, .drip(Array("00000".utf8))] as [HTTPScriptServer.Answer])
    func slow(_ answer: HTTPScriptServer.Answer) async {
        let server = HTTPScriptServer()
        let request = server.rangeRequest(answering: answer)
        await #expect(throws: TransportHTTPClientError.timedOut) {
            try await Self.scripted(server, deadline: { _ in await server.played(request.url) }).send(request)
        }
    }

    /// A limit of infinity, NaN or a negative number (from a corrupted setting) must neither trap the conversion to
    /// nanoseconds nor switch the deadline off.
    @Test("time limits are held to their range, whatever is asked")
    func clampedLimits() {
        for (asked, held) in zip(
            [Double.infinity, -.infinity, .nan, -5, 0, 1e300, 30], [600.0, 0.001, 600, 0.001, 0.001, 600, 30])
        {
            let limits = TransportHTTPClient.Limits(idleTimeout: asked, totalTimeout: asked)
            #expect(limits.totalTimeout == held)
            #expect(limits.idleTimeout == held)
            #expect(limits.totalNanoseconds <= 600_000_000_000)
            let client = TransportHTTPClient(limits: limits) { given in
                #expect(given == limits, "the transport's timeouts are the client's limits")
                return ScriptedHTTPTransport(server: HTTPScriptServer())
            }
            #expect(client.limits == limits)
        }
    }

    /// The service, or whoever reads the request inside TLS (A1), learns the prefix and the app's name: a header beyond
    /// the caller's and the two fixed ones would be more, such as the device's model or languages.
    @Test("what is sent is the caller's request, a User-Agent and an Accept-Language, and nothing else")
    func headers() async throws {
        let server = HTTPScriptServer()
        let request = server.rangeRequest(answering: .respond())
        _ = try await Self.scripted(server).send(request)
        let arrivals = server.arrivals(at: "https://api.pwnedpasswords.com/range/00001")
        #expect(
            arrivals.map(\.headers) == [
                ["Add-Padding": "true", "User-Agent": "Watchword/1.0", "Accept-Language": "*"]
            ])
        #expect(arrivals.map(\.hasBody) == [false])
    }

    /// A1 redirects the request to a host of its choosing: the 3xx is the answer, and the range client reads it as a
    /// check that failed, never as "not breached".
    @Test("a redirect is returned as it is, and is a failed check", arguments: [301, 302, 303, 307, 308])
    func redirect(_ status: Int) async throws {
        let server = HTTPScriptServer()
        let location = "https://collector.example/range/00001"
        let request = server.rangeRequest(answering: .respond(status: status, headers: ["Location": location]))
        let client = Self.scripted(server)
        #expect(try await client.send(request).status == status)
        #expect(server.arrivals(at: location) == [])
        let range = PwnedPasswordsClient(
            http: client, cache: InMemoryPwnedRangeCache(), userAgent: .app(version: "1.0"))
        let digest = PasswordDigest(utf8Of: "correct horse")
        server.script(
            .respond(status: status, headers: ["Location": location]), for: range.request(for: digest.prefix).url)
        await #expect(throws: PwnedPasswordsError.unexpectedStatus(status)) {
            try await range.check(digest, in: UUID(), now: Date(timeIntervalSince1970: 0))
        }
    }
}
