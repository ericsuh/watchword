import Foundation
import Testing
import WatchwordTestSupport

@testable import WatchwordHygiene

/// What the client adds to a transport (docs/02-architecture.md §13.8): the request it hands over, its time, and the
/// errors. Hostile servers and transports are the adversarial suite's ("HTTP client").
@Suite("HTTP client")
struct TransportHTTPClientTests {
    static let never: TransportHTTPClient.Deadline = { _ in _ = await ScriptedHTTPTransport.cancellation() }

    static func client(
        _ server: HTTPScriptServer, limits: TransportHTTPClient.Limits = TransportHTTPClient.Limits()
    ) -> TransportHTTPClient {
        TransportHTTPClient(limits: limits, deadline: never) { _ in ScriptedHTTPTransport(server: server) }
    }

    @Test("sends exactly the method, URL and headers given, and returns status, headers and body as received")
    func exchange() async throws {
        let server = HTTPScriptServer()
        let request = server.rangeRequest(
            answering: .respond(headers: ["Content-Type": "text/plain"], body: Array("ABC:1\r\n".utf8)))
        let response = try await Self.client(server, limits: .init(idleTimeout: 7)).send(request)
        #expect(
            response
                == HTTPResponse(status: 200, headers: ["Content-Type": "text/plain"], body: Array("ABC:1\r\n".utf8)))

        #expect(request.url.absoluteString == "https://api.pwnedpasswords.com/range/00001")
        #expect(
            server.arrivals(at: "https://api.pwnedpasswords.com/range/00001") == [
                HTTPScriptServer.Arrival(
                    method: "GET", url: "https://api.pwnedpasswords.com/range/00001",
                    headers: ["User-Agent": "Watchword/1.0", "Add-Padding": "true", "Accept-Language": "*"],
                    hasBody: false, idleTimeout: 7)
            ])
    }

    @Test(
        "a status that is an error or a redirect is an answer, returned as it is", arguments: [302, 404, 429, 500, 503])
    func statuses(_ status: Int) async throws {
        let server = HTTPScriptServer()
        let request = server.rangeRequest(answering: .respond(status: status, headers: ["Retry-After": "7"]))
        let response = try await Self.client(server).send(request)
        #expect(response.status == status)
        #expect(response.header("Retry-After") == "7")
    }

    @Test("a body of exactly the limit is accepted, and the limit goes to the transport, never a negative one")
    func limit() async throws {
        let server = HTTPScriptServer()
        let url = server.rangeRequest(answering: .respond(body: Array(repeating: 0x41, count: 4096))).url
        let request = HTTPRequest(url: url, headers: [:], maximumResponseBytes: 4096)
        #expect(try await Self.client(server).send(request).body.count == 4096)
        for (asked, handed) in [(4096, 4096), (0, 0), (-1, 0)] {
            let request = HTTPRequest(url: url, headers: [:], maximumResponseBytes: asked)
            #expect(Self.client(server).transportRequest(for: request).maximumResponseBytes == handed)
        }
    }

    @Test("a request gets a User-Agent and an Accept-Language only where it names none, whatever the spelling")
    func defaultHeaders() {
        let url = HTTPSURL.pwnedRange(PwnedRangePrefix("D0002")!)
        let client = Self.client(HTTPScriptServer())
        for (given, sent) in [
            ([:], [("User-Agent", "Watchword"), ("Accept-Language", "*")]),
            (
                ["user-agent": "A", "Add-Padding": "true"],
                [("Add-Padding", "true"), ("user-agent", "A"), ("Accept-Language", "*")]
            ),
            (["User-Agent": "A", "accept-language": "en"], [("User-Agent", "A"), ("accept-language", "en")]),
        ] as [(HTTPHeaders, [(String, String)])] {
            let request = HTTPRequest(url: url, headers: given, maximumResponseBytes: 1)
            #expect(
                client.transportRequest(for: request).headers
                    == sent.map { HTTPTransportRequest.Header($0.0, $0.1) })
        }
    }

    /// A transport that only throws.
    private struct FailingTransport: HTTPTransport {
        let error: any Error
        func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse { throw error }
    }

    @Test("a transport's refusal is the client's of the same name, and any other error is left as it is")
    func errors() async {
        let request = HTTPScriptServer().rangeRequest(answering: .stall)
        func thrown(_ error: any Error) async -> (any Error)? {
            let client = TransportHTTPClient(limits: .init(), deadline: Self.never) { _ in
                FailingTransport(error: error)
            }
            do {
                _ = try await client.send(request)
                return nil
            } catch {
                return error
            }
        }
        for (refusal, client) in [
            (.invalidRequest, .invalidRequest), (.responseTooLarge, .responseTooLarge),
            (.unexpectedResponse, .unexpectedResponse),
        ] as [(HTTPTransportError, TransportHTTPClientError)] {
            #expect(await thrown(refusal) as? TransportHTTPClientError == client)
        }
        #expect(await thrown(FakeHTTPError.offline) as? FakeHTTPError == .offline)
        #expect(await thrown(CancellationError()) is CancellationError)
    }

    @Test("cancelled, a request ends by throwing")
    func cancellation() async {
        let server = HTTPScriptServer()
        let request = server.rangeRequest(answering: .stall)
        let exchange = Task { try await Self.client(server).send(request) }
        await server.played(request.url)
        exchange.cancel()
        await #expect(throws: CancellationError.self) { try await exchange.value }
    }

    @Test("the client's deadline is told its limits, and is over once the answer is there")
    func deadline() async throws {
        let server = HTTPScriptServer()
        let limits = TransportHTTPClient.Limits(idleTimeout: 1, totalTimeout: 2)
        let told = AsyncStream.makeStream(of: TransportHTTPClient.Limits.self)
        let client = TransportHTTPClient(
            limits: limits,
            deadline: { limits in
                told.continuation.yield(limits)
                _ = await ScriptedHTTPTransport.cancellation()
            }, over: { _ in ScriptedHTTPTransport(server: server) })
        _ = try await client.send(server.rangeRequest(answering: .respond()))
        #expect(await told.stream.first { _ in true } == limits)
        #expect(limits.totalNanoseconds == 2_000_000_000)
    }

    @Test("a request opens the URL it names, and takes an answer from there alone")
    func source() throws {
        let asked = HTTPTransportRequest(
            url: .pwnedRange(PwnedRangePrefix("D0001")!), headers: [], idleTimeout: 1, maximumResponseBytes: 1)
        let url = try asked.foundationURL()
        #expect(url.absoluteString == "https://api.pwnedpasswords.com/range/D0001")
        #expect(asked.isAnswered(from: url))
        for other in [
            "http://api.pwnedpasswords.com/range/D0001", "https://haveibeenpwned.com/range/D0001",
            "https://api.pwnedpasswords.com/range/D0002",
            "https://api.pwnedpasswords.com.collector.example/range/D0001",
            "https://api.pwnedpasswords.com:8443/range/D0001", "https://api.pwnedpasswords.com/range/D0001?x=1",
            "https://someone@api.pwnedpasswords.com/range/D0001",
        ] {
            #expect(!asked.isAnswered(from: URL(string: other)), "\(other)")
        }
        #expect(!asked.isAnswered(from: nil))
        let lookup = HTTPTransportRequest(
            url: .breachedAccount(EmailAddress("someone@example.com")!), headers: [], idleTimeout: 1,
            maximumResponseBytes: 1)
        #expect(lookup.isAnswered(from: try lookup.foundationURL()))
        #expect(
            !lookup.isAnswered(
                from: URL(string: "https://haveibeenpwned.com/api/v3/breachedaccount/someone%40example.com")))
    }

    @Test("neither a request nor its headers print a path or a value")
    func redacted() {
        let request = HTTPTransportRequest(
            url: .breachedAccount(EmailAddress("someone@example.com")!),
            headers: [.init("hibp-api-key", "secretvalue")],
            idleTimeout: 1, maximumResponseBytes: 1)
        var dumped = ""
        dump(request, to: &dumped)
        dump(request.headers, to: &dumped)
        for text in [
            "\(request)", String(reflecting: request), "\(request.headers)", String(reflecting: request.headers),
            dumped,
        ] {
            #expect(!text.contains("someone") && !text.contains("secretvalue"), "\(text)")
            #expect(text.contains("hibp-api-key") || text == dumped)
        }
    }
}
