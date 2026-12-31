import Foundation
import Testing
import WatchwordHygiene
import WatchwordTestSupport

/// The cases of the two "HTTP transport" suites, over a transport that talks to `StubURLProtocol` through a real
/// `URLSession`. No suite here: each platform's file runs all of these over its own transport.
///
/// Threat model: **A1**, as in "HTTP client". What a transport alone can see of an exchange is held by the port's
/// contract, whose checks these run; the client that ships is then put on the transport, for the same answers.
enum AdversarialHTTPTransport {
    /// A deadline no test reaches: it returns only when the exchange is over and its task cancelled.
    static let never: TransportHTTPClient.Deadline = { _ in _ = await ScriptedHTTPTransport.cancellation() }

    /// The loading system's own timers are as long as the limits allow: a loaded runner may be slow to schedule the
    /// read loop, and that must not turn "refused at the limit" into "timed out".
    static let limits = TransportHTTPClient.Limits(idleTimeout: 600, totalTimeout: 600)

    /// A1 answers with a body one byte over the limit, with one of 16 MiB, and with one that reaches the limit and
    /// keeps coming: reading stops there, so that memory is bounded by the limit and not by the server.
    static func oversized<Transport: HTTPTransport>(_ transport: Transport) async {
        let found = await HTTPTransportContract.stopsPastTheLimit(subject(transport))
        #expect(found == [])
        for size in [2 << 20 + 1, 16 << 20] {
            let request = server.rangeRequest(answering: .respond(body: Array(repeating: 0x30, count: size)))
            #expect(request.maximumResponseBytes == 2 << 20)
            await #expect(throws: TransportHTTPClientError.responseTooLarge) {
                try await client(on: transport).send(request)
            }
        }
    }

    /// A1 accepts the connection and never answers, or sends the headers and a few bytes and then nothing: a transport
    /// that did not end when it is cancelled would hold the scan open for as long as A1 likes, past the client's
    /// deadline.
    static func slow<Transport: HTTPTransport>(_ transport: Transport) async {
        let found = await HTTPTransportContract.endsWhenCancelled(subject(transport))
        #expect(found == [])
        for answer in [.stall, .drip(Array("00000".utf8))] as [HTTPScriptServer.Answer] {
            let request = server.rangeRequest(answering: answer)
            await #expect(throws: TransportHTTPClientError.timedOut) {
                try await client(on: transport) { _ in await server.played(request.url) }.send(request)
            }
        }
    }

    /// A1 answers in another's name: from another host, another path or plain HTTP, which is what a redirect that was
    /// followed after all would look like, or with something that is not HTTP.
    static func anotherSource<Transport: HTTPTransport>(_ transport: Transport) async {
        let found = await HTTPTransportContract.refusesAnotherSourceOfTheAnswer(subject(transport))
        #expect(found == [])
    }

    /// A1 drops the connection in the middle of a range, before the line of the person's own password: what had arrived
    /// must not be read as the whole range, which would say "not breached".
    static func brokenOff<Transport: HTTPTransport>(_ transport: Transport) async {
        let found = await HTTPTransportContract.throwsWhenTheBodyBreaksOff(subject(transport))
        #expect(found == [])
    }

    /// A1 answers with a redirect to a host of its choosing, or to plain HTTP on the same host, as a plain answer.
    static func redirectStatus<Transport: HTTPTransport>(_ transport: Transport) async throws {
        let found = try await HTTPTransportContract.returnsRedirectStatusAsResponse(subject(transport))
        #expect(found == [])
    }

    /// The same, as the loading system reports a redirect it could follow: the request, with its headers, never reaches
    /// the new location.
    static func reportedRedirect<Transport: HTTPTransport>(_ transport: Transport) async {
        let found = await HTTPTransportContract.refusesReportedRedirect(subject(transport))
        #expect(found == [])
    }

    /// A1 sets a cookie, and would know the vault again by it at the next check; or lets its answer be cached, which
    /// would keep a prefix past the lock. What this shows is that the transport itself brings neither back. That
    /// `URLSession` stores and sends no cookie it cannot show, since a URL-loading class stands in for the part that
    /// would (`StubURLProtocol`); on the transport that ships, "URLSession transport"'s tests of its session and its
    /// request do.
    static func remembered<Transport: HTTPTransport>(_ transport: Transport) async throws {
        let found = try await HTTPTransportContract.keepsNothingForTheNextRequest(subject(transport))
        #expect(found == [])
    }

    private static let server = StubURLProtocol.server

    private static func subject<Transport: HTTPTransport>(
        _ transport: Transport
    ) -> HTTPTransportContract.Subject<Transport> {
        HTTPTransportContract.Subject(transport, server: server)
    }

    private static func client(
        on transport: some HTTPTransport, deadline: @escaping TransportHTTPClient.Deadline = never
    ) -> TransportHTTPClient {
        TransportHTTPClient(limits: limits, deadline: deadline) { _ in transport }
    }
}
