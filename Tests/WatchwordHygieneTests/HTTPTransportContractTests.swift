import Foundation
import SecureMemory
import Testing
import WatchwordHygiene
import WatchwordTestSupport

/// The `HTTPTransport` contract over the scripted transport, and against a transport with one fault at a time, so that
/// every obligation is known to be one that can fail (ADR 0012, D2).
@Suite("HTTP transport contract")
struct HTTPTransportContractTests {
    @Test("the scripted transport meets the contract")
    func scripted() async throws {
        let server = HTTPScriptServer()
        let subject = HTTPTransportContract.Subject(ScriptedHTTPTransport(server: server), server: server)
        let found = try await HTTPTransportContract.violations(subject)
        #expect(found == [])
    }

    @Test("a header the platform is documented to add is not held against a transport")
    func platformHeaders() async throws {
        let server = HTTPScriptServer()
        let transport = BrokenHTTPTransport(server: server, flaw: .addsHeader)
        let found = try await HTTPTransportContract.sendsExactlyTheRequest(
            .init(transport, server: server, platformAddedHeaders: ["accept"]))
        #expect(found == [])
    }

    @Test("a transport with one fault is found out", arguments: BrokenHTTPTransport.Flaw.allCases)
    func broken(_ flaw: BrokenHTTPTransport.Flaw) async throws {
        let server = HTTPScriptServer()
        let subject = HTTPTransportContract.Subject(BrokenHTTPTransport(server: server, flaw: flaw), server: server)
        let found = try await HTTPTransportContract.findings(subject, checkingReportedRedirects: true)
        #expect(found.contains(flaw.rawValue), "\(found)")
    }
}

/// Plays the server like `ScriptedHTTPTransport`, but for one fault.
struct BrokenHTTPTransport: HTTPTransport {
    /// Each by the finding it must cause.
    enum Flaw: String, CaseIterable, Sendable {
        case sendsTwice = "sent 2 requests to the URL given for one"
        case resendsOnError = "sent 2 requests for one, answered: a 429"
        case resendsAfterBreak = "sent 2 requests for one, answered: a body that broke off"
        case resendsWhenTooLarge = "sent 2 requests for one, answered: a body one byte over the limit"
        case changesMethod = "sent the method POST for GET"
        case dropsHeader = "did not send User-Agent"
        case addsHeader = "added the header Accept"
        case sendsBody = "sent a body"
        case ownIdleTimeout = "did not take the idle timeout from the request"
        case alwaysOK = "returned the status 200 for 404"
        case dropsHeadersOfAnswer = "lost a header of the answer"
        case losesLastPiece = "returned 98304 bytes for 100000"
        case followsStatus = "opened the location of a 302"
        case followsReported = "followed a redirect to http://api.pwnedpasswords.com"
        case readsOn = "returned 16777216 bytes of a body far over the limit"
        case cutsAtLimit = "returned 65536 bytes of a body one byte over the limit"
        case wrongErrorForSize = "did not say that a body that never ends is too large"
        case anyHost = "took an answer from another host"
        case anyPort = "took an answer from another port"
        case anyPath = "took an answer from another path"
        case anyQuery = "took an answer from another query"
        case anyScheme = "took an answer from plain HTTP"
        case anyProtocol = "took an answer from no HTTP"
        case wrongErrorForSource = "did not say that an answer from another host is unexpected"
        case partialBody = "returned the 5 bytes of a body that broke off"
        case emptyForLost = "returned the 0 bytes of a body that broke off"
        case answersWhenCancelled = "answered after a cancellation: a silent server"
        case partialWhenCancelled = "answered after a cancellation: a body that stopped"
        case startsCancelled = "answered after a cancellation: before it began"
        case sendsCancelled = "sent a request that was cancelled before it began"
        case caches = "answered a request again without sending it"
        case keepsAnswers = "kept an answer for the next request"
        case keepsCookies = "sent something of an answer with the next request"
        case mixesUp = "mixed up the answers of two requests"
    }

    private struct Memory: Sendable {
        var answers: [String: HTTPResponse] = [:]
        var cookies: [String: String] = [:]
    }

    let server: HTTPScriptServer
    let flaw: Flaw
    private let memory = LockedValue(Memory())

    init(server: HTTPScriptServer, flaw: Flaw) {
        self.server = server
        self.flaw = flaw
    }

    func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse {
        let url = try request.foundationURL().absoluteString
        if Task.isCancelled, flaw == .startsCancelled { return HTTPResponse(status: 200) }
        if flaw != .sendsCancelled { try Task.checkCancellation() }
        if flaw == .caches, let kept = memory.withLock({ $0.answers[url] }) { return kept }
        defer { server.finishedPlaying(url) }
        let arrival = arrival(of: request, at: url)
        if flaw == .sendsTwice { _ = server.receive(arrival) }
        let limit = request.maximumResponseBytes
        switch server.receive(arrival) {
        case .respond(let status, let headers, let body)?:
            if flaw == .resendsOnError, status >= 429 { _ = server.receive(arrival) }
            if flaw == .resendsWhenTooLarge, body.count > limit { _ = server.receive(arrival) }
            if flaw == .followsStatus, let location = headers["Location"] {
                _ = server.receive(self.arrival(of: request, at: location))
            }
            let answer = try whole(status: status, headers: headers, body: body, limit: limit)
            memory.withLock { memory in
                if headers["ETag"] != nil { memory.answers[url] = answer }
                memory.cookies[url] = headers["Set-Cookie"]
            }
            return answer
        case .respondAs(let other, let body)?:
            let taken: Flaw =
                if other.contains("collector") {
                    .anyHost
                } else if other.hasPrefix("http:") {
                    .anyScheme
                } else if other.contains(":8443") {
                    .anyPort
                } else if other.contains("?") {
                    .anyQuery
                } else {
                    .anyPath
                }
            if flaw == taken { return HTTPResponse(status: 200, body: body) }
            throw flaw == .wrongErrorForSource ? FakeHTTPError.offline : HTTPTransportError.unexpectedResponse
        case .answerWithoutHTTP(let body)?:
            if flaw == .anyProtocol { return HTTPResponse(status: 200, body: body) }
            throw HTTPTransportError.unexpectedResponse
        case .redirect(let location)?:
            if flaw == .followsReported { _ = server.receive(self.arrival(of: request, at: location)) }
            return HTTPResponse(status: 302)
        case .stall?:
            server.finishedPlaying(url)
            let cancelled = await ScriptedHTTPTransport.cancellation()
            if flaw == .answersWhenCancelled { return HTTPResponse(status: 200) }
            throw cancelled
        case .drip(let start)?:
            if start.count > limit {
                throw flaw == .wrongErrorForSize ? FakeHTTPError.offline : HTTPTransportError.responseTooLarge
            }
            server.finishedPlaying(url)
            let cancelled = await ScriptedHTTPTransport.cancellation()
            if flaw == .partialWhenCancelled { return HTTPResponse(status: 200, body: start) }
            throw cancelled
        case .breakOff(let start)?:
            if flaw == .resendsAfterBreak { _ = server.receive(arrival) }
            if flaw == (start.isEmpty ? .emptyForLost : .partialBody) { return HTTPResponse(status: 200, body: start) }
            throw FakeHTTPError.offline
        case nil:
            throw FakeHTTPError.nothingScripted
        }
    }

    private func arrival(of request: HTTPTransportRequest, at url: String) -> HTTPScriptServer.Arrival {
        var headers = Dictionary(uniqueKeysWithValues: request.headers.map { ($0.name, $0.value) })
        if flaw == .dropsHeader { headers["User-Agent"] = nil }
        if flaw == .addsHeader { headers["Accept"] = "*/*" }
        if flaw == .keepsCookies { headers["Cookie"] = memory.withLock { $0.cookies[url] } }
        return HTTPScriptServer.Arrival(
            method: flaw == .changesMethod ? "POST" : "GET", url: url, headers: headers, hasBody: flaw == .sendsBody,
            idleTimeout: flaw == .ownIdleTimeout ? 60 : request.idleTimeout,
            hasKeptAnswer: flaw == .keepsAnswers && memory.withLock { $0.answers[url] != nil })
    }

    private func whole(status: Int, headers: [String: String], body: [UInt8], limit: Int) throws -> HTTPResponse {
        var answer = HTTPResponse(status: status, headers: headers, body: body)
        if flaw == .alwaysOK { answer.status = 200 }
        if flaw == .dropsHeadersOfAnswer { answer.headers = [:] }
        if flaw == .losesLastPiece { answer.body = Array(body.prefix(body.count / (16 << 10) * (16 << 10))) }
        if flaw == .mixesUp, body.count == 40_000 { answer.body = Array(repeating: 3 - body[0], count: 40_000) }
        if body.count > limit {
            if flaw == .cutsAtLimit { answer.body = Array(body.prefix(limit)) }
            guard flaw == .cutsAtLimit || flaw == .readsOn else { throw HTTPTransportError.responseTooLarge }
        }
        return answer
    }
}
