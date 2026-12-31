import Foundation
import WatchwordHygiene

/// The `HTTPTransport` contract (docs/02-architecture.md §13.8; ADR 0012, D1 and D2): what only a transport can see of
/// an exchange, and so what `TransportHTTPClient` cannot check. Each check returns what it found wrong. Several are
/// also the "Adversarial: HTTP transport" suites'. `mise-tasks/test/contract-runs.txt` lists every implementation and
/// where it runs.
///
/// A transport that never ends an exchange hangs its run. Nothing here waits on a clock, and no suite that runs it has
/// a time limit: one would measure how busy the machine is (five minutes failed correct transports beside two other
/// test runs).
package enum HTTPTransportContract {
    package static let port = "HTTPTransport"

    /// A transport and the server it talks to.
    package struct Subject<Transport: HTTPTransport>: Sendable {
        package let transport: Transport
        package let server: HTTPScriptServer
        /// The headers the type documents that its platform adds.
        package let platformAddedHeaders: [String]

        package init(_ transport: Transport, server: HTTPScriptServer, platformAddedHeaders: [String] = []) {
            self.transport = transport
            self.server = server
            self.platformAddedHeaders = platformAddedHeaders
        }
    }

    /// How a run answers `refusesReportedRedirect`.
    package enum ReportedRedirects {
        case checked
        /// The transport's loading system ends the process on one: the run declares it, and runs it in a process of its
        /// own.
        case declared(ContractDeclaration.Kind)
    }

    /// The run of the contract over one transport, with the lines that say it ran and what it declares.
    package static func violations<Transport: HTTPTransport>(
        _ subject: Subject<Transport>, reportedRedirects: ReportedRedirects = .checked
    ) async throws -> [String] {
        try ContractRun.began(port, by: Transport.self)
        switch reportedRedirects {
        case .checked:
            return try await findings(subject, checkingReportedRedirects: true)
        case .declared(let kind):
            try ContractDeclaration(
                port: port, implementation: Transport.self, obligation: "refusesReportedRedirect", kind: kind
            ).write()
            return try await findings(subject, checkingReportedRedirects: false)
        }
    }

    /// `violations` without the lines, for a test of the contract itself.
    package static func findings<Transport: HTTPTransport>(
        _ subject: Subject<Transport>, checkingReportedRedirects: Bool
    ) async throws -> [String] {
        var found: [String] = []
        found += try await sendsExactlyTheRequest(subject)
        found += try await returnsTheAnswerAsItCame(subject)
        found += try await returnsRedirectStatusAsResponse(subject)
        if checkingReportedRedirects { found += await refusesReportedRedirect(subject) }
        found += await stopsPastTheLimit(subject)
        found += await refusesAnotherSourceOfTheAnswer(subject)
        found += await throwsWhenTheBodyBreaksOff(subject)
        found += await endsWhenCancelled(subject)
        found += try await keepsNothingForTheNextRequest(subject)
        found += try await answersEachRequestWithItsOwn(subject)
        return found
    }

    /// One request arrives, once: its method, its whole URL, its headers and no others but those the type documents, no
    /// body, and its idle timeout as the time a server may be silent.
    package static func sendsExactlyTheRequest<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async throws -> [String] {
        let range = subject.server.rangeRequest(answering: .respond())
        let account = BreachedAccountClient(http: FakeHTTPClient(), userAgent: .app(version: "1.0")).request(
            disclosing: .confirmedByPerson(sending: EmailAddress("a/b+\(range.url.path.suffix(5))@example.com")!),
            apiKey: HIBPAPIKey(String(repeating: "a", count: 32))!)
        subject.server.script(.respond(), for: account.url)
        var found: [String] = []
        for url in [range.url, account.url] {
            let headers = ["Accept-Language": "*", "Add-Padding": "true", "User-Agent": "Watchword/1.0"]
            _ = try await subject.transport.send(
                HTTPTransportRequest(
                    url: url, headers: headers.sorted { $0.key < $1.key }.map { .init($0.key, $0.value) },
                    idleTimeout: 432, maximumResponseBytes: 8))
            let arrivals = subject.server.arrivals(at: url.absoluteString)
            guard arrivals.count == 1, let arrival = arrivals.first else {
                found.append("sent \(arrivals.count) requests to the URL given for one")
                continue
            }
            if arrival.method != "GET" { found.append("sent the method \(arrival.method) for GET") }
            for (name, value) in headers where arrival.header(name) != value { found.append("did not send \(name)") }
            let known = Set((headers.keys + subject.platformAddedHeaders).map { $0.lowercased() })
            for name in arrival.headers.keys.sorted() where !known.contains(name.lowercased()) {
                found.append("added the header \(name)")
            }
            if arrival.hasBody { found.append("sent a body") }
            if arrival.idleTimeout != 432 { found.append("did not take the idle timeout from the request") }
        }
        return found
    }

    /// The status, the headers and every byte of the body, up to exactly the limit and across any number of pieces. An
    /// answer that says to try later is the answer: when to ask again is the scan's to decide.
    package static func returnsTheAnswerAsItCame<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async throws -> [String] {
        var found: [String] = []
        let long = (0..<100_000).map { UInt8(truncatingIfNeeded: $0 &* 31) }
        for (status, body) in [
            (200, []), (200, [0, 0xFF, 0x0D, 0x0A]), (200, long), (404, [1]), (429, []), (503, [2]),
        ] {
            let url = subject.server.rangeRequest(
                answering: .respond(status: status, headers: ["Retry-After": "7"], body: body)
            ).url
            let response = try await subject.transport.send(request(url, limit: body.count))
            if response.status != status { found.append("returned the status \(response.status) for \(status)") }
            if response.header("retry-after") != "7" { found.append("lost a header of the answer") }
            if response.body != body { found.append("returned \(response.body.count) bytes for \(body.count)") }
            found += sentOnce(url, answered: "a \(status)", subject)
        }
        return found
    }

    /// An answer whose status is a redirect's is returned like any other, and its location is not opened.
    package static func returnsRedirectStatusAsResponse<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async throws -> [String] {
        var found: [String] = []
        for status in [301, 302, 307, 308] {
            let location = subject.server.rangeRequest(answering: .respond()).url.absoluteString
            let url = subject.server.rangeRequest(
                answering: .respond(status: status, headers: ["Location": location], body: [1])
            ).url
            let response = try await subject.transport.send(request(url))
            if response.status != status || response.header("Location") != location || response.body != [1] {
                found.append("did not return a \(status) as the answer")
            }
            if !subject.server.arrivals(at: location).isEmpty { found.append("opened the location of a \(status)") }
            found += sentOnce(url, answered: "a \(status)", subject)
        }
        return found
    }

    /// A redirect the loading system reports, and could follow, is not followed: to another host, or to plain HTTP on
    /// the same one. The answer is the 3xx, or an error.
    package static func refusesReportedRedirect<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async -> [String] {
        var found: [String] = []
        for start in ["https://collector.example", "http://api.pwnedpasswords.com"] {
            let own = subject.server.rangeRequest(answering: .stall).url
            let location = start + own.path
            subject.server.script(.redirect(to: location), for: own)
            if let response = try? await subject.transport.send(request(own)), !(300..<400).contains(response.status) {
                found.append("answered a redirect with a \(response.status)")
            }
            if !subject.server.arrivals(at: location).isEmpty { found.append("followed a redirect to \(start)") }
            found += sentOnce(own, answered: "a redirect", subject)
        }
        return found
    }

    /// A body one byte over the limit, one far over it, and one that passes it and never ends: each is
    /// `responseTooLarge`, the last without waiting for more. A transport that returned one of the others does not
    /// count, and would wait for the end of the last for ever: it is not asked for that.
    package static func stopsPastTheLimit<Transport: HTTPTransport>(_ subject: Subject<Transport>) async -> [String] {
        let over: [(name: String, limit: Int, answer: HTTPScriptServer.Answer)] = [
            ("a body where none is allowed", 0, .respond(body: [1])),
            ("a body one byte over the limit", 64 << 10, .respond(body: Array(repeating: 0x30, count: 64 << 10 + 1))),
            ("a body far over the limit", 64 << 10, .respond(body: Array(repeating: 0x30, count: 16 << 20))),
            ("a body that never ends", 1024, .drip(Array(repeating: 0x31, count: 2048))),
        ]
        var found: [String] = []
        var counts = true
        for (name, limit, answer) in over {
            if case .drip = answer, !counts { break }
            let url = subject.server.rangeRequest(answering: answer).url
            do {
                let response = try await subject.transport.send(request(url, limit: limit))
                counts = false
                found.append("returned \(response.body.count) bytes of \(name)")
            } catch HTTPTransportError.responseTooLarge {
            } catch {
                found.append("did not say that \(name) is too large")
            }
            found += sentOnce(url, answered: name, subject)
        }
        return found
    }

    /// An answer that comes from another host, port, path or query, or over plain HTTP, or is not HTTP, is
    /// `unexpectedResponse`.
    package static func refusesAnotherSourceOfTheAnswer<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async -> [String] {
        var found: [String] = []
        for name in ["another host", "another port", "another path", "another query", "plain HTTP", "no HTTP"] {
            let url = subject.server.rangeRequest(answering: .stall).url
            let body = Array("0:1".utf8)
            let answer: HTTPScriptServer.Answer =
                switch name {
                case "another host": .respondAs(url: "https://collector.example" + url.path, body: body)
                case "another port": .respondAs(url: "https://" + url.host.name + ":8443" + url.path, body: body)
                case "another path": .respondAs(url: url.absoluteString + "0", body: body)
                case "another query": .respondAs(url: url.absoluteString + "?0", body: body)
                case "plain HTTP": .respondAs(url: "http://" + url.host.name + url.path, body: body)
                default: .answerWithoutHTTP(body: body)
                }
            subject.server.script(answer, for: url)
            do {
                _ = try await subject.transport.send(request(url))
                found.append("took an answer from \(name)")
            } catch HTTPTransportError.unexpectedResponse {
            } catch {
                found.append("did not say that an answer from \(name) is unexpected")
            }
            found += sentOnce(url, answered: "from \(name)", subject)
        }
        return found
    }

    /// A connection lost before the body, or in the middle of it, is an error: what a range check has read of a range
    /// must never pass for the whole of it, where a breached password could be missing.
    package static func throwsWhenTheBodyBreaksOff<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async -> [String] {
        var found: [String] = []
        for start in [[], Array("00000".utf8)] as [[UInt8]] {
            let url = subject.server.rangeRequest(answering: .breakOff(start)).url
            if (try? await subject.transport.send(request(url))) != nil {
                found.append("returned the \(start.count) bytes of a body that broke off")
            }
            found += sentOnce(url, answered: "a body that broke off", subject)
        }
        return found
    }

    /// Cancelled, an exchange ends by throwing: while the server is silent, in the middle of a body, and before it
    /// began, when nothing is sent at all.
    package static func endsWhenCancelled<Transport: HTTPTransport>(_ subject: Subject<Transport>) async -> [String] {
        var found: [String] = []
        let answers: [(name: String, answer: HTTPScriptServer.Answer)] = [
            ("a silent server", .stall), ("a body that stopped", .drip(Array("00000".utf8))),
        ]
        for (name, answer) in answers {
            let url = subject.server.rangeRequest(answering: answer).url
            let exchange = Task {
                defer { subject.server.finishedPlaying(url.absoluteString) }
                return try await subject.transport.send(request(url))
            }
            await subject.server.played(url)
            exchange.cancel()
            if (try? await exchange.value) != nil { found.append("answered after a cancellation: \(name)") }
            found += sentOnce(url, answered: name, subject)
        }
        let url = subject.server.rangeRequest(answering: .stall).url
        let (gate, open) = AsyncStream.makeStream(of: Never.self)
        let exchange = Task {
            for await _ in gate {}
            return try await subject.transport.send(request(url))
        }
        exchange.cancel()
        open.finish()
        if (try? await exchange.value) != nil { found.append("answered after a cancellation: before it began") }
        // Another exchange first, so that a loading system started all the same has had a turn to load.
        _ = try? await subject.transport.send(request(subject.server.rangeRequest(answering: .respond()).url))
        if !subject.server.arrivals(at: url.absoluteString).isEmpty {
            found.append("sent a request that was cancelled before it began")
        }
        return found
    }

    /// The same request again, after an answer that sets a cookie and may be cached, arrives again and as it did
    /// before, with no kept answer beside it. What a loading system does with a cookie or a cached answer where the
    /// server cannot see it, `StubURLProtocol` says: over a real one, the test of its session's settings is what holds
    /// the rest.
    package static func keepsNothingForTheNextRequest<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async throws -> [String] {
        let url = subject.server.rangeRequest(
            answering: .respond(
                headers: [
                    "Set-Cookie": "seen=1; Path=/; Secure", "Cache-Control": "public, max-age=31536000",
                    "ETag": "\"1\"",
                ], body: [1])
        ).url
        for _ in 0..<2 { _ = try await subject.transport.send(request(url)) }
        let arrivals = subject.server.arrivals(at: url.absoluteString)
        guard arrivals.count == 2 else { return ["answered a request again without sending it"] }
        if arrivals.contains(where: \.hasKeptAnswer) { return ["kept an answer for the next request"] }
        return arrivals[0] == arrivals[1] ? [] : ["sent something of an answer with the next request"]
    }

    /// Two exchanges at once each get the answer to their own request.
    package static func answersEachRequestWithItsOwn<Transport: HTTPTransport>(
        _ subject: Subject<Transport>
    ) async throws -> [String] {
        let bodies = (1...2).map { [UInt8](repeating: $0, count: 40_000) }
        let urls = bodies.map { subject.server.rangeRequest(answering: .respond(body: $0)).url }
        async let first = subject.transport.send(request(urls[0]))
        async let second = subject.transport.send(request(urls[1]))
        let answers = try await [first.body, second.body]
        return (answers == bodies ? [] : ["mixed up the answers of two requests"])
            + urls.flatMap { sentOnce($0, answered: "beside another", subject) }
    }

    /// Whatever became of it, a request that was sent was sent once: trying again is for `ScanSchedule`, which pays for
    /// each request and backs off (docs/02-architecture.md §13.3).
    private static func sentOnce<Transport: HTTPTransport>(
        _ url: HTTPSURL, answered answer: String, _ subject: Subject<Transport>
    ) -> [String] {
        let count = subject.server.arrivals(at: url.absoluteString).count
        return count == 1 ? [] : ["sent \(count) requests for one, answered: \(answer)"]
    }

    private static func request(_ url: HTTPSURL, limit: Int = 1 << 20) -> HTTPTransportRequest {
        HTTPTransportRequest(
            url: url, headers: [.init("User-Agent", "Watchword/1.0")], idleTimeout: 600, maximumResponseBytes: limit)
    }
}
