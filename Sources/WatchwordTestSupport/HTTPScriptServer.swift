import Foundation
import SecureMemory
import WatchwordHygiene

/// The server a transport under test talks to, as data: how each URL is answered, and what arrived
/// (docs/04-test-plan.md §6.6). `ScriptedHTTPTransport` plays it directly; `StubURLProtocol` plays it to a real
/// `URLSession`. No network.
public final class HTTPScriptServer: Sendable {
    public enum Answer: Sendable {
        case respond(status: Int = 200, headers: [String: String] = [:], body: [UInt8] = [])
        /// A 200 with this body that says it came from another URL.
        case respondAs(url: String, body: [UInt8])
        /// An answer that is not HTTP.
        case answerWithoutHTTP(body: [UInt8])
        /// A 302 to `location`, which the loading system reports as a redirect and could follow.
        case redirect(to: String)
        /// Never answers.
        case stall
        /// Sends the headers and this much of the body, then nothing more, and keeps the connection open.
        case drip([UInt8])
        /// Sends the headers and this much of the body, then loses the connection.
        case breakOff([UInt8])
    }

    /// One request as it arrived.
    public struct Arrival: Hashable, Sendable {
        public let method: String
        public let url: String
        public let headers: [String: String]
        public let hasBody: Bool
        public let idleTimeout: TimeInterval
        /// Whether the loading system had kept an earlier answer to it, and offered that along with it.
        public let hasKeptAnswer: Bool

        public init(
            method: String, url: String, headers: [String: String], hasBody: Bool, idleTimeout: TimeInterval,
            hasKeptAnswer: Bool = false
        ) {
            self.method = method
            self.url = url
            self.headers = headers
            self.hasBody = hasBody
            self.idleTimeout = idleTimeout
            self.hasKeptAnswer = hasKeptAnswer
        }

        /// The value of a header, matching its name without regard to case.
        public func header(_ name: String) -> String? {
            HTTPResponse(status: 0, headers: headers).header(name)
        }
    }

    private struct State: Sendable {
        var made: UInt32 = 0
        var answers: [String: Answer] = [:]
        var arrivals: [Arrival] = []
        var played: Set<String> = []
        var waiting: [String: [CheckedContinuation<Void, Never>]] = [:]
    }

    /// How much of a body is handed over at a time.
    package static let chunkSize = 16 << 10

    private let state = LockedValue(State())

    public init() {}

    // MARK: For a test

    /// The request of a range check that no other call of this server's returned, answered as `answer` says.
    public func rangeRequest(answering answer: Answer) -> HTTPRequest {
        let number = state.withLock { state in
            state.made += 1
            return state.made
        }
        let client = PwnedPasswordsClient(
            http: FakeHTTPClient(), cache: InMemoryPwnedRangeCache(), userAgent: .app(version: "1.0"))
        let request = client.request(for: PwnedRangePrefix(value: number)!)
        script(answer, for: request.url)
        return request
    }

    public func script(_ answer: Answer, for url: HTTPSURL) {
        state.withLock { $0.answers[url.absoluteString] = answer }
    }

    public func arrivals(at url: String) -> [Arrival] {
        state.withLock { state in state.arrivals.filter { $0.url == url } }
    }

    /// Returns once the server has done all it will for `url`: the request arrived, and every byte was handed over.
    public func played(_ url: HTTPSURL) async {
        let key = url.absoluteString
        await withCheckedContinuation { continuation in
            let done = state.withLock { state in
                if state.played.contains(key) { return true }
                state.waiting[key, default: []].append(continuation)
                return false
            }
            if done { continuation.resume() }
        }
    }

    // MARK: For what plays it

    /// Records `arrival` and returns how it is answered, or `nil` for a URL nothing was scripted for.
    package func receive(_ arrival: Arrival) -> Answer? {
        state.withLock { state in
            state.arrivals.append(arrival)
            return state.answers[arrival.url]
        }
    }

    package func finishedPlaying(_ url: String) {
        let waiting = state.withLock { state in
            state.played.insert(url)
            return state.waiting.removeValue(forKey: url) ?? []
        }
        for continuation in waiting { continuation.resume() }
    }
}
