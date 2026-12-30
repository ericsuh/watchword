import Foundation
import WatchwordHygiene

/// The `HTTPTransport` for tests: plays an `HTTPScriptServer` with no loading system, and meets the port's contract.
public struct ScriptedHTTPTransport: HTTPTransport {
    private let server: HTTPScriptServer

    public init(server: HTTPScriptServer) {
        self.server = server
    }

    public func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse {
        let url = try request.foundationURL().absoluteString
        try Task.checkCancellation()
        let answer = server.receive(HTTPScriptServer.Arrival(request, url: url))
        defer { server.finishedPlaying(url) }
        switch answer {
        case .respond(let status, let headers, let body)?:
            return HTTPResponse(status: status, headers: headers, body: try Self.read(body, of: request))
        case .respondAs(let other, let body)?:
            guard request.isAnswered(from: URL(string: other)) else { throw HTTPTransportError.unexpectedResponse }
            return HTTPResponse(status: 200, body: try Self.read(body, of: request))
        case .answerWithoutHTTP?:
            throw HTTPTransportError.unexpectedResponse
        case .redirect(let location)?:
            return HTTPResponse(status: 302, headers: ["Location": location])
        case .stall?:
            server.finishedPlaying(url)
            throw await Self.cancellation()
        case .drip(let start)?:
            _ = try Self.read(start, of: request)
            server.finishedPlaying(url)
            throw await Self.cancellation()
        case .breakOff(let start)?:
            _ = try Self.read(start, of: request)
            throw FakeHTTPError.offline
        case nil:
            throw FakeHTTPError.nothingScripted
        }
    }

    private static func read(_ body: [UInt8], of request: HTTPTransportRequest) throws -> [UInt8] {
        guard body.count <= request.maximumResponseBytes else { throw HTTPTransportError.responseTooLarge }
        return body
    }

    /// Returns when the task is cancelled.
    package static func cancellation() async -> CancellationError {
        let (never, continuation) = AsyncStream.makeStream(of: Never.self)
        for await _ in never {}
        withExtendedLifetime(continuation) {}
        return CancellationError()
    }
}

extension HTTPScriptServer.Arrival {
    /// `request` as a transport that alters nothing sends it.
    package init(_ request: HTTPTransportRequest, url: String) {
        self.init(
            method: request.method.rawValue, url: url,
            headers: Dictionary(request.headers.map { ($0.name, $0.value) }, uniquingKeysWith: { _, last in last }),
            hasBody: false, idleTimeout: request.idleTimeout)
    }
}
