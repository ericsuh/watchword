import Foundation

// `URLSession` is a module of its own in corelibs. The one platform conditional in the test support (ADR 0012, D8.1).
#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// Plays `StubURLProtocol.server` to a real `URLSession`, in place of the network: a transport is given this class as
/// the only URL-loading class of its configuration, so nothing it does can reach a server.
///
/// It lets its answers be cached, and records whether the loading system offers it a kept one.
///
/// What it cannot show, because `URLSession`'s own HTTP stack does it and this class stands in that stack's place:
/// - a cookie: none that an answer sets is stored, and none that is stored is added to a request, whatever the
///   configuration;
/// - a header the stack adds, `httpAdditionalHeaders` among them;
/// - a compressed body decoded;
/// - the stack sending a request again by itself, on a connection that was lost.
///
/// Nor need it show a cache that is on: corelibs keeps the answers of its own stack only (given a cache, and told to
/// prefer it, it offered this class none), and whether Apple's keeps and offers this class's is not established. The
/// test of the shipped transport's settings holds both the cookies and the cache.
package final class StubURLProtocol: URLProtocol {
    /// Shared by every test of the process, since the loading system makes the instances. A test's requests are its
    /// own: `HTTPScriptServer.rangeRequest` returns no URL twice.
    package static let server = HTTPScriptServer()

    package override class func canInit(with request: URLRequest) -> Bool { true }

    package override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    package override func startLoading() {
        guard let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let answer = Self.server.receive(
            HTTPScriptServer.Arrival(
                method: request.httpMethod ?? "", url: url.absoluteString, headers: request.allHTTPHeaderFields ?? [:],
                hasBody: request.httpBody != nil || request.httpBodyStream != nil,
                idleTimeout: request.timeoutInterval, hasKeptAnswer: cachedResponse != nil))
        switch answer {
        case .respond(let status, let headers, let body)?:
            respond(from: url, status: status, headers: headers, body: body)
            client?.urlProtocolDidFinishLoading(self)
        case .respondAs(let other, let body)?:
            respond(from: URL(string: other)!, body: body)
            client?.urlProtocolDidFinishLoading(self)
        case .answerWithoutHTTP(let body)?:
            let response = URLResponse(
                url: url, mimeType: "text/plain", expectedContentLength: body.count, textEncodingName: nil)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .allowed)
            client?.urlProtocol(self, didLoad: Data(body))
            client?.urlProtocolDidFinishLoading(self)
        case .redirect(let location)?:
            let response = Self.response(from: url, status: 302, headers: ["Location": location])
            client?.urlProtocol(
                self, wasRedirectedTo: URLRequest(url: URL(string: location)!), redirectResponse: response)
            // Refused, the loading system goes on with the redirect response itself, as an HTTP stack would.
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .allowed)
            client?.urlProtocolDidFinishLoading(self)
        case .stall?:
            break
        case .drip(let start)?:
            respond(from: url, body: start)
        case .breakOff(let start)?:
            respond(from: url, body: start)
            client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
        case nil:
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
        }
        Self.server.finishedPlaying(url.absoluteString)
    }

    package override func stopLoading() {}

    /// The response and the body, in pieces, as a network delivers it, so that a client's count runs while the body is
    /// still arriving.
    private func respond(from url: URL, status: Int = 200, headers: [String: String] = [:], body: [UInt8]) {
        client?.urlProtocol(
            self, didReceive: Self.response(from: url, status: status, headers: headers),
            cacheStoragePolicy: .allowed)
        for start in stride(from: 0, to: body.count, by: HTTPScriptServer.chunkSize) {
            let piece = body[start..<min(start + HTTPScriptServer.chunkSize, body.count)]
            client?.urlProtocol(self, didLoad: Data(piece))
        }
    }

    private static func response(from url: URL, status: Int, headers: [String: String]) -> HTTPURLResponse {
        HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
    }
}
