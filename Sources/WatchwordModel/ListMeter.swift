/// Counts what is read of a list inside an item (recovery codes, tags, the editor's rows), while a test counts: what
/// shows that a hostile list costs in proportion to its length, counted rather than timed. An item can come from
/// another member of a shared vault, and is shown, exported and saved where nothing else can run meanwhile. Compiled
/// out of a release build.
package enum ListMeter {
    @TaskLocal static var current: AsyncStream<Int>.Continuation?

    package static func note(_ count: Int = 1) {
        #if DEBUG
            current?.yield(count)
        #endif
    }

    /// Runs `body`, and returns its result with what was counted meanwhile (nothing in a release build).
    package static func counting<Result>(
        isolation: isolated (any Actor)? = #isolation, _ body: () async throws -> Result
    ) async rethrows -> (result: Result, count: Int) {
        let (counts, continuation) = AsyncStream<Int>.makeStream(bufferingPolicy: .unbounded)
        let result = try await $current.withValue(continuation) { try await body() }
        continuation.finish()
        var count = 0
        for await n in counts { count += n }
        return (result, count)
    }
}
