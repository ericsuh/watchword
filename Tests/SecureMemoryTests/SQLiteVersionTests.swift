#if os(Linux)
    import SecureMemory
    import Testing

    /// Linux only: macOS builds use the SDK's SQLite, whose version is the SDK's.
    ///
    /// A build made without `mise-tasks/swift.sh` on a machine with an SQLite of its own compiles, links and passes every
    /// other test on that one. This is the test it fails (ADR 0012, D3).
    @Suite("SQLite version")
    struct SQLiteVersionTests {
        /// `conda:libsqlite` in mise.toml, which `mise run audit:mise-lock` compares with this line.
        static let pinned = "3.55.0"

        @Test("the library loaded is the one mise.lock names")
        func loadedLibrary() throws {
            let rows = try SQLiteConnection(path: ":memory:").query("SELECT sqlite_version()")
            #expect(rows == [[.text(Self.pinned)]], "build and test through `mise run`, which uses mise's SQLite")
        }
    }
#endif
