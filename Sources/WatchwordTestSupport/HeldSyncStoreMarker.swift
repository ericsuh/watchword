import WatchwordSync

/// A marker that stops one operation between finding its store missing and hearing whether this device has seen it: the
/// first question runs `body`, which may ask and mark `base`, before it is answered from there. What two operations at
/// once can do to each other is then one order of events, the same in every run.
public actor HeldSyncStoreMarker: SyncStoreMarker {
    private let base: any SyncStoreMarker
    private var body: (@Sendable () async throws -> Void)?

    public init(_ base: any SyncStoreMarker, whileHeld body: @escaping @Sendable () async throws -> Void) {
        self.base = base
        self.body = body
    }

    public func hasSeen(_ store: String) async throws -> Bool {
        if let body {
            self.body = nil
            try await body()
        }
        return try await base.hasSeen(store)
    }

    public func markSeen(_ store: String) async throws { try await base.markSeen(store) }
    public func forget(_ store: String) async throws { try await base.forget(store) }
}
