import WatchwordStore

extension StoreChange {
    /// The plan over a store with an empty journal, for the tests that are about accounts and records.
    func plan(
        currentAccount: AccountRecord?, existing: (RecordKey) throws -> StoredRecord?
    ) throws -> Plan {
        try plan(currentAccount: currentAccount, existing: existing, journalled: { _ in nil })
    }
}
