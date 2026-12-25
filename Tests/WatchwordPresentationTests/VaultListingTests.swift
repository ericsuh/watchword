import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// What the app's own list is given (`VaultListing`): decrypted items and vault names, never across a lock (Z188).
@Suite("Screen models: the vault's list")
@MainActor
struct VaultListingTests {
    @Test("the list holds the items outside the trash, the count of those unread, and every vault")
    func lists() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let library = try await TrashScreenTests.saved(vault, "Library")
        let garden = try await TrashScreenTests.saved(vault, "Garden club")
        try await vault.session.trash(id: garden.id)
        let listing = try #require(try await VaultListing.load(from: vault.session, locks: LockSignal()))
        #expect(listing.items.map(\.id) == [library.id] && listing.unreadableCount == 0)
        #expect(listing.vaults.map(\.isPersonal) == [true])
    }

    /// The screens reload with `try?` as they close, so an error is not what may keep a list read before a lock from
    /// being stored after it.
    @Test("a list read across a lock is not handed over, whenever the lock lands and even if the vault is open again")
    func lock() async throws {
        let store = LockingStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        _ = try await TrashScreenTests.saved(vault, "Library")
        let session = vault.session
        let locks = await LockSignal.watching(session)
        await store.resetCount()
        _ = try await VaultListing.load(from: session, locks: locks)
        let reads = await store.reads
        #expect(reads > 0)
        for read in 1...reads {
            await store.arm(atRead: read, session, until: { true })
            await #expect(throws: VaultError.locked) { try await VaultListing.load(from: session, locks: locks) }
            try await session.unlock(password: TestVault.password)
        }

        // Locked after the last read: nothing is left to throw but the check itself.
        await #expect(throws: VaultError.locked) {
            try await locks.unlessLocked(session) { await session.lock() }
        }
        try await session.unlock(password: TestVault.password)
        // Locked and opened again: what was read belongs to the unlock before.
        let across = try await locks.unlessLocked(session) {
            await session.lock()
            try await session.unlock(password: TestVault.password)
            return true
        }
        #expect(across == nil)
        #expect(try await locks.unlessLocked(session) { true } == true)
        locks.stop()
    }

    /// A sync that throws may have merged another device's change first (Z282): what the list shows, and the next
    /// decision is about, is read again either way, and the person hears of the failure.
    @Test("a sync that failed after it merged leaves the merged items on screen, and its error")
    func readAgainAfterAFailure() async throws {
        struct Failed: Error, Equatable {}
        let transport = InMemorySyncTransport()
        let a = TestVault(sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport)
        try await b.session.unlock(password: TestVault.password)
        let personal = try #require(await a.session.personalVaultID)
        try await b.session.save(Item(vaultID: personal, title: "Library", scopes: [], fields: []))
        try await b.session.sync()

        let session = a.session
        var shown: [String] = []
        await #expect(throws: Failed()) {
            try await doing {
                try await session.sync()
                throw Failed()
            } thenReading: {
                shown = try await session.items().items.map(\.title)
            }
        }
        #expect(shown == ["Library"])

        // Done, it is read again too; a read that fails then is said to be that, and beside a failure only a lock is.
        shown = []
        try await doing {
        } thenReading: {
            shown = ["read"]
        }
        #expect(shown == ["read"])
        await #expect(throws: ReadAgainFailed()) {
            try await doing {
            } thenReading: {
                throw Failed()
            }
        }
        await #expect(throws: VaultError.locked) {
            try await doing {
            } thenReading: {
                throw VaultError.locked
            }
        }
        await #expect(throws: Failed()) {
            try await doing {
                throw Failed()
            } thenReading: {
                throw VaultError.noAccount
            }
        }
        await #expect(throws: VaultError.locked) {
            try await doing {
                throw Failed()
            } thenReading: {
                throw VaultError.locked
            }
        }
    }
}
