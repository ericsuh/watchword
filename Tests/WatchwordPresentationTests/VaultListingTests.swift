import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordPresentation
import WatchwordTestSupport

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
}
