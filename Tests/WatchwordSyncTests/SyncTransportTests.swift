import Foundation
import Testing
import WatchwordCommonServices
import WatchwordSync
import WatchwordTestSupport

enum TransportKind: String, CaseIterable, CustomTestStringConvertible, Sendable {
    case inMemory
    case directory

    var testDescription: String { rawValue }

    func make() -> any SyncTransport {
        switch self {
        case .inMemory: return InMemorySyncTransport()
        case .directory: return FileSyncTransport(root: TransportFixtures.temporaryRoot())
        }
    }
}

/// One contract, every transport (docs/02-architecture.md §7): immutable objects in a flat namespace. The checks are
/// `SyncTransportContract`'s, which `WatchwordAppleServicesTests` also runs against the coordinated iCloud
/// Drive transport and the CloudKit transport.
@Suite("Sync transport contract")
struct SyncTransportContractTests {
    @Test("objects round-trip and are listed by prefix", arguments: TransportKind.allCases)
    func roundTrip(_ kind: TransportKind) async throws {
        #expect(try await SyncTransportContract.roundTrip(kind.make()) == [])
    }

    @Test("an object is written once and never overwritten", arguments: TransportKind.allCases)
    func immutable(_ kind: TransportKind) async throws {
        #expect(try await SyncTransportContract.immutable(kind.make()) == [])
    }

    @Test("an object larger than the reader's limit is refused", arguments: TransportKind.allCases)
    func sizeLimit(_ kind: TransportKind) async throws {
        #expect(try await SyncTransportContract.sizeLimit(kind.make()) == [])
    }

    @Test("deletion removes one object and tolerates absence", arguments: TransportKind.allCases)
    func deletion(_ kind: TransportKind) async throws {
        #expect(try await SyncTransportContract.deletion(kind.make()) == [])
    }
}
