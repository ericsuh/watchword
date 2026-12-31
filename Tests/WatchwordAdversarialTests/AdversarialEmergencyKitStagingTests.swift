import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordKit
import WatchwordLinuxServices
import WatchwordPresentation
import WatchwordTestSupport

/// Copies of the Secret Key that outlive the Emergency Kit's PDF (docs/02-architecture.md §14.1, review findings Z84
/// and Z134).
///
/// Threat model: **A8 with a memory image of the app**, taken after the kit was saved or the vault locked: a crash
/// report, a swap file, a debugger. The PDF holds the Secret Key as text and as a QR code. Every buffer of it the app
/// owns must be zero by then: the one the page is drawn into, the one handed over, and the copy the file is written
/// from. The kit's `String`s, and what Core Graphics, Core Text and the file system keep, are beyond reach and not
/// claimed. The renderer's own buffer is "Adversarial: Emergency Kit staging, renderer", on a Mac.
@Suite("Adversarial: Emergency Kit staging", .tags(.adversarial))
@MainActor
struct AdversarialEmergencyKitStagingTests {
    /// Holds on to what it is handed, as an implementation must not, and may fail.
    final class RetainingStagingFiles: StagingFiles {
        struct Refused: Error {}
        let refuses: Bool
        private let seen = LockedValue<[SecureBytes]>([])
        private let read = LockedValue<[[UInt8]]>([])

        init(refuses: Bool) { self.refuses = refuses }

        var retained: [SecureBytes] { seen.withLock { $0 } }
        var contents: [[UInt8]] { read.withLock { $0 } }

        func stage(_ contents: SecureBytes, purpose: StagingPurpose, named filename: String) throws -> URL {
            seen.withLock { $0.append(contents) }
            read.withLock { $0.append(contents.unprotectedCopy()) }
            if refuses { throw Refused() }
            return URL(fileURLWithPath: "/nowhere/\(filename)")
        }
        func remove(_ file: URL) {}
        func sweep() {}
    }

    /// The renderer draws into an `NSMutableData` that Core Graphics holds too: whoever kept a reference must find
    /// zeros in it, and as many as there were bytes, since a buffer emptied instead would have freed them unwiped.
    @Test("a buffer moved into protected storage is zeroed in the object itself, whoever kept a reference to it")
    func mutableDataIsWipedWhereverRetained() throws {
        let page = [UInt8](repeating: 0xA5, count: 4096) + [1, 2, 3]
        let buffer = try #require(NSMutableData(capacity: 1 << 16))
        buffer.append(Data(page))
        let retained = buffer
        let secured = SecureBytes(wiping: buffer)
        #expect(secured.unprotectedCopy() == page)
        #expect(retained.length == page.count)
        #expect([UInt8](Data(referencing: retained)) == [UInt8](repeating: 0, count: page.count))
        #expect(SecureBytes(wiping: NSMutableData()).count == 0)
    }

    @Test("the PDF is wiped once staged, and when staging fails", arguments: [false, true])
    func modelWipesThePDF(refuses: Bool) async throws {
        let vault = TestVault()
        let created = try await vault.createAccount()
        let staging = RetainingStagingFiles(refuses: refuses)
        let model = EmergencyKitModel(
            context: ScreenContext(session: vault.session), privacy: ScreenPrivacy(), kit: created, staging: staging)
        let page = Array("%PDF \(created.secretKey)".utf8)
        let render: (EmergencyKit) throws -> SecureBytes = { _ in SecureBytes(copying: page) }
        if refuses {
            #expect(throws: RetainingStagingFiles.Refused.self) { _ = try model.stagePDF(render: render) }
            #expect(model.stagedPDF == nil)
        } else {
            _ = try model.stagePDF(render: render)
        }
        #expect(staging.contents == [page], "it was whole when it was staged")
        #expect(staging.retained.map(\.isZeroised) == [true])
    }

    /// The other half: what the model wipes is the last of it, since the implementation wrote exactly those bytes and
    /// kept none.
    @Test("the staged file holds exactly the PDF, and the implementation keeps no reference to it")
    func implementationKeepsNothing() throws {
        let written = try StagingFilesContract.writesExactBytes(AdversarialStagingFilesTests.files(in:names:))
        #expect(written == [])
        let kept = try StagingFilesContract.keepsNoReference(AdversarialStagingFilesTests.files(in:names:))
        #expect(kept == [])
    }
}
