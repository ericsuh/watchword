import Testing
import WatchwordCommonServices
import WatchwordSync

@testable import WatchwordTestSupport

/// The lines a contract's run leaves for `mise-tasks/test/contract-runs.txt` (ADR 0012, D2). That a run writes them is
/// the unfiltered `test` task's check.
@Suite("Contract declarations")
struct ContractDeclarationTests {
    struct Generic<Base> {}

    @Test("a declaration names the conforming type alone, and says why or which case")
    func lines() throws {
        let unmet = try ContractDeclaration(
            port: "SyncTransport", implementation: Generic<FileSyncTransport>.self, obligation: "heldCopies",
            kind: .unmet(reason: "one record: no copies"))
        #expect(unmet.line == "contract-declared: SyncTransport Generic heldCopies unmet: one record: no copies")
        let manual = try ContractDeclaration(
            port: "SyncTransport", implementation: FileSyncTransport.self, obligation: "roundTrip",
            kind: .manual(case: "quick-unlock"))
        #expect(manual.line == "contract-declared: SyncTransport FileSyncTransport roundTrip manual: quick-unlock")
    }

    @Test("a field that is not an identifier is refused", arguments: ["", "Sync Transport", "A.B", "A<B>", "1A", "é"])
    func fields(_ field: String) {
        #expect(throws: ContractLineError.notAnIdentifier(field)) {
            try ContractRun.began(field, by: FileSyncTransport.self)
        }
        for (port, obligation) in [(field, "roundTrip"), ("SyncTransport", field)] {
            #expect(throws: ContractLineError.notAnIdentifier(field)) {
                try ContractDeclaration(
                    port: port, implementation: FileSyncTransport.self, obligation: obligation,
                    kind: .unmet(reason: "a reason"))
            }
        }
        #expect(throws: ContractLineError.notAnIdentifier("(Int, Int)")) {
            try ContractRun.began("SyncTransport", by: (Int, Int).self)
        }
    }

    @Test("a reason or a case is one line with something in it", arguments: ["", " ", "a ", " a", "a\nb", "a\r\nb"])
    func reasons(_ text: String) {
        for kind in [ContractDeclaration.Kind.unmet(reason: text), .manual(case: text)] {
            #expect(throws: ContractLineError.notOneLine(text)) {
                try ContractDeclaration(
                    port: "SyncTransport", implementation: FileSyncTransport.self, obligation: "roundTrip", kind: kind)
            }
        }
    }
}
