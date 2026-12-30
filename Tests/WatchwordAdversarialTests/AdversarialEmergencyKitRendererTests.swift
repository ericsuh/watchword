#if canImport(Darwin)
    import Foundation
    import SecureMemory
    import Testing
    import WatchwordAppleServices
    import WatchwordKit

    /// The buffer the Emergency Kit's page is drawn into (docs/02-architecture.md §14.1). The threat is that of
    /// "Adversarial: Emergency Kit staging": **A8 with a memory image of the app**, looking for the Secret Key.
    @Suite("Adversarial: Emergency Kit staging, renderer", .tags(.adversarial))
    struct AdversarialEmergencyKitRendererTests {
        /// Core Graphics holds the buffer as well, and how long is its affair. The observer keeps a reference to stand
        /// for it, and takes its length: one emptied instead of zeroed would have no byte left to check.
        @Test("the buffer the page was drawn into is zero once the PDF is handed over")
        func bufferIsWiped() throws {
            let kit = EmergencyKit(
                accountID: UUID(), secretKey: "WW-A3K9QZ-7MPRT-XC4WN-B8HJD-2FGVS-K7",
                createdAt: Date(timeIntervalSince1970: 1_800_000_000))
            var retained: NSMutableData?
            var length = 0
            let pdf = try EmergencyKitDocument.pdf(for: kit) { buffer in
                retained = buffer
                length = buffer.length
            }
            #expect(pdf.count == length && length > 1000)
            #expect(pdf.prefix(5).elementsEqual("%PDF-".utf8))
            let kept = try #require(retained)
            #expect(kept.length == length)
            #expect([UInt8](Data(referencing: kept)) == [UInt8](repeating: 0, count: length))
        }
    }
#endif
