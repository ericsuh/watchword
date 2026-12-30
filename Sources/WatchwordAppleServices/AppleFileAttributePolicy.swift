#if canImport(Darwin)
    import Foundation
    import WatchwordCommonServices
    import WatchwordKit

    /// The protection class and backup flag of each file the services create (docs/02-architecture.md §6, the table;
    /// ADR 0012, D1). Only `ProductionComposition` makes one, for the device it was compiled for; the tests make one for
    /// each, so that the table of the iPhone and the iPad is checked on a Mac.
    package struct AppleFileAttributePolicy: FileAttributePolicy {
        let deviceClass: DeviceClass

        package init(for deviceClass: DeviceClass) {
            self.deviceClass = deviceClass
        }

        package func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions {
            switch Self.protection(of: purpose, on: deviceClass) {
            case nil:
                FileCreationOptions(writing: [], directoryAttributes: [:])
            case .untilFirstUnlock:
                FileCreationOptions(
                    writing: .completeFileProtectionUntilFirstUserAuthentication,
                    directoryAttributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
            case .unlessOpen:
                FileCreationOptions(
                    writing: .completeFileProtectionUnlessOpen,
                    directoryAttributes: [.protectionKey: FileProtectionType.completeUnlessOpen])
            case .complete:
                FileCreationOptions(
                    writing: .completeFileProtection,
                    directoryAttributes: [.protectionKey: FileProtectionType.complete])
            }
        }

        package func apply(to url: URL, purpose: FilePurpose) throws {
            let attributes = creationOptions(for: url, purpose: purpose).directoryAttributes
            if !attributes.isEmpty {
                try FileManager.default.setAttributes(attributes, ofItemAtPath: url.path)
            }
            if Self.isExcludedFromBackup(purpose) {
                var url = url
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try url.setResourceValues(values)
            }
        }

        enum Protection {
            /// Unreadable from a restart until the first unlock after it.
            case untilFirstUnlock
            /// Unreadable while the device is locked, unless it was open already.
            case unlessOpen
            /// Unreadable while the device is locked.
            case complete
        }

        /// The class a purpose's files have, or `nil` for none of their own. None is asked for on a Mac, where
        /// FileVault protects the files.
        static func protection(of purpose: FilePurpose, on deviceClass: DeviceClass) -> Protection? {
            guard deviceClass == .mobile else { return nil }
            switch purpose {
            // The AutoFill extension and work in the background read these while the device is locked.
            case .vault, .deviceLocal: return .untilFirstUnlock
            // The system goes on copying a file it has opened after the device locks.
            case .export: return .unlessOpen
            case .emergencyKit: return .complete
            case .stagingFolder: return nil
            }
        }

        /// The device's own records mean nothing on another device, and what is staged is not the backup's to keep.
        static func isExcludedFromBackup(_ purpose: FilePurpose) -> Bool {
            switch purpose {
            case .deviceLocal, .stagingFolder: true
            case .vault, .export, .emergencyKit: false
            }
        }
    }
#endif
