import Foundation

/// What a contract's run says of itself in the test output, one line each (ADR 0012, D2). The `test` task holds the
/// lines to `mise-tasks/test/contract-runs.txt`, so a run that stops happening, or an obligation that stops being
/// checked, fails CI instead of reading as fewer tests.
///
/// This file and `KeychainStoreContract.swift` are compiled a second time into an Xcode bundle (Apps/project.yml),
/// where there is no package: no `package` access in either, and no import but `Foundation`, `SecureMemory` and
/// `WatchwordKit`.
public enum ContractRun {
    /// Says that `implementation` is being held to `port`'s contract. A contract calls it once, before the first
    /// obligation, so that an obligation that throws has failed its test with the line already out.
    public static func began<Implementation>(_ port: String, by implementation: Implementation.Type) throws {
        write("contract-ran: \(try identifier(port)) \(try name(of: implementation))")
    }

    /// To standard error in one write, where Swift Testing writes its own lines: standard output is another pipe, which
    /// may be read in the middle of a line. It begins with a line break of its own, since what was written before may
    /// have ended without one: Swift Testing's line for an argument with a zero byte in it does (`PrintedArgument`).
    static func write(_ line: String) {
        FileHandle.standardError.write(bytes(for: line))
    }

    static func bytes(for line: String) -> Data {
        Data("\n\(line)\n".utf8)
    }

    /// The type's declared name, without its module or what it is generic over.
    static func name(of implementation: Any.Type) throws -> String {
        try identifier(String(String(describing: implementation).prefix { $0 != "<" }))
    }

    static func identifier(_ field: String) throws -> String {
        guard field.wholeMatch(of: /[A-Za-z_][A-Za-z0-9_]*/) != nil else {
            throw ContractLineError.notAnIdentifier(field)
        }
        return field
    }
}

public enum ContractLineError: Error, Equatable {
    case notAnIdentifier(String)
    /// A reason or a case that is empty, padded or more than one line.
    case notOneLine(String)
}

/// An obligation of a contract that an implementation is on record as not meeting in its run (ADR 0012, D2). A checked
/// value: its line can always be read back.
public struct ContractDeclaration: Sendable, Hashable {
    public enum Kind: Sendable, Hashable {
        /// It cannot meet it. The suite still runs the obligation, as a known issue, so that the run fails the day it
        /// is met.
        case unmet(reason: String)
        /// Nothing here can show it: a case of `docs/manual-tests/`, by its file's name. Not run.
        case manual(case: String)
    }

    /// As the run prints it and `contract-runs.txt` lists it.
    public let line: String

    /// - Parameter obligation: The name of its function in the contract.
    public init(port: String, implementation: Any.Type, obligation: String, kind: Kind) throws {
        let (word, text) =
            switch kind {
            case .unmet(let reason): ("unmet", reason)
            case .manual(let name): ("manual", name)
            }
        guard !text.isEmpty, !text.contains(where: \.isNewline),
            text.trimmingCharacters(in: .whitespaces) == text
        else { throw ContractLineError.notOneLine(text) }
        line =
            "contract-declared: \(try ContractRun.identifier(port)) \(try ContractRun.name(of: implementation)) "
            + "\(try ContractRun.identifier(obligation)) \(word): \(text)"
    }

    public func write() {
        ContractRun.write(line)
    }
}
