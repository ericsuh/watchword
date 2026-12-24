import SwiftUI
import WatchwordPresentation

/// The security report (PRD F9.1–F9.3): breached passwords, with the source of a breach another device of the vault
/// reported (`ItemHygiene.breachSource`), reused and weak passwords and the other suggestions. `BreachCheckDriver` runs
/// the breach scan while the vault is unlocked, and Check Now runs it from here; nothing is sent while it is locked. No
/// password, or any part of one, is shown.
struct HygieneReportView: View {
    @Environment(AppModel.self) private var app
    @State private var model: HygieneModel

    init(context: ScreenContext, breachChecksAvailable: Bool) {
        _model = State(initialValue: HygieneModel(context: context, breachChecksAvailable: breachChecksAvailable))
    }

    var body: some View {
        Group {
            if !model.isAvailable {
                ContentUnavailableView(
                    "Security report unavailable", systemImage: "checkmark.shield",
                    description: Text(
                        "This build of Watchword cannot make a security report. Your vault is not affected.")
                )
                .accessibilityIdentifier(AccessibilityID.Hygiene.unavailable)
            } else {
                Form {
                    summary
                    ForEach(model.sections) { section in
                        Section {
                            ForEach(section.rows) { row in
                                rowView(row, kind: section.kind.rawValue)
                            }
                        } header: {
                            Text(section.title).accessibilityIdentifier(AccessibilityID.Hygiene.section(section.id))
                        } footer: {
                            Text(section.footer)
                        }
                    }
                    ErrorText(message: model.errorMessage)
                }
                .formStyle(.grouped)
                .accessibilityIdentifier(AccessibilityID.Hygiene.list)
            }
        }
        .navigationTitle("Security Report")
        .closesSheet()
        .task { await model.load() }
        // The scan goes on while the report is open: what it finds is shown as it finds it.
        .onChange(of: app.breachChecks?.checksFinished) { Task { await model.refresh() } }
    }

    private var summary: some View {
        Section {
            if model.itemsNeedingAttention > 0 {
                Label(model.headline, systemImage: "exclamationmark.shield").foregroundStyle(.orange)
            } else {
                Label(model.headline, systemImage: model.isClear ? "checkmark.shield" : "shield")
            }
            if let note = model.unreadableNote {
                Label(note, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange)
            }
            if model.breachChecksAvailable {
                if model.itemsAwaitingBreachCheck > 0 {
                    Text("\(model.itemsAwaitingBreachCheck) item(s) not yet checked against known breaches.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if let oldest = model.oldestBreachCheck {
                    Text("Oldest check: \(oldest.formatted(date: .abbreviated, time: .shortened)).")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Button(model.isScanning ? "Checking…" : "Check Now") { Task { await model.checkNow() } }
                    .disabled(model.isScanning || model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Hygiene.checkNow)
                if let status = model.scanStatus {
                    Text(status).font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier(AccessibilityID.Hygiene.status)
                }
                if let next = model.nextCheckAt {
                    Text("Next check after \(next.formatted(date: .abbreviated, time: .shortened)).")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Text(HygieneModel.checksExplanation).font(.footnote).foregroundStyle(.secondary)
            } else {
                Text("This build of Watchword cannot check passwords against known breaches.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private func rowView(_ row: HygieneRow, kind: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(row.title).font(.headline)
            Text(row.summary).font(.subheadline)
            Text(row.explanation).font(.footnote).foregroundStyle(.secondary)
            if let source = row.source {
                Label(source, systemImage: "arrow.triangle.2.circlepath").font(.caption).foregroundStyle(.orange)
            }
            if !row.sharedWith.isEmpty {
                Text("Also used by \(row.sharedWith.joined(separator: ", ")).").font(.caption).foregroundStyle(
                    .secondary)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier(AccessibilityID.Hygiene.row(kind, row.title))
    }
}
