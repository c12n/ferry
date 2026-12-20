import Charts
import SwiftUI

/// Per-day usage history: a chart of the last 30 days and the days themselves,
/// from the per-day history (see UsageHistory.swift). Days are plotted at local
/// noon, so a daylight-saving change can't push a bar onto the wrong day.
struct UsageHistoryView: View {
    @ObservedObject var model: Model
    @State private var csvFile: URL?

    private static let dayFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter
    }()

    private static let titleFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        return formatter
    }()

    /// The recorded days inside the last 30 calendar days, oldest first: a true
    /// window, so a quiet month doesn't stretch "last 30 days" over a season.
    private var days: [String] {
        let calendar = Calendar.current
        let today = calendar.startOfDay(for: Date())
        guard let first = calendar.date(byAdding: .day, value: -29, to: today) else {
            return model.history.recordedDays
        }
        let from = UsageTracker.stamp(for: first, calendar: calendar)
        let to = UsageTracker.stamp(for: today, calendar: calendar)
        return model.history.recordedDays.filter { $0 >= from && $0 <= to }
    }

    private func deviceName(for peerID: String) -> String {
        if let peer = model.wireGuardPeers.first(where: { $0.id.uuidString == peerID }) { return peer.name }
        return model.history.names[peerID] ?? "Device"
    }

    /// The five devices with the most usage in the window; the rest are "Other".
    private var topPeers: [String] {
        var totals: [String: UInt64] = [:]
        for day in days {
            for peer in model.history.peers(onDay: day) {
                totals[peer, default: 0] += model.history.usage(onDay: day, peer: peer).total
            }
        }
        return totals.sorted { $0.value > $1.value }.prefix(5).map(\.key)
    }

    /// The chart series name for a device. Two devices can share a name (two
    /// guests, say), and a device can be called Other: series are told apart
    /// with a number so their bars never merge into one colour.
    private func seriesName(for peerID: String, among top: [String]) -> String {
        let name = deviceName(for: peerID)
        let sharing = top.filter { deviceName(for: $0) == name }
        if name != "Other", sharing.count <= 1 { return name }
        let place = (sharing.firstIndex(of: peerID) ?? 0) + 1
        return "\(name) (\(place))"
    }

    private struct Bar: Identifiable {
        let day: Date
        /// The peer's id, or "other" for the aggregate: names repeat, ids don't.
        let peerID: String
        let device: String
        let bytes: UInt64
        var id: String { "\(day.timeIntervalSince1970)-\(peerID)" }
    }

    private var bars: [Bar] {
        let top = topPeers
        var out: [Bar] = []
        for day in days {
            guard let date = Self.dayFormatter.date(from: day) else { continue }
            let noon = date.addingTimeInterval(12 * 3600)
            var other: UInt64 = 0
            for peer in model.history.peers(onDay: day) {
                let used = model.history.usage(onDay: day, peer: peer).total
                guard used > 0 else { continue }
                if top.contains(peer) {
                    out.append(Bar(day: noon, peerID: peer,
                                   device: seriesName(for: peer, among: top), bytes: used))
                } else {
                    other += used
                }
            }
            if other > 0 {
                out.append(Bar(day: noon, peerID: "other", device: "Other", bytes: other))
            }
        }
        return out
    }

    var body: some View {
        List {
            if model.history.isEmpty {
                Section {
                    Text("No usage recorded yet. Per-day history starts with Ferry 1.2; earlier usage is on each device's screen as all-time totals.")
                        .foregroundStyle(.secondary)
                }
            } else {
                if days.isEmpty {
                    Section {
                        Text(model.history.days.isEmpty
                             ? "No per-day history yet. The totals below are from before per-day records."
                             : "Nothing recorded in the last 30 days.")
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Section {
                        Chart(bars) { bar in
                            BarMark(x: .value("Day", bar.day, unit: .day),
                                    y: .value("Usage", bar.bytes))
                                .foregroundStyle(by: .value("Device", bar.device))
                        }
                        .chartYAxis {
                            AxisMarks { value in
                                AxisGridLine()
                                AxisValueLabel {
                                    if let bytes = value.as(UInt64.self) {
                                        Text(Format.bytes(bytes))
                                    }
                                }
                            }
                        }
                        .frame(height: 180)
                        .accessibilityLabel("Usage per day for the last 30 days")
                    } header: {
                        Text("Last 30 days")
                    }
                }

                if let csvFile {
                    Section {
                        ShareLink(item: csvFile) {
                            Label("Export as CSV", systemImage: "tablecells")
                        }
                        .accessibilityIdentifier("history.csv")
                    } footer: {
                        Text("One row per device per day: date, device, bytes received and sent. Opens in any spreadsheet.")
                    }
                }

                ForEach(days.reversed(), id: \.self) { day in
                    Section {
                        ForEach(model.history.peers(onDay: day), id: \.self) { peer in
                            let used = model.history.usage(onDay: day, peer: peer)
                            if used.total > 0 {
                                LabeledContent(deviceName(for: peer), value: Format.bytes(used.total))
                            }
                        }
                    } header: {
                        Text(dayTitle(day))
                    }
                }

                if !model.history.legacy.isEmpty {
                    Section {
                        ForEach(model.history.legacy.keys.sorted { deviceName(for: $0) < deviceName(for: $1) },
                                id: \.self) { peer in
                            if let used = model.history.legacy[peer], used.total > 0 {
                                LabeledContent(deviceName(for: peer), value: Format.bytes(used.total))
                            }
                        }
                    } header: {
                        Text("Before per-day records")
                    } footer: {
                        Text("Usage from before per-day history, and days older than the history keeps. Counted in all-time totals, in no single day.")
                    }
                }
            }
        }
        .navigationTitle("Usage history")
        .navigationBarTitleDisplayMode(.inline)
        // Written off the main actor, and again when the history changes, so
        // the export never lags what the screen shows.
        .task(id: model.history) {
            let history = model.history
            csvFile = await Task.detached(priority: .utility) {
                Self.writeCSV(history: history)
            }.value
        }
    }

    private func dayTitle(_ stamp: String) -> String {
        guard let date = Self.dayFormatter.date(from: stamp) else { return stamp }
        return Self.titleFormatter.string(from: date)
    }

    /// The CSV file for the share sheet: it can cover over a year of days.
    private nonisolated static func writeCSV(history: UsageHistory) -> URL? {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Ferry-usage.csv")
        do {
            try UsageCSV.document(history: history).write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }
}
