import Foundation

/// How much one device has sent and received, in bytes. Up is what left the iPhone through
/// it, down what came back to it — the server's directions, see Stats in WireGuard/server.go.
struct DeviceUsage: Codable, Equatable {
    var up: UInt64 = 0
    var down: UInt64 = 0
    /// Saturating: a damaged record can hold values whose sum doesn't fit, and
    /// reading it must not trap (the audit's overflow findings). Real usage is
    /// nowhere near the limit; saturating only ever shows on corrupt data.
    var total: UInt64 { up &+ down < up ? .max : up + down }
}

/// Per-device data usage: this sharing session, today, and all time, fed from the server's
/// per-device counters. Foundation only, so `swift test` covers it.
///
/// Devices are keyed by an opaque string the caller chooses (Model uses the device's public
/// key, so usage follows the device even if its tunnel address is ever reused by another).
///
/// The readings fed in are cumulative counters that only grow while the app runs (the
/// server's carried totals, see WireGuardServer). The tracker keeps the last reading per
/// device and adds the difference, so what a device used while the screen was off still
/// counts when the next reading arrives. `last` is not saved: after a relaunch the first
/// reading is the new baseline and adds nothing, so a restart never double-counts — it can
/// only miss what the previous run counted after its last save.
struct UsageTracker: Codable, Equatable {
    private(set) var session: [String: DeviceUsage] = [:]
    private(set) var today: [String: DeviceUsage] = [:]
    private(set) var allTime: [String: DeviceUsage] = [:]
    /// The local day `today` belongs to, as yyyy-MM-dd. When a reading arrives on a later
    /// day, `today` starts over.
    private(set) var dayStamp: String
    /// The last cumulative reading per device. Session state, not saved (see above), so it
    /// is not in the coding keys.
    private var last: [String: DeviceUsage] = [:]

    private enum CodingKeys: String, CodingKey { case session, today, allTime, dayStamp }

    init(now: Date = Date(), calendar: Calendar = UsageTracker.calendar) {
        dayStamp = Self.stamp(for: now, calendar: calendar)
    }

    /// The calendar day keys and billing math are kept in: Gregorian, in the
    /// person's time zone. Never `Calendar.current`: a phone set to the Buddhist
    /// or another calendar would stamp days with its year (2569), and switching
    /// back made every recent row look centuries old to the pruning, which then
    /// folded the detail away for good. The zone still follows the person, so a
    /// day is their local day; only the calendar system is fixed.
    static var calendar: Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        calendar.locale = Locale(identifier: "en_US_POSIX")
        return calendar
    }

    /// Whether a stored day key is a real `yyyy-MM-dd` Gregorian date. Keys from
    /// another calendar system (a Buddhist year, say) fail the year range, so
    /// they are never compared against, pruned by, or summed into a cycle.
    static func isDayKey(_ key: String) -> Bool {
        let parts = key.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0].count == 4, parts[1].count == 2, parts[2].count == 2,
              let year = Int(parts[0]), let month = Int(parts[1]), let day = Int(parts[2]),
              (2020...2100).contains(year), (1...12).contains(month), (1...31).contains(day)
        else { return false }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        guard let date = calendar.date(from: DateComponents(year: year, month: month, day: day)) else {
            return false
        }
        let back = calendar.dateComponents([.year, .month, .day], from: date)
        return back.year == year && back.month == month && back.day == day
    }

    static func stamp(for date: Date, calendar: Calendar) -> String {
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
    }

    /// The difference between two cumulative readings. A reading that went backwards (the
    /// counter restarted) counts in full: the new run's traffic is real usage.
    static func delta(new: UInt64, old: UInt64) -> UInt64 {
        new >= old ? new - old : new
    }

    /// Whether `usedToday` has reached a cap of `capBytes`. No cap (nil or 0) never trips.
    static func capReached(usedToday: UInt64, capBytes: UInt64?) -> Bool {
        guard let capBytes, capBytes > 0 else { return false }
        return usedToday >= capBytes
    }

    /// Starts a new sharing session: the session totals go back to zero, and the next
    /// reading is the baseline, so a session never inherits the gap since the last one.
    mutating func startSession() {
        session = [:]
        last = [:]
    }

    /// Feeds the latest cumulative counters, one entry per device key. Returns true when a
    /// new day started with this reading (today's totals were reset) — Model uses it to
    /// lift cap pauses, which are per-day.
    @discardableResult
    mutating func record(_ readings: [String: DeviceUsage], now: Date = Date(), calendar: Calendar = UsageTracker.calendar) -> Bool {
        var rolledOver = false
        let stamp = Self.stamp(for: now, calendar: calendar)
        if stamp != dayStamp {
            dayStamp = stamp
            today = [:]
            rolledOver = true
        }
        for (key, reading) in readings {
            guard let before = last[key] else {
                last[key] = reading // first sight of this device this launch: a baseline only
                continue
            }
            let moved = DeviceUsage(up: Self.delta(new: reading.up, old: before.up),
                                    down: Self.delta(new: reading.down, old: before.down))
            last[key] = reading
            guard moved.total > 0 else { continue }
            session[key, default: DeviceUsage()] += moved
            today[key, default: DeviceUsage()] += moved
            allTime[key, default: DeviceUsage()] += moved
        }
        return rolledOver
    }

    /// Adds one already-worked-out delta, filed under `day` (a day key, see
    /// `stamp`). Model computes each delta once from the server counters and
    /// feeds the same number here and to the per-day history, so the two records
    /// can't disagree. A delta for a day after `dayStamp` rolls today over; one
    /// for an earlier day (the part of a sample before midnight, a date revisited
    /// travelling west) counts towards the session and all time, and Model
    /// reseeds today from the history bucket for the revisited date.
    mutating func addDelta(_ delta: DeviceUsage, for key: String, day: String) {
        guard delta.total > 0 else { return }
        if day > dayStamp {
            dayStamp = day
            today = [:]
        }
        session[key, default: DeviceUsage()] += delta
        if day == dayStamp { today[key, default: DeviceUsage()] += delta }
        allTime[key, default: DeviceUsage()] += delta
    }

    /// Today as the history bucket for `day` has it: the tracker is reseeded
    /// whenever the local date changes in either direction, so revisiting a date
    /// (flying west across midnight) doesn't hand back a fresh daily allowance
    /// on a date already at its cap.
    mutating func setToday(_ totals: [String: DeviceUsage], day: String) {
        dayStamp = day
        today = totals
    }

    func sessionUsage(for key: String) -> DeviceUsage { session[key] ?? DeviceUsage() }
    func todayUsage(for key: String) -> DeviceUsage { today[key] ?? DeviceUsage() }
    func allTimeUsage(for key: String) -> DeviceUsage { allTime[key] ?? DeviceUsage() }

    /// Every device key with any record, for the 1.2 migration to the per-day
    /// history (see UsageHistory.migrating).
    var recordedKeys: Set<String> {
        Set(session.keys).union(today.keys).union(allTime.keys)
    }

    /// Every device's usage added together, for the main screen's totals.
    func sessionTotal() -> DeviceUsage { session.values.reduce(DeviceUsage()) { $0 + $1 } }
    func todayTotal() -> DeviceUsage { today.values.reduce(DeviceUsage()) { $0 + $1 } }

    /// A device that was removed for good takes its usage history with it.
    mutating func forget(_ key: String) {
        session[key] = nil
        today[key] = nil
        allTime[key] = nil
        last[key] = nil
    }
}

extension DeviceUsage {
    /// Saturating, like `total`: sums of decoded records must never trap.
    static func + (a: DeviceUsage, b: DeviceUsage) -> DeviceUsage {
        DeviceUsage(up: a.up &+ b.up < a.up ? .max : a.up + b.up,
                    down: a.down &+ b.down < a.down ? .max : a.down + b.down)
    }

    static func += (a: inout DeviceUsage, b: DeviceUsage) {
        a = a + b
    }
}

/// Where the usage is kept. It holds no keys or secrets, so UserDefaults is fine. A save
/// that fails (a store that can't encode, which shouldn't happen) is ignored: the next
/// change saves again, and usage is a record, not the thing itself.
enum UsageStore {
    private static let key = "tether.usage.v1"
    /// Where an undecodable record is kept before anything overwrites it.
    private static let corruptKey = "tether.usage.v1.corrupt"

    /// What a load found. Missing and unreadable used to look the same (a fresh
    /// tracker), so a launch before the first unlock, or a damaged record, was
    /// overwritten by the next save as if nothing had ever been recorded.
    enum Load {
        case missing
        case loaded(UsageTracker)
        /// Something is saved but can't be read now. It is kept aside under
        /// `corruptKey` the first time, and the caller must not treat the empty
        /// tracker as the record (above all, not migrate from it).
        case unreadable
    }

    static func loadResult(from defaults: UserDefaults = .standard,
                           protectedDataAvailable: Bool = true) -> Load {
        guard let data = defaults.data(forKey: key) else {
            // Before the first unlock the defaults can read as empty while the
            // record is really there: that is unreadable, not missing.
            return protectedDataAvailable ? .missing : .unreadable
        }
        guard let saved = try? JSONDecoder().decode(UsageTracker.self, from: data) else {
            if defaults.data(forKey: corruptKey) == nil {
                defaults.set(data, forKey: corruptKey)
            }
            return .unreadable
        }
        return .loaded(saved)
    }

    static func load(from defaults: UserDefaults = .standard) -> UsageTracker {
        if case .loaded(let tracker) = loadResult(from: defaults) { return tracker }
        return UsageTracker()
    }

    static func save(_ tracker: UsageTracker, to defaults: UserDefaults = .standard) {
        if let data = try? JSONEncoder().encode(tracker) {
            defaults.set(data, forKey: key)
        }
    }

    /// After the 1.2 migration to the per-day history, so the totals can't be
    /// migrated twice. Called only once the history has been saved.
    static func clear(from defaults: UserDefaults = .standard) {
        defaults.removeObject(forKey: key)
    }
}
