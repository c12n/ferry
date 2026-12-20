import Foundation

/// Why a device may not pass traffic right now. The reasons stay separate on purpose:
/// with one shared "paused" flag, the midnight cap reset used to unpause a device the
/// person had paused by hand, and resuming by hand used to override a cap. Each reason
/// here lifts by its own rule and no other.
enum AccessBlock: Equatable {
    /// Approval mode is on and the device hasn't been approved yet.
    case notApproved
    /// Paused by hand, until this date (`.distantFuture` is until resumed by hand).
    case paused(until: Date)
    /// The device reached its data cap for today. Lifts when the day turns.
    case dailyCap
    /// Every device together reached the monthly cap. Lifts when the cycle turns.
    case monthlyCap
    /// A one-time guest pass whose access date has passed (it is removed right after;
    /// this reason covers the moment between the date passing and the removal).
    case guestAccessEnded
    /// Only share through a VPN is on and no VPN carries this iPhone's internet, so every
    /// device is kept out until one is on. The family is the one a tunnel carries while the
    /// other goes around it, when that's why the VPN doesn't count.
    case keptOutWithoutVPN(onlyFamily: Interfaces.Family?)
}

/// The one check every part of Ferry uses to decide whether a device may pass
/// traffic: the screens, the policies pushed to the server, the caps. Pure and
/// table-tested, Foundation only, so `swift test` covers it.
///
/// Nothing here depends on code running at a set time. A timed pause ends because
/// `now` passes its date, a daily cap lifts because today's usage is a new day's,
/// a monthly cap lifts because the cycle's dates move: all of it is worked out from
/// saved timestamps and counters each time the check runs.
enum AccessControl {
    /// The first reason that applies, in this order, or nil when the device may pass
    /// traffic. `guestAccessExpiresAt` is a one-time guest pass's access date; a
    /// classic guest's own expiry removes the device instead (see Model).
    /// `keptOutWithoutVPN` is Only share through a VPN with no VPN up: it applies to every
    /// device alike and is named last, since a device's own reason (waiting, paused, capped)
    /// is the more specific one and the main screen says the VPN part for all of them.
    /// Enforcement doesn't depend on which reason is named: Model blocks on any of them.
    static func block(approval: WireGuardSetup.Approval, pausedUntil: Date?,
                      guestAccessExpiresAt: Date?, capBytes: UInt64?,
                      usedToday: UInt64, monthlyCapReached: Bool, now: Date,
                      keptOutWithoutVPN: Interfaces.Family?? = nil,
                      expiresAt: Date? = nil) -> AccessBlock? {
        if approval == .pending { return .notApproved }
        if let pausedUntil, pausedUntil > now { return .paused(until: pausedUntil) }
        if UsageTracker.capReached(usedToday: usedToday, capBytes: capBytes) { return .dailyCap }
        if monthlyCapReached { return .monthlyCap }
        if let guestAccessExpiresAt, guestAccessExpiresAt <= now { return .guestAccessEnded }
        if let expiresAt, expiresAt <= now { return .guestAccessEnded }
        if let keptOutWithoutVPN { return .keptOutWithoutVPN(onlyFamily: keptOutWithoutVPN) }
        return nil
    }

    static func isBlocked(approval: WireGuardSetup.Approval, pausedUntil: Date?,
                          guestAccessExpiresAt: Date?, capBytes: UInt64?,
                          usedToday: UInt64, monthlyCapReached: Bool, now: Date,
                          keptOutWithoutVPN: Interfaces.Family?? = nil) -> Bool {
        block(approval: approval, pausedUntil: pausedUntil,
              guestAccessExpiresAt: guestAccessExpiresAt, capBytes: capBytes,
              usedToday: usedToday, monthlyCapReached: monthlyCapReached, now: now,
              keptOutWithoutVPN: keptOutWithoutVPN) != nil
    }

    /// What the server enforces, each restriction worked out on its own: the display
    /// reason above names only the first, and sending only that one let a timed pause
    /// hide a cap, so the cap lapsed with the pause until the next evaluation. Here a
    /// pause, a cap, an ended guest and the VPN rule can all be in force at once, and
    /// each lifts by its own rule. `pausedUntil` is Unix seconds for the server, 0 for
    /// no pause, rounded up so a pause never ends early by a fraction of a second.
    struct Enforcement: Equatable {
        var noForward = false
        var blockedNow = false
        var pausedUntil: Int64 = 0
    }

    static func enforcement(approval: WireGuardSetup.Approval, pausedUntil: Date?,
                            expiresAt: Date? = nil, guestPass: WireGuardSetup.GuestPass? = nil,
                            capBytes: UInt64?, usedToday: UInt64, monthlyCapReached: Bool,
                            now: Date, keptOutWithoutVPN: Bool = false,
                            revokedUnsaved: Bool = false) -> Enforcement {
        var out = Enforcement()
        out.noForward = approval == .pending
        if let pausedUntil, pausedUntil > now {
            // Clamped: a far-future date from a planted backup or a damaged
            // record must not trap the conversion. The distant-future hand
            // pause (year 4001) is far inside the clamp.
            out.pausedUntil = Int64(min(pausedUntil.timeIntervalSince1970.rounded(.up), 253_402_300_799))
        }
        // A classic guest's own date, a used pass's access date, and an unused pass
        // whose code has lapsed all end traffic here, not only when Model next
        // removes the device: a removal that can't be saved must not keep it working.
        let guestEnded = (expiresAt.map { $0 <= now } ?? false)
            || (guestPass.map { pass in
                pass.consumedAt != nil ? pass.accessExpiresAt <= now : pass.qrExpiresAt <= now
            } ?? false)
        out.blockedNow = guestEnded
            || UsageTracker.capReached(usedToday: usedToday, capBytes: capBytes)
            || monthlyCapReached || keptOutWithoutVPN || revokedUnsaved
        return out
    }

    /// The end of "pause until tomorrow": the start of the next local day, stored as
    /// an exact date and shown as a time.
    static func startOfNextDay(after date: Date, calendar: Calendar = .current) -> Date {
        calendar.date(byAdding: .day, value: 1, to: calendar.startOfDay(for: date)) ?? date.addingTimeInterval(86_400)
    }
}
