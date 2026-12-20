import XCTest
@testable import TetherCore

/// The blocked-check truth table (AccessControl): each reason on its own, the
/// order when several apply, and the ways each one lifts.
final class AccessControlTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func block(approval: WireGuardSetup.Approval = .approved, pausedUntil: Date? = nil,
                       guestAccessExpiresAt: Date? = nil, capBytes: UInt64? = nil,
                       usedToday: UInt64 = 0, monthlyCapReached: Bool = false) -> AccessBlock? {
        AccessControl.block(approval: approval, pausedUntil: pausedUntil,
                            guestAccessExpiresAt: guestAccessExpiresAt, capBytes: capBytes,
                            usedToday: usedToday, monthlyCapReached: monthlyCapReached, now: now)
    }

    func testAnOrdinaryDevicePasses() {
        XCTAssertNil(block())
    }

    func testPendingIsBlockedUntilApproved() {
        XCTAssertEqual(block(approval: .pending), .notApproved)
        XCTAssertNil(block(approval: .approved))
    }

    func testAPauseBlocksUntilItsDateAndThenLiftsByItself() {
        let until = now.addingTimeInterval(900)
        XCTAssertEqual(block(pausedUntil: until), .paused(until: until))
        XCTAssertEqual(block(pausedUntil: .distantFuture), .paused(until: .distantFuture), "indefinite is a date too")
        XCTAssertNil(block(pausedUntil: now), "a pause ending exactly now is over")
        XCTAssertNil(block(pausedUntil: now.addingTimeInterval(-1)), "a lapsed pause is no pause")
    }

    func testTheDailyCapBlocksAtTheCap() {
        XCTAssertNil(block(capBytes: 1_000, usedToday: 999))
        XCTAssertEqual(block(capBytes: 1_000, usedToday: 1_000), .dailyCap)
        XCTAssertNil(block(capBytes: nil, usedToday: 1_000_000), "no cap never blocks")
        XCTAssertNil(block(capBytes: 0, usedToday: 1_000_000), "a zero cap is off")
    }

    func testTheMonthlyCapBlocksEveryDevice() {
        XCTAssertEqual(block(monthlyCapReached: true), .monthlyCap)
        XCTAssertNil(block(monthlyCapReached: false))
    }

    func testAGuestPassEndsAtItsAccessDate() {
        XCTAssertNil(block(guestAccessExpiresAt: now.addingTimeInterval(60)))
        XCTAssertEqual(block(guestAccessExpiresAt: now), .guestAccessEnded)
        XCTAssertEqual(block(guestAccessExpiresAt: now.addingTimeInterval(-60)), .guestAccessEnded)
    }

    func testTheReasonsKeepTheirOrder() {
        // Approval first: a pending device isn't told apart by its pause or cap.
        XCTAssertEqual(block(approval: .pending, pausedUntil: .distantFuture, capBytes: 1, usedToday: 1,
                             monthlyCapReached: true), .notApproved)
        // A hand pause beats the caps: resuming by hand must not be the way around a
        // cap, and the cap must not be the reason shown for a hand pause.
        XCTAssertEqual(block(pausedUntil: .distantFuture, capBytes: 1, usedToday: 1,
                             monthlyCapReached: true), .paused(until: .distantFuture))
        XCTAssertEqual(block(capBytes: 1, usedToday: 1, monthlyCapReached: true), .dailyCap)
        XCTAssertEqual(block(guestAccessExpiresAt: now, monthlyCapReached: true), .monthlyCap)
    }

    func testStartOfNextDayIsTheNextLocalMidnight() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "America/New_York")!
        let afternoon = calendar.date(from: DateComponents(year: 2026, month: 3, day: 8, hour: 15))!
        let next = AccessControl.startOfNextDay(after: afternoon, calendar: calendar)
        let parts = calendar.dateComponents([.month, .day, .hour], from: next)
        XCTAssertEqual(parts.month, 3)
        XCTAssertEqual(parts.day, 9, "the spring-forward day still ends at the next midnight")
        XCTAssertEqual(parts.hour, 0)
    }

    // MARK: enforcement, every restriction at once

    private func enforcement(approval: WireGuardSetup.Approval = .approved, pausedUntil: Date? = nil,
                             expiresAt: Date? = nil, guestPass: WireGuardSetup.GuestPass? = nil,
                             capBytes: UInt64? = nil, usedToday: UInt64 = 0,
                             monthlyCapReached: Bool = false, keptOutWithoutVPN: Bool = false,
                             revokedUnsaved: Bool = false) -> AccessControl.Enforcement {
        AccessControl.enforcement(approval: approval, pausedUntil: pausedUntil, expiresAt: expiresAt,
                                  guestPass: guestPass, capBytes: capBytes, usedToday: usedToday,
                                  monthlyCapReached: monthlyCapReached, now: now,
                                  keptOutWithoutVPN: keptOutWithoutVPN, revokedUnsaved: revokedUnsaved)
    }

    func testAPauseDoesNotHideACap() {
        let until = now.addingTimeInterval(900)
        let e = enforcement(pausedUntil: until, capBytes: 1_000, usedToday: 1_000)
        XCTAssertEqual(e.pausedUntil, Int64(until.timeIntervalSince1970))
        XCTAssertTrue(e.blockedNow, "the cap is enforced during the pause, not after it")
        let monthly = enforcement(pausedUntil: until, monthlyCapReached: true)
        XCTAssertTrue(monthly.blockedNow)
        XCTAssertGreaterThan(monthly.pausedUntil, 0)
    }

    func testAPauseRoundsUpToTheNextSecond() {
        let until = now.addingTimeInterval(900.4)
        XCTAssertEqual(enforcement(pausedUntil: until).pausedUntil,
                       Int64(until.timeIntervalSince1970.rounded(.up)))
        XCTAssertEqual(enforcement(pausedUntil: now).pausedUntil, 0, "a pause ending now is over")
    }

    func testPendingIsNoForwardAndStillBlockedByCaps() {
        let e = enforcement(approval: .pending, capBytes: 1, usedToday: 1)
        XCTAssertTrue(e.noForward)
        XCTAssertTrue(e.blockedNow)
        XCTAssertFalse(enforcement().noForward)
        XCTAssertFalse(enforcement().blockedNow)
    }

    func testAGuestExpiryBlocksWithoutRemoval() {
        XCTAssertTrue(enforcement(expiresAt: now).blockedNow)
        XCTAssertFalse(enforcement(expiresAt: now.addingTimeInterval(60)).blockedNow)
    }

    func testGuestPassDatesBlockInBothStates() {
        let unused = WireGuardSetup.GuestPass(qrExpiresAt: now, accessExpiresAt: now.addingTimeInterval(3600),
                                              consumedAt: nil)
        XCTAssertTrue(enforcement(guestPass: unused).blockedNow, "an unused code past its deadline is blocked, pruned or not")
        let used = WireGuardSetup.GuestPass(qrExpiresAt: now.addingTimeInterval(-3600),
                                            accessExpiresAt: now, consumedAt: now.addingTimeInterval(-3500))
        XCTAssertTrue(enforcement(guestPass: used).blockedNow)
        let live = WireGuardSetup.GuestPass(qrExpiresAt: now.addingTimeInterval(600),
                                            accessExpiresAt: now.addingTimeInterval(3600), consumedAt: nil)
        XCTAssertFalse(enforcement(guestPass: live).blockedNow)
    }

    func testKeptOutAndRevokedUnsavedBlock() {
        XCTAssertTrue(enforcement(keptOutWithoutVPN: true).blockedNow)
        XCTAssertTrue(enforcement(revokedUnsaved: true).blockedNow)
        XCTAssertTrue(enforcement(pausedUntil: .distantFuture, keptOutWithoutVPN: true).blockedNow,
                      "the VPN wait is not hidden by a pause either")
    }
}
