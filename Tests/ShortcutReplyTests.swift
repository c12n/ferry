import XCTest
@testable import TetherCore

final class ShortcutReplyTests: XCTestCase {
    private typealias State = ShortcutReply.State

    func testStatusCountsTheConnectedDevices() {
        XCTAssertEqual(ShortcutReply.status(State(running: false, connected: 0)), "Ferry is waiting for a device to join Personal Hotspot.")
        XCTAssertEqual(ShortcutReply.status(State(running: true, connected: 0)), "Ferry is sharing. No device is using it yet.")
        XCTAssertEqual(ShortcutReply.status(State(running: true, connected: 1)), "Ferry is sharing with 1 device.")
        XCTAssertEqual(ShortcutReply.status(State(running: true, connected: 3)), "Ferry is sharing with 3 devices.")
    }

    func testStatusPassesOnWhyWireGuardIsNotRunning() {
        let state = State(running: true, connected: 0, problem: "Its keys can't be read yet. Unlock this iPhone once.")
        XCTAssertEqual(ShortcutReply.status(state),
                       "Personal Hotspot is on, but WireGuard isn't running. Its keys can't be read yet. Unlock this iPhone once.")
    }

    func testSharingNeedsWireGuardRunning() {
        XCTAssertTrue(State(running: true, connected: 0).sharing)
        XCTAssertFalse(State(running: true, connected: 0, problem: "Its keys can't be read yet.").sharing)
        XCTAssertFalse(State(running: false, connected: 0).sharing)
    }

    func testStartWithoutTheHotspotSaysHowLongItWaits() {
        XCTAssertEqual(ShortcutReply.start(State(running: false, connected: 0), keptAlive: true),
                       "Ferry is ready. It starts sharing when a device joins Personal Hotspot in the next 10 minutes.")
    }

    func testStartHonoursTheIdleTimeoutSetting() {
        XCTAssertEqual(ShortcutReply.start(State(running: false, connected: 0), keptAlive: true, idleLimit: 30 * 60),
                       "Ferry is ready. It starts sharing when a device joins Personal Hotspot in the next 30 minutes.")
        XCTAssertEqual(ShortcutReply.start(State(running: false, connected: 0), keptAlive: true, idleLimit: nil),
                       "Ferry is ready. It starts sharing when a device joins Personal Hotspot.",
                       "the Never setting promises no number")
    }

    func testStartWithTheHotspotOnSaysItShares() {
        XCTAssertEqual(ShortcutReply.start(State(running: true, connected: 2), keptAlive: true), "Ferry is sharing with 2 devices.")
    }

    func testStartThatCannotStayAliveAsksToOpenTether() {
        XCTAssertEqual(ShortcutReply.start(State(running: true, connected: 0), keptAlive: false),
                       "Ferry couldn't keep running in the background. Open it once.")
    }

    func testDevicesListsNameAndStatus() {
        let devices = [ShortcutReply.Device(id: UUID(), name: "iPad", status: "Connected"),
                       ShortcutReply.Device(id: UUID(), name: "Pixel", status: "Waiting for approval")]
        XCTAssertEqual(ShortcutReply.devices(devices), "iPad: Connected\nPixel: Waiting for approval")
        XCTAssertEqual(ShortcutReply.devices([]), "Ferry has no devices yet. Add one in Ferry.")
        XCTAssertEqual(ShortcutReply.devices(nil), ShortcutReply.unreadable)
    }

    func testPauseLengthsMatchThePauseMenu() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(ShortcutReply.PauseLength.quarterHour.until(from: now), now.addingTimeInterval(900))
        XCTAssertEqual(ShortcutReply.PauseLength.hour.until(from: now), now.addingTimeInterval(3600))
        XCTAssertEqual(ShortcutReply.PauseLength.untilResumed.until(from: now), .distantFuture)
        let tomorrow = ShortcutReply.PauseLength.untilTomorrow.until(from: now)
        XCTAssertGreaterThan(tomorrow, now)
        XCTAssertLessThanOrEqual(tomorrow.timeIntervalSince(now), 86_400)
    }

    func testPausedAndResumedSayApprovalStillWaits() {
        XCTAssertEqual(ShortcutReply.paused("iPad", until: "Jan 1, 2027 at 9:00 AM", wasPaused: false),
                       "iPad is paused until Jan 1, 2027 at 9:00 AM.")
        XCTAssertEqual(ShortcutReply.paused("iPad", until: nil, wasPaused: true),
                       "iPad was already paused. It's now paused until you resume it.")
        XCTAssertTrue(ShortcutReply.paused("iPad", until: nil, wasPaused: false, waitingForApproval: true)
            .contains("still waiting for approval"))
        XCTAssertEqual(ShortcutReply.resumed("iPad"), "iPad can connect again.")
        XCTAssertTrue(ShortcutReply.resumed("iPad", waitingForApproval: true)
            .contains("still waiting for approval"))
        XCTAssertEqual(ShortcutReply.notPaused("iPad"), "iPad isn't paused.")
        XCTAssertEqual(ShortcutReply.gone("iPad"), "Ferry has no device called iPad any more.")
    }
}
