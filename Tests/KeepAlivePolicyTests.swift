import XCTest
@testable import TetherCore

final class KeepAlivePolicyTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    func testPlaysWhileTheHotspotIsOn() {
        XCTAssertTrue(KeepAlivePolicy.plays(waitingSince: nil, now: start))
    }

    func testKeepsPlayingForTenMinutesAfterTheHotspotGoes() {
        XCTAssertTrue(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(9 * 60)))
    }

    func testStopsTenMinutesAfterTheHotspotGoes() {
        XCTAssertFalse(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(10 * 60)))
        XCTAssertFalse(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(8 * 3600)), "a night in airplane mode")
    }

    func testACustomIdleTimeoutIsWhatStopsIt() {
        XCTAssertTrue(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(4 * 60), idleLimit: 5 * 60))
        XCTAssertFalse(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(5 * 60), idleLimit: 5 * 60))
        XCTAssertFalse(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(11 * 60), idleLimit: 5 * 60),
                       "a shorter setting than the old ten minutes wins")
    }

    func testNeverKeepsPlaying() {
        XCTAssertTrue(KeepAlivePolicy.plays(waitingSince: start, now: start.addingTimeInterval(30 * 86_400), idleLimit: nil),
                      "the Never setting plays until the hotspot comes back")
        XCTAssertTrue(KeepAlivePolicy.plays(waitingSince: nil, now: start, idleLimit: nil))
    }

    func testABackgroundWakeIsRarerThanOnScreen() {
        XCTAssertEqual(KeepAlivePolicy.watchInterval(sceneActive: true).every, .seconds(5))
        XCTAssertEqual(KeepAlivePolicy.watchInterval(sceneActive: false).every, .seconds(15))
    }

    func testAudioEventsRestartTheSoundOnlyWhileStarted() {
        XCTAssertEqual(KeepAlivePolicy.restart(after: .interruptionBegan, started: true), .holdOn)
        XCTAssertEqual(KeepAlivePolicy.restart(after: .interruptionEnded, started: true), .holdOn)
        XCTAssertEqual(KeepAlivePolicy.restart(after: .mediaServicesLost, started: true), .holdOn)
        XCTAssertEqual(KeepAlivePolicy.restart(after: .mediaServicesReset, started: true), .rebuild)
        XCTAssertNil(KeepAlivePolicy.restart(after: .mediaServicesReset, started: false),
                     "an event never brings back a sound that was meant to stop")
        XCTAssertNil(KeepAlivePolicy.restart(after: .interruptionEnded, started: false))
    }

    @MainActor
    func testTheRetryLoopTriesUntilTheSoundPlays() {
        var starts = 0
        var logs: [String] = []
        var done = false
        var later: [() -> Void] = []
        let retry = KeepAliveRetry(
            start: { starts += 1 },
            sounding: { starts >= 3 },
            after: { _, work in later.append(work) },
            log: { logs.append($0) },
            done: { done = true })
        retry.run(after: .interruptionEnded) { true }
        XCTAssertEqual(starts, 1)
        XCTAssertFalse(done)
        later.removeFirst()()
        XCTAssertEqual(starts, 2)
        later.removeFirst()()
        XCTAssertEqual(starts, 3)
        XCTAssertTrue(done)
        XCTAssertEqual(logs, ["keep-alive sound back after the interruption, 3 tries"])
    }

    @MainActor
    func testAStaleRetryDoesNothing() {
        var starts = 0
        let retry = KeepAliveRetry(
            start: { starts += 1 }, sounding: { false },
            after: { _, _ in }, log: { _ in }, done: {})
        retry.run(after: .mediaServicesLost) { false }
        XCTAssertEqual(starts, 0, "a try left over from an earlier hold stops")
    }
}
