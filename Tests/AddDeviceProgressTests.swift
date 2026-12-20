import XCTest
@testable import TetherCore

/// Adding a device: the steps ticking off, the naming step, and the ready code being replaced
/// each time Add a device opens (see AddWindow, covered with the config page tests).
final class AddDeviceProgressTests: XCTestCase {
    private func peer(name: String = "Device", address: String = "10.7.0.2",
                      approval: WireGuardSetup.Approval = .approved) -> WireGuardSetup.Peer {
        WireGuardSetup.Peer(name: name, privateKey: Data(), publicKey: Data(repeating: 1, count: 32),
                            address: address, approval: approval)
    }

    func testStepsTickOffAsTheDeviceArrives() {
        let device = peer()
        var progress = AddDeviceProgress(ready: device.id, peers: [], connected: [], hotspotOn: false)
        XCTAssertEqual(progress.steps, [.toDo, .toDo, .toDo, .toDo])
        XCTAssertEqual(progress.current, 1)
        XCTAssertTrue(progress.keepsScreenAwake)

        progress = AddDeviceProgress(ready: device.id, peers: [], connected: [], hotspotOn: true)
        XCTAssertEqual(progress.steps, [.done, .toDo, .toDo, .toDo])
        XCTAssertEqual(progress.current, 2)

        // Downloaded from the page: listed, tunnel not on yet.
        progress = AddDeviceProgress(ready: device.id, peers: [device], connected: [], hotspotOn: true)
        XCTAssertEqual(progress.steps, [.done, .done, .done, .waiting])
        XCTAssertEqual(progress.current, 4)
        XCTAssertFalse(progress.finished)

        progress = AddDeviceProgress(ready: device.id, peers: [device], connected: [device.address],
                                     hotspotOn: true)
        XCTAssertEqual(progress.steps, [.done, .done, .done, .done])
        XCTAssertNil(progress.current)
        XCTAssertTrue(progress.finished)
        XCTAssertFalse(progress.keepsScreenAwake)
    }

    func testADeviceWaitingForApprovalIsHeld() {
        let device = peer(approval: .pending)
        let progress = AddDeviceProgress(ready: device.id, peers: [device],
                                         connected: [device.address], hotspotOn: true)
        XCTAssertTrue(progress.heldByApproval)
        XCTAssertTrue(progress.finished) // its handshake still counts as connected
    }

    func testAnnouncements() {
        let device = peer()
        let before = AddDeviceProgress(ready: device.id, peers: [], connected: [], hotspotOn: true)
        let listed = AddDeviceProgress(ready: device.id, peers: [device], connected: [], hotspotOn: true)
        XCTAssertEqual(listed.announcement(after: before), "Steps 2 and 3 done")
        XCTAssertNil(before.announcement(after: before))
        let connected = AddDeviceProgress(ready: device.id, peers: [device],
                                          connected: [device.address], hotspotOn: true)
        XCTAssertEqual(connected.announcement(after: listed), "Device is connected")
    }

    func testFollowTakesANewCodeUntilClaimed() {
        let first = peer()
        let second = peer(address: "10.7.0.3")
        var follow = AddDeviceFollow(ready: first.id)
        follow.readyChanged(to: second.id, peers: [])
        XCTAssertEqual(follow.ready, second.id)
        // Once listed, a new code doesn't steal the sheet.
        follow.readyChanged(to: first.id, peers: [second])
        XCTAssertEqual(follow.ready, second.id)
    }

    func testNaming() {
        let device = peer()
        var naming = AddDeviceNaming()
        let waiting = AddDeviceProgress(ready: device.id, peers: [device], connected: [], hotspotOn: true)
        naming.follow(waiting)
        XCTAssertNil(naming.device)
        let connected = AddDeviceProgress(ready: device.id, peers: [device],
                                          connected: [device.address], hotspotOn: true)
        naming.follow(connected)
        XCTAssertEqual(naming.draft, "Device")
        XCTAssertNil(naming.change(in: [device])) // unchanged
        naming.draft = "  iPad  "
        XCTAssertEqual(naming.change(in: [device])?.name, "iPad")
        XCTAssertNil(naming.change(in: [])) // removed meanwhile
        naming.draft = "   "
        XCTAssertNil(naming.change(in: [device]))
    }

    func testReplaceReadyMakesANewCode() {
        var setup = WireGuardSetup.new()
        setup.prepareReady()
        let old = setup.ready
        setup.replaceReady()
        XCTAssertNotNil(setup.ready)
        XCTAssertNotEqual(setup.ready?.publicKey, old?.publicKey)
        XCTAssertNotEqual(setup.ready?.id, old?.id)
    }

    func testReplaceReadyThatCantSaveLeavesNoCode() {
        final class FailingSecrets: SecretStore {
            var data: Data?
            var fail = false
            func load() -> Data? { data }
            func save(_ data: Data) throws {
                if fail { throw WireGuardDevices.Unreadable() }
                self.data = data
            }
        }
        let secrets = FailingSecrets()
        let devices = WireGuardDevices(secrets: secrets)
        XCTAssertNotNil(devices.setup.ready)
        secrets.fail = true
        XCTAssertFalse(devices.replaceReady())
        XCTAssertNil(devices.setup.ready) // never the old code
        secrets.fail = false
        XCTAssertTrue(devices.replaceReady())
        XCTAssertNotNil(devices.setup.ready)
    }
}
