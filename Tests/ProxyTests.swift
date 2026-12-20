import XCTest
@testable import TetherCore

/// The proxy for paired devices: which hotspot address binds to which device, and
/// the PAC file. The Go side checks the same binding again on every connection, see
/// WireGuard/proxy_test.go.
final class ProxyTests: XCTestCase {
    private func peer(name: String = "Device", address: String = "10.7.0.2", key: UInt8 = 1) -> WireGuardSetup.Peer {
        WireGuardSetup.Peer(name: name, privateKey: Data(),
                            publicKey: Data(repeating: key, count: 32), address: address)
    }

    private func reading(endpoint: String, handshake: Date) -> WireGuardServer.PeerReading {
        WireGuardServer.PeerReading(totals: TrafficTotals(), lastHandshake: handshake, endpoint: endpoint)
    }

    func testAHandshakeBindsItsHotspotAddressToTheDevice() {
        let now = Date()
        let device = peer()
        var bindings = ProxyBindings()
        bindings.renewFromHandshakes(peers: [device],
                                     readings: [device.address: reading(endpoint: "172.20.10.3:51820", handshake: now)],
                                     readyAddress: nil, now: now)
        XCTAssertEqual(bindings.byFrom["172.20.10.3"]?.peerID, device.id)
        XCTAssertEqual(bindings.clients(now: now).first?.address, device.address)
        XCTAssertEqual(bindings.clients(now: now).first?.key, device.publicKey.base64EncodedString())
    }

    func testAnAddressTwoDevicesClaimKeepsTheExistingBinding() {
        let now = Date()
        let one = peer(address: "10.7.0.2", key: 1)
        let two = peer(address: "10.7.0.3", key: 2)
        var bindings = ProxyBindings()
        bindings.bind(from: "172.20.10.3", peer: one, until: now.addingTimeInterval(3600), proof: .download, now: now)
        bindings.renewFromHandshakes(
            peers: [one, two],
            readings: [one.address: reading(endpoint: "172.20.10.3:51820", handshake: now),
                       two.address: reading(endpoint: "172.20.10.3:51821", handshake: now)],
            readyAddress: nil, now: now)
        XCTAssertEqual(bindings.byFrom["172.20.10.3"]?.peerID, one.id,
                       "a shared claim binds neither afresh and clears nothing: a spoofed source must not take the real device's binding away")
    }

    func testTheReadyDeviceAndAnUnusedGuestPassNeverBind() {
        let now = Date()
        let ready = peer(address: "10.7.0.2", key: 1)
        var guest = peer(address: "10.7.0.3", key: 2)
        guest.guestPass = WireGuardSetup.GuestPass(qrExpiresAt: now.addingTimeInterval(600),
                                                   accessExpiresAt: now.addingTimeInterval(3600),
                                                   consumedAt: nil)
        var bindings = ProxyBindings()
        bindings.renewFromHandshakes(
            peers: [ready, guest],
            readings: [ready.address: reading(endpoint: "172.20.10.3:51820", handshake: now),
                       guest.address: reading(endpoint: "172.20.10.4:51820", handshake: now)],
            readyAddress: ready.address, now: now)
        XCTAssertTrue(bindings.isEmpty, "neither is paired yet")
    }

    func testAStaleHandshakeDoesNotBindAndLapsedBindingsPrune() {
        let now = Date()
        let device = peer()
        var bindings = ProxyBindings()
        bindings.renewFromHandshakes(
            peers: [device],
            readings: [device.address: reading(endpoint: "172.20.10.3:51820",
                                               handshake: now.addingTimeInterval(-3600))],
            readyAddress: nil, now: now)
        XCTAssertTrue(bindings.isEmpty)
        bindings.bind(from: "172.20.10.3", peer: device, until: now.addingTimeInterval(60), proof: .download, now: now)
        XCTAssertFalse(bindings.prune(peers: [device], now: now))
        XCTAssertTrue(bindings.prune(peers: [device], now: now.addingTimeInterval(61)))
        XCTAssertTrue(bindings.isEmpty, "a reused hotspot address inherits nothing")
        bindings.bind(from: "172.20.10.3", peer: device, until: now.addingTimeInterval(3600), proof: .download, now: now)
        XCTAssertTrue(bindings.prune(peers: [], now: now), "a removed device's binding goes")
    }

    func testThePACNamesTheProxyAndSendsLocalDirect() {
        let pac = ProxyAddress.pac(host: "172.20.10.1", localNetworksAllowed: false)
        XCTAssertTrue(pac?.contains("PROXY 172.20.10.1:8118; DIRECT") == true)
        XCTAssertTrue(pac?.contains("172.20.10.0") == true, "the hotspot itself goes direct")
        XCTAssertTrue(pac?.contains("test(host)") == true,
                      "isInNet only sees IPv4 literals, or it resolves names on the device")
        XCTAssertTrue(pac?.contains("192.168.0.0") == true, "local networks go direct while blocked")
        let allowed = ProxyAddress.pac(host: "172.20.10.1", localNetworksAllowed: true)
        XCTAssertFalse(allowed?.contains("192.168.0.0") == true)
        let v6 = ProxyAddress.pac(host: "2607:fb91:88a2:e822::1", localNetworksAllowed: false)
        XCTAssertTrue(v6?.contains("PROXY [2607:fb91:88a2:e822::1]:8118; DIRECT") == true)
        XCTAssertNil(ProxyAddress.pac(host: "evil.example", localNetworksAllowed: false))
        XCTAssertEqual(ProxyAddress.pacURL(host: "172.20.10.1"), "http://172.20.10.1/proxy.pac")
    }

    func testThePageServesThePACWithoutClaimingAnything() {
        var handler = ConfigPageHandler()
        let now = Date()
        let inputs = ConfigPageHandler.Inputs(
            letIn: false, onScreen: false, ready: nil, host: "172.20.10.1", config: nil,
            stale: [], hosts: ["172.20.10.1"], now: now, nonce: "0123456789abcdef",
            live: [], proxyOn: false, localNetworksAllowed: false)
        guard case let .answer(response) = handler.answer(.pac, from: "172.20.10.9", inputs) else {
            return XCTFail("the PAC is an answer, never a download")
        }
        XCTAssertEqual(response.status, .ok)
        XCTAssertEqual(response.contentType, "application/x-ns-proxy-autoconfig")
        XCTAssertTrue(String(data: response.body, encoding: .utf8)?.contains("PROXY 172.20.10.1:8118") == true)
        guard case let .answer(head) = handler.answer(.pacHead, from: "172.20.10.9", inputs) else {
            return XCTFail("the PAC HEAD is an answer")
        }
        XCTAssertTrue(head.headOnly)
        XCTAssertEqual(head.body, response.body, "HEAD carries the GET's length")
    }

    func testAHandshakeDoesNotDisplaceAnotherDevicesBinding() {
        let now = Date()
        let one = peer(address: "10.7.0.2", key: 1)
        let two = peer(address: "10.7.0.3", key: 2)
        var bindings = ProxyBindings()
        bindings.bind(from: "172.20.10.3", peer: one, until: now.addingTimeInterval(3600),
                      proof: .download, now: now)
        bindings.renewFromHandshakes(
            peers: [two],
            readings: [two.address: reading(endpoint: "172.20.10.3:51820", handshake: now)],
            readyAddress: nil, now: now)
        XCTAssertEqual(bindings.byFrom["172.20.10.3"]?.peerID, one.id,
                       "a handshake source can be spoofed, so it never takes another device's address")
        bindings.bind(from: "172.20.10.3", peer: two, until: now.addingTimeInterval(3600),
                      proof: .claim, now: now)
        XCTAssertEqual(bindings.byFrom["172.20.10.3"]?.peerID, two.id,
                       "proof on the device itself replaces")
    }

    func testMovingDropsTheOldHandshakeBindingAndRenewalIsDeduped() {
        let now = Date()
        let device = peer()
        var bindings = ProxyBindings()
        bindings.renewFromHandshakes(
            peers: [device],
            readings: [device.address: reading(endpoint: "172.20.10.3:51820", handshake: now)],
            readyAddress: nil, now: now)
        let firstUntil = bindings.byFrom["172.20.10.3"]?.until
        // A sample a second later renews nothing: the list sent to the server
        // is unchanged, so it isn't resent every sample.
        bindings.renewFromHandshakes(
            peers: [device],
            readings: [device.address: reading(endpoint: "172.20.10.3:51820",
                                               handshake: now.addingTimeInterval(1))],
            readyAddress: nil, now: now.addingTimeInterval(1))
        XCTAssertEqual(bindings.byFrom["172.20.10.3"]?.until, firstUntil)
        // The device handshakes from a new address: the old binding goes.
        bindings.renewFromHandshakes(
            peers: [device],
            readings: [device.address: reading(endpoint: "172.20.10.4:51820",
                                               handshake: now.addingTimeInterval(60))],
            readyAddress: nil, now: now.addingTimeInterval(60))
        XCTAssertNil(bindings.byFrom["172.20.10.3"], "the old address may be another device's now")
        XCTAssertEqual(bindings.byFrom["172.20.10.4"]?.peerID, device.id)
    }

    func testAddressesBindInOneCanonicalSpelling() {
        let now = Date()
        let device = peer()
        var bindings = ProxyBindings()
        bindings.bind(from: "::ffff:172.20.10.3", peer: device,
                      until: now.addingTimeInterval(3600), proof: .download, now: now)
        XCTAssertEqual(bindings.byFrom.keys.sorted(), ["172.20.10.3"],
                       "a 4-in-6 spelling is the IPv4 address, not a second binding")
        bindings.bind(from: "2607:FB91:0000:0000:0000:0000:0000:0003", peer: device,
                      until: now.addingTimeInterval(3600), proof: .download, now: now)
        XCTAssertNotNil(bindings.byFrom["2607:fb91::3"])
        XCTAssertEqual(bindings.clients(now: now).count, 2)
    }
}
