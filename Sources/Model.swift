// File map (all in Sources/):
//   TetherApp.swift     the @main App only
//   Model.swift         Model
//   Interfaces.swift    the hotspot address, IPv6-only carriers, Foundation only
//   LogRedaction.swift  what the log leaves out, Foundation only
//   CallWatch.swift     whether a call is on, from CallKit, app only
//   Traffic.swift       the server's byte counters, Foundation only
//   Usage.swift         per-device usage totals and caps, Foundation only
//   BatteryGuard.swift  when low battery stops sharing, Foundation only
//   Format.swift        bytes and speeds as text
//   MainView.swift      MainView (the main screen), StatusCard, the speeds, settings and the history graph
//   DevicesView.swift   the QR code for the next device, and a device's own screen
//   DiagnosticsView.swift  the Diagnostics screen and its shareable summary
//   WidgetSnapshot.swift  the state the widget shows, shared through the App Group, Foundation only
//   TetherActivityAttributes.swift  the Live Activity's shape, app and widget extension only
//   SharingActivity.swift  drives the Live Activity and the widget snapshot, app only
//   Notifier.swift      local notifications: joins, leaves, stops, caps, battery, app only
//   AppExpiry.swift     when a sideloaded build stops opening, and the warning before it
//   DemoMode.swift      fake app state for the UI tests, Debug builds only
//   Shortcuts.swift     the Shortcuts actions; ShortcutReply.swift has what they say, Foundation only
//   WireGuardSetup.swift  the hotspot address, WireGuard keys, devices and client configs, Foundation only
//   WireGuardServer.swift  runs the WireGuard server (WireGuard/, Go)
//   AccessControl.swift  the one blocked-check: approval, pauses, caps, guest passes, Foundation only
//   BillingCycle.swift  the monthly cycle's dates and cap alerts, Foundation only
//   UsageHistory.swift  per-day usage history, kept in the app's own container, Foundation only
//   UsageCSV.swift      the history as a spreadsheet file, Foundation only
//   Backup.swift        encrypted backup and restore, Foundation only
//   SessionRecord.swift  one sharing session's record and its summary, Foundation only
//   SharingController.swift  the one place outside callers start and stop sharing through
//   WatchBridge.swift   the watch app's status and its Stop command, app only
//   KeepAlive.swift, KeepAlivePolicy.swift  the silent sound that keeps Ferry running
//   AddWindow.swift     when the code behind Add a device works, Foundation only
//   AddDeviceProgress.swift  how far adding one device has got, Foundation only
//   AddDeviceSheet.swift  the Add a device sheet: join, install, get the config, turn it on
//   ConfigPage.swift    the page on the hotspot that gives a device its config, Foundation only
//   ConfigPageHandler.swift  what the page answers, Foundation only
//   ConfigPageServer.swift  the page's listener on the hotspot addresses, app only
//   ConfigFile.swift    the config as a .conf file to share, Foundation only
//   StaleConfig.swift   a device knocking with a config that no longer works, Foundation only
//   LocalNetwork.swift  whether iOS lets Ferry answer the hotspot, and the screen before it asks
//   DNSChoice.swift     where the devices' lookups go, Foundation only
//   VPNText.swift       what the screens say when Only share through a VPN keeps devices out
//   LocalNetworks.swift whether the devices may reach the iPhone's local networks
//   LinkQuality.swift   a device's link to this iPhone, Foundation only
//   CarrierQuality.swift this iPhone's link to the internet, Foundation only
//   HotspotNeighbors.swift  devices on the hotspot that don't use Ferry, Foundation only
//   HotspotKnocker.swift  the TCP knock that finds them, app only
//   QRCodeVisibility.swift  the code blanks while the scene isn't active, Foundation only
//   Proxy.swift         the HTTP/SOCKS5 proxy for paired devices: addresses, PAC, bindings, Foundation only

import Network
import OSLog
import SwiftUI
import UIKit
import UserNotifications

@MainActor
final class Model: ObservableObject {
    /// The screen and the Shortcuts actions share it. An action can launch Ferry in the
    /// background, with no screen, and this is all that runs then.
    static let shared = Model()

    @Published var running = false
    /// Download and upload speed now, in bits per second. Zero until there are two samples to compare.
    @Published var downSpeed = 0.0
    @Published var upSpeed = 0.0
    /// When this build stops opening, from its provisioning profile. Nil without one.
    var expires: Date? = AppExpiry.installed { didSet { refreshExpiryWarning() } }
    /// "Ferry stops opening in 2 days ...", in the last three days before `expires`. Refreshed by
    /// the 1 s sampler, so it appears on time even on a screen where nothing else changes.
    @Published private(set) var expiryWarning: String?
    /// The devices that have connected, in the order they first did. Their keys are in the Keychain.
    @Published private(set) var wireGuardPeers: [WireGuardSetup.Peer]
    /// Behind the QR code on the main screen, see `WireGuardSetup.ready`.
    @Published private(set) var wireGuardReady: WireGuardSetup.Peer?
    /// Why WireGuard isn't running while the hotspot is on, shown on the WireGuard screen.
    @Published private(set) var wireGuardProblem: String?
    /// The hotspot is on and WireGuard runs. `running` alone is only the hotspot.
    var sharing: Bool { running && wireGuardProblem == nil }
    /// The tunnel addresses of the WireGuard devices that are connected. Read with every sample
    /// while the app is on screen.
    @Published var wireGuardConnected: Set<String> = []

    /// Per-device usage (session, today, all time), kept across launches. See Usage.swift.
    @Published private(set) var usage: UsageTracker
    /// Per-day usage history, the source for the history screen, the billing cycle
    /// and the CSV export. See UsageHistory.swift. Keyed by device id, so a removed
    /// device's days stay, under its last name.
    @Published private(set) var history = UsageHistory()
    /// Why each device may not pass traffic right now, from the last access
    /// evaluation (see AccessControl). The device rows and screens show these.
    @Published private(set) var deviceBlocks: [WireGuardSetup.Peer.ID: AccessBlock] = [:]
    /// A finished session to show as a sheet, when sharing was stopped from inside
    /// the app while it was on screen. Background stops post a notification instead.
    @Published var sessionSummaryToShow: SessionRecord?
    /// A backup opened from Files, Mail or AirDrop, shown in the Restore sheet.
    /// MainView presents it; the sheet drops it when dismissed.
    @Published var openedBackup: RestoreFile?
    /// One-time guest passes' private keys, by device id. Memory only, on purpose:
    /// a guest code can be shown while its sheet is open and never again.
    @Published private(set) var guestKeyIDs: Set<WireGuardSetup.Peer.ID> = []
    /// Each device's speed now, in bits per second, by device key (see `key(for:)`).
    /// From the same readings as the usage; a quiet device reads zero.
    @Published private(set) var deviceSpeeds: [String: (down: Double, up: Double)] = [:]
    /// When each device last handshaked, by device key. Nil for a device that never has
    /// in any run Ferry has seen.
    @Published private(set) var deviceHandshakes: [String: Date] = [:]
    /// When each device was last seen — a handshake or traffic, whichever is later.
    @Published private(set) var deviceLastSeen: [String: Date] = [:]
    /// iOS hasn't given Ferry Local Network access, so its answers to the devices never arrive
    /// and nothing can connect (see LocalNetwork.swift). The main screen and Add a device say so.
    @Published private(set) var localNetworkDenied = false
    /// The screen before iOS asks for Local Network access, shown once at first launch.
    @Published var showsLocalNetworkIntro = false
    /// The addresses on the hotspot that answer a knock and aren't using Ferry, in address
    /// order. Only while sharing on screen (see HotspotNeighbors).
    @Published private(set) var hotspotNeighbors: [String] = []
    /// A device is knocking with a config that no longer works, right now (see StaleConfig).
    @Published private(set) var staleConfigShown = false
    /// The proxy's state from the last sample, for the settings rows. See ProxyStats.
    @Published private(set) var proxyStats = ProxyStats()

    /// One point of the speed history graph: the total speeds at a moment.
    struct SpeedSample: Identifiable, Equatable {
        let id = UUID()
        let date: Date
        let down: Double
        let up: Double
    }

    /// The session's speed samples, newest last, at most an hour of them. Session-only:
    /// a relaunch starts an empty graph.
    @Published private(set) var speedHistory: [SpeedSample] = []

    // MARK: - Settings

    /// The settings, all in UserDefaults, all changeable from the main screen's Settings
    /// section. The defaults preserve the behaviour before there were settings.
    @Published var idleTimeoutMinutes: Int = max(0, min((UserDefaults.standard.object(forKey: "tether.idleTimeoutMinutes") as? Int) ?? 10, 1440)) {
        didSet { UserDefaults.standard.set(idleTimeoutMinutes, forKey: "tether.idleTimeoutMinutes") }
    }
    /// The idle timeout as KeepAlivePolicy takes it: nil is "Never".
    var idleLimit: TimeInterval? { idleTimeoutMinutes > 0 ? TimeInterval(min(idleTimeoutMinutes, 1440) * 60) : nil }
    /// The battery guard's stop level in percent; 0 is off.
    @Published var batteryThresholdPercent: Int = max(0, min(UserDefaults.standard.integer(forKey: "tether.batteryThresholdPercent"), 100)) {
        didSet {
            UserDefaults.standard.set(batteryThresholdPercent, forKey: "tether.batteryThresholdPercent")
            guard !applyingBackupSettings else { return }
            // Turning the guard off, or lowering it past the battery, ends a guard
            // stop at once: recovery used to demand charge the person just said
            // not to wait for, and sharing stayed blocked.
            if batteryThresholdPercent == 0 {
                batteryBlocked = false
                batteryOverride = false
                batteryWarned = false
                syncWithHotspot()
            } else if batteryBlocked, batteryRecovered() {
                batteryBlocked = false
                batteryOverride = false
                batteryWarned = false
                syncWithHotspot()
            }
        }
    }
    @Published var notifyJoins: Bool = (UserDefaults.standard.object(forKey: "tether.notifyJoins") as? Bool) ?? true {
        didSet {
            UserDefaults.standard.set(notifyJoins, forKey: "tether.notifyJoins")
            if notifyJoins { notifier.requestAuthorization() }
        }
    }
    @Published var notifyLeaves: Bool = (UserDefaults.standard.object(forKey: "tether.notifyLeaves") as? Bool) ?? true {
        didSet {
            UserDefaults.standard.set(notifyLeaves, forKey: "tether.notifyLeaves")
            if notifyLeaves { notifier.requestAuthorization() }
        }
    }
    @Published var notifyStopped: Bool = (UserDefaults.standard.object(forKey: "tether.notifyStopped") as? Bool) ?? true {
        didSet {
            UserDefaults.standard.set(notifyStopped, forKey: "tether.notifyStopped")
            if notifyStopped { notifier.requestAuthorization() }
        }
    }
    /// Approval mode: a device that connects with the QR code waits, passing no
    /// traffic, until it is approved (see AccessControl).
    @Published var approvalMode: Bool = (UserDefaults.standard.object(forKey: "tether.approvalMode") as? Bool) ?? false {
        didSet {
            UserDefaults.standard.set(approvalMode, forKey: "tether.approvalMode")
            guard !applyingBackupSettings else { return }
            // Turning it on catches the codes already out: an unused guest pass
            // made while it was off waits like a new device. The ready device is
            // held by its policy from this evaluation on.
            if approvalMode {
                for peer in wireGuardPeers where peer.guestPass?.consumedAt == nil && peer.approval == .approved {
                    _ = wireGuardDevices.setApproval(peer.id, .pending)
                }
                publishSetup()
            }
            evaluateAccess(now: Date())
        }
    }
    /// The day of the month the billing cycle starts on, 1 to 31 (clamped to the
    /// month, see BillingCycle).
    @Published var billingDay: Int = max(1, min((UserDefaults.standard.object(forKey: "tether.billingDay") as? Int) ?? 1, 31)) {
        didSet {
            UserDefaults.standard.set(billingDay, forKey: "tether.billingDay")
            if !applyingBackupSettings { evaluateAccess(now: Date()) }
        }
    }
    /// The monthly cap on Ferry usage over one billing cycle, all devices together.
    /// Nil is no cap. At the cap every device is blocked until the next cycle.
    @Published var monthlyCapBytes: UInt64? = UserDefaults.standard.object(forKey: "tether.monthlyCapBytes") as? UInt64 {
        didSet {
            if let monthlyCapBytes {
                UserDefaults.standard.set(monthlyCapBytes, forKey: "tether.monthlyCapBytes")
            } else {
                UserDefaults.standard.removeObject(forKey: "tether.monthlyCapBytes")
            }
            if !applyingBackupSettings { evaluateAccess(now: Date()) }
        }
    }
    /// Where the devices' lookups go (see DNSChoice). Every config names Ferry itself, and
    /// this picks who Ferry asks, so a change reaches every device's next lookup at once.
    @Published var dnsChoice: DNSChoice = DNSChoice.saved(in: .standard) {
        didSet {
            UserDefaults.standard.set(dnsChoice.rawValue, forKey: DNSChoice.key)
            dnsChanged()
        }
    }
    /// The Other DNS servers as typed, and the Control D profile. Saved as typed; whether
    /// they're usable is DNSChoice's call, and unusable text falls back to Cloudflare.
    @Published var dnsOther: String = UserDefaults.standard.string(forKey: DNSChoice.otherKey) ?? "" {
        didSet {
            UserDefaults.standard.set(dnsOther, forKey: DNSChoice.otherKey)
            dnsChanged()
        }
    }
    @Published var dnsControlD: String = UserDefaults.standard.string(forKey: DNSChoice.controlDKey) ?? "" {
        didSet {
            UserDefaults.standard.set(dnsControlD, forKey: DNSChoice.controlDKey)
            dnsChanged()
        }
    }
    /// Only share through a VPN: with it on and no VPN carrying this iPhone's internet,
    /// every device is kept out (see checkVPN and AccessControl). Off by default.
    @Published var onlyThroughVPN: Bool = UserDefaults.standard.bool(forKey: "tether.onlyThroughVPN") {
        didSet {
            UserDefaults.standard.set(onlyThroughVPN, forKey: "tether.onlyThroughVPN")
            onlyThroughVPNChanged()
        }
    }
    /// The devices may reach the iPhone's local networks (its Wi-Fi network, a VPN's
    /// private addresses, a Tailscale network). Settled once at first launch by
    /// LocalNetworks.settle: an existing setup keeps reaching them, a fresh one doesn't.
    /// The hotspot's own subnet, the tunnel, loopback, link-local and the iPhone's own
    /// addresses stay refused either way (see WireGuard/local.go).
    @Published var localNetworksAllowed = true {
        didSet {
            UserDefaults.standard.set(localNetworksAllowed, forKey: LocalNetworks.key)
            wireGuard.setBlockLocal(!localNetworksAllowed)
        }
    }
    /// The HTTP/SOCKS5 proxy for paired devices (see Proxy.swift). Off by default: it
    /// opens a listener on the hotspot, so turning it on is a choice, and an upgrade
    /// doesn't gain one unasked. Only a paired, allowed device is served either way.
    @Published var proxyOn: Bool = UserDefaults.standard.bool(forKey: "tether.proxyOn") {
        didSet {
            UserDefaults.standard.set(proxyOn, forKey: "tether.proxyOn")
            if !applyingBackupSettings { syncProxy(now: Date()) }
        }
    }
    /// Which hotspot address belongs to which paired device, for the proxy. Memory
    /// only, like a guest pass's key: a binding is proof from this hotspot session,
    /// and a relaunch or a new hotspot starts with none.
    private var proxyBindings = ProxyBindings()
    /// Where the internet leaves this iPhone, as checkVPN last read it. Only read while
    /// Only share through a VPN is on.
    @Published private(set) var vpnReading = Interfaces.Reading(vpn: nil, onlyFamily: nil)
    /// Only share through a VPN is on and no VPN carries the internet: every device is
    /// kept out, and the screens say why (see VPNText).
    var blockedWithoutVPN: Bool { onlyThroughVPN && vpnReading.vpn == nil }
    /// The battery guard stopped sharing and it hasn't recovered (or been resumed) yet.
    @Published private(set) var batteryBlocked = false
    /// A manual Resume after a battery stop: the guard stays out of the way until the
    /// battery recovers properly (see BatteryGuard.recovered).
    private var batteryOverride = false
    private var batteryWarned = false
    /// Only share through a VPN: the path monitor that notices a VPN coming or going, when
    /// the reading was last taken, the watch for an IPv6 route that comes and goes, and
    /// whether open connections end once the next policies are in (see checkVPN).
    private var pathMonitor: NWPathMonitor?
    private var lastVPNCheck = Date.distantPast
    private let noIPv6Route = Interfaces.IPv6NoRouteWatch()
    private var closeAllAfterPolicies = false
    /// The carrier link series: what the session knew as each started, by the server's
    /// series number, and the card's state when the DNS server has no address to ping.
    private var carrierKnew: [Int: CarrierQuality] = [:]
    @Published private(set) var carrierNoAddress: CarrierQuality?

    private let wireGuard = WireGuardServer()
    private let wireGuardDevices: WireGuardDevices
    /// Lazy: its log goes through `append`, which needs the finished model.
    private lazy var keepAlive = KeepAlive(log: { [weak self] in self?.append($0) })
    /// Whether a call is on. Lazy, so a demo launch never asks CallKit.
    private lazy var systemCalls = SystemCalls()
    /// The hotspot address, keeping the IPv6 one Ferry last used while the bridge has it.
    private let hotspotKeeper = HotspotAddressKeeper(defaults: .standard)
    /// The carrier gives this iPhone IPv6 only, so a Mac, iPhone or iPad on the hotspot takes
    /// no IPv4 and a config pointing at 172.20.10.1 can't connect from one. Known before a
    /// device joins; the add-device screen says so instead of showing a code that won't work.
    @Published private(set) var onIPv6OnlyCarrier = false
    /// The last listen error logged, so a failed re-listen retries quietly.
    private var lastListenFailure: String?
    /// The policy error Ferry last restarted the server for, so a repeating one restarts once.
    private var lastPolicyRestartError: String?
    private let notifier = Notifier()
    /// The page on the hotspot that gives a computer its config (see ConfigPage.swift). It
    /// listens while sharing; what it hands out is decided per request in `pageResponse`.
    private let configPage = ConfigPageServer()
    private var pageHandler = ConfigPageHandler()
    /// The addresses the page was last started on, so a hotspot address change restarts it.
    private var pageHostsStarted: [String] = []
    /// When the code behind Add a device works, by the clock (see AddWindow).
    private var addWindow = AddWindow()
    /// The ready device is on the server: the add window was open at the last `followAddWindow()`.
    private var readyLetIn = false
    /// Whether iOS lets Ferry answer the hotspot, and the screen before it asks.
    private let localNetwork = LocalNetworkCheck()
    private lazy var localNetworkIntro = LocalNetworkIntro(defaults: .standard) { [weak self] in
        self?.localNetwork.start()
    }
    /// What the knocks found so far (see HotspotNeighbors), and a counter so a round that was
    /// still knocking when sharing stopped or the screen left is dropped.
    private var neighbors = HotspotNeighbors()
    private var knockRun = 0
    private var lastKnock = Date.distantPast
    private let knocker: HotspotKnocker = NetworkKnocker()
    private let sharingActivity = SharingActivity()
    /// The one place outside callers (controls, widget, watch, Shortcuts) start and
    /// stop sharing through. Lazy: it needs the finished model.
    lazy var controller = SharingController(model: self)
    /// The watch app's bridge. Lazy like the controller; the app delegate activates it.
    lazy var watchBridge = WatchBridge(model: self)
    /// The open sharing session's record, saved as it goes (see SessionRecord.swift).
    private var sessionRecord: SessionRecord?
    /// Sharing was stopped on purpose (a control, the watch, in the app) while the
    /// hotspot is still on: it stays stopped until the hotspot goes, or Ferry is
    /// opened or started again. Kept across launches, so a cold status query or a
    /// relaunch doesn't undo a Stop; opening Ferry clears it.
    private var manualStop = UserDefaults.standard.bool(forKey: "tether.manualStop") {
        didSet { UserDefaults.standard.set(manualStop, forKey: "tether.manualStop") }
    }
    /// When the scene last resigned active, so a transient interruption (Control
    /// Center over the open app) returning isn't read as opening Ferry again.
    private var resignedAt: Date?
    /// Devices whose approval request has already been notified, by id, kept across
    /// launches so a waiting device isn't announced again on every launch.
    private var approvalNotified: Set<String> = Set(UserDefaults.standard.stringArray(forKey: "tether.approvalNotified") ?? [])
    /// The billing cycle the cap alerts were last sent for, and which went out.
    private var billingAlertCycle: String = UserDefaults.standard.string(forKey: "tether.billingAlertCycle") ?? ""
    private var billingAlertsSent: Set<Int> = Set(UserDefaults.standard.array(forKey: "tether.billingAlertsSent") as? [Int] ?? [])
    private var historyDirty = false
    /// The history file has been read (or was really absent). While false it
    /// couldn't be read (locked since a restart): deltas keep accumulating in
    /// memory, nothing is saved over the file, and the load is retried when
    /// protected data becomes available and on each flush.
    private var historyLoaded = false
    /// The tracker record could be read, so migrating from it is safe.
    private var trackerReadable = true
    /// Devices whose removal or revocation couldn't be saved: they stay in the
    /// list, but their policy blocks them until a later save removes them, so a
    /// failed revoke never leaves a pass working.
    private var unsavedRevocations: Set<WireGuardSetup.Peer.ID> = []
    /// Approval alerts attempted this launch without scheduling, so a denied
    /// permission isn't re-asked every sample. Cleared when Ferry is opened.
    private var approvalAlertAttempted: Set<String> = []
    /// Which device was told about its daily cap on which day, kept across
    /// launches: the block alone re-announced it on every launch.
    private var dailyCapNotified: [String: String] =
        UserDefaults.standard.dictionary(forKey: "tether.dailyCapNotified") as? [String: String] ?? [:]
    /// A restore is applying settings: their didSets save but don't act, since the
    /// restore evaluates once at the end on the whole restored state.
    private var applyingBackupSettings = false
    private var guestKeys: [WireGuardSetup.Peer.ID: Data] = [:]
    private static let logger = Logger(subsystem: "com.c12n.ferry", category: "ferry")
    /// Only the on-screen sampler publishes connections and speeds, so it runs only while the app is on screen.
    /// False in a launch from a Shortcuts action, which happens in the background.
    private var sceneActive = UIApplication.shared.applicationState != .background

    #if DEBUG
    /// Set in a demo launch (`-TetherDemo`, see DemoMode.swift). Nothing real runs then.
    private var demo: DemoState?
    #endif

    init() {
        #if DEBUG
        let demo = DemoState.fromLaunchArguments()
        let secrets: SecretStore = demo?.secrets() ?? KeychainSecrets()
        #else
        let secrets: SecretStore = KeychainSecrets()
        #endif
        self.wireGuardDevices = WireGuardDevices(secrets: secrets)
        self.wireGuardPeers = wireGuardDevices.setup.peers
        // Settled before anything shares: an existing setup keeps reaching the local
        // networks, a fresh one starts kept out of them (see LocalNetworks). Set up means
        // the Local Network screen was passed or devices are saved; while the Keychain
        // can't be read nothing is saved and the next launch decides.
        #if DEBUG
        let settleLocalNetworks = demo == nil
        #else
        let settleLocalNetworks = true
        #endif
        if settleLocalNetworks {
            let devices = wireGuardDevices
            LocalNetworks.settle(
                in: .standard,
                introduced: UserDefaults.standard.bool(forKey: "tether.localNetworkIntroduced"),
                savedSetup: {
                    guard devices.loaded else { throw CocoaError(.fileReadNoPermission) }
                    return devices.setup.peers.isEmpty ? nil : Data()
                })
            self.localNetworksAllowed = LocalNetworks.allowed(in: .standard)
        }
        self.wireGuardReady = wireGuardDevices.setup.ready
        switch UsageStore.loadResult(protectedDataAvailable: UIApplication.shared.isProtectedDataAvailable) {
        case .loaded(let tracker):
            self.usage = tracker
        case .missing:
            self.usage = UsageTracker()
        case .unreadable:
            // Kept aside by the store; an empty tracker runs meanwhile, and
            // nothing migrates from it (see loadHistoryAndMigrate).
            self.usage = UsageTracker()
            self.trackerReadable = false
        }
        #if DEBUG
        if let demo {
            self.demo = demo
            demo.apply(to: self)
            if !wireGuardDevices.loaded { startWireGuard(on: Hotspot.host) } // only reports the problem, no server starts
            return // no server, keep-alive audio, watcher, sampler or scene observers
        }
        #endif
        // A config file a crash left in the temporary directory holds a private key: gone at
        // each launch, and when Add a device is done with it (see ConfigFile).
        ConfigFile.removeAll()
        configPage.respond = { [weak self] request, client in
            self?.pageResponse(request, from: client) ?? ConfigPage.notFound
        }
        configPage.onFailure = { [weak self] error in
            guard let self, let line = self.pageHandler.failed("\(error)") else { return }
            self.append(line)
        }
        configPage.onRefused = { [weak self] client in
            self?.append("config page: refused a client that isn't on the hotspot")
        }
        localNetwork.onChange = { [weak self] denied in
            self?.localNetworkDenied = denied
            if denied { self?.append("Local Network access is off, devices can't connect") }
        }
        showsLocalNetworkIntro = localNetworkIntro.shown
        // History first, pruning after: expired guests are still in the setup
        // here, so the one-time seeding can file their usage under their own
        // ids instead of losing it with them.
        loadHistoryAndMigrate()
        // Guests whose time ran out while Ferry was closed are removed before anything
        // starts, so their keys never work again.
        for peer in wireGuardDevices.setup.expiredPeers(now: Date()) {
            usage.forget(Self.key(for: peer))
            _ = wireGuardDevices.remove(peer.id)
        }
        // Guest passes whose code lapsed unused while Ferry was closed are pruned
        // too, and their keys denied.
        _ = wireGuardDevices.pruneLapsedGuestPasses(now: Date())
        publishSetup()
        onIPv6OnlyCarrier = Interfaces.carrierIPv6Only()
        // The notification delegate and the approval actions exist from launch, or
        // an approval answered from a notification couldn't be delivered.
        notifier.registerCategories()
        notifier.approvalHandler = { [weak self] id, fingerprint, approve in
            self?.resolveApproval(id: id, fingerprint: fingerprint, approve: approve)
        }
        UNUserNotificationCenter.current().delegate = notifier
        recoverSessionRecord()
        refreshExpiryWarning()
        observeScene()
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                self?.consumeControlRequest()
                self?.syncWithHotspot()
                // On screen the sampler does this every second.
                if self?.sceneActive == false { self?.claimReadyInBackground() }
                // The slack lets iOS wake the app for this together with other timers.
                let interval = KeepAlivePolicy.watchInterval(sceneActive: self?.sceneActive ?? false)
                try? await Task.sleep(for: interval.every, tolerance: interval.tolerance)
            }
        }
        if sceneActive {
            startSampler()
            localNetworkIntro.check()
        }
        if onlyThroughVPN { startPathMonitor() }
    }

    /// Continue on the Local Network screen: this check makes iOS ask, and every check runs
    /// from now on (see LocalNetworkIntro).
    func finishLocalNetworkIntro() {
        showsLocalNetworkIntro = false
        localNetworkIntro.finish()
    }

    /// Every second while the app is on screen. In the background nothing on screen needs it, so it stops.
    private func startSampler() {
        sampler?.cancel()
        sampler = Task { [weak self] in
            while !Task.isCancelled {
                self?.sampleTraffic()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    /// Publishes only when the text changes, so the sampler doesn't redraw the screen every second.
    func refreshExpiryWarning(now: Date = Date()) {
        var now = now
        #if DEBUG
        if demo != nil { now = DemoScenario.now }
        #endif
        let warning = expires.flatMap { AppExpiry.warning(expires: $0, now: now) }
        if warning != expiryWarning { expiryWarning = warning }
    }

    /// Loads the per-day history, seeding it once from the tracker's totals (the
    /// 1.1.x record): today's counts become today's bucket, the rest is marked as
    /// before per-day records. The tracker keeps its own store and keeps running;
    /// the history only ever adds new deltas from here, so nothing counts twice.
    private func loadHistoryAndMigrate() {
        switch UsageHistoryStore.loadResult(protectedDataAvailable: UIApplication.shared.isProtectedDataAvailable) {
        case .loaded(let saved):
            history = saved
            historyLoaded = true
        case .missing, .corrupt:
            historyLoaded = true // really absent, or moved aside: safe to save
        case .unreadable:
            historyLoaded = false
            append("usage history can't be read yet; it will be picked up after the first unlock")
            return
        }
        migrateHistoryIfNeeded()
        if !history.isEmpty {
            history.prune(keepingDays: 400, now: Date())
            historyDirty = !UsageHistoryStore.save(history)
        }
        reseedToday()
    }

    /// Seeds the history once from the tracker's totals (the 1.1.x record).
    /// Only with the real setup read (a locked Keychain would file rows under
    /// raw keys that never join their devices), a readable tracker, and a
    /// loaded history; otherwise it waits for a later launch or unlock. The
    /// marker travels in the history file, saved in the same write as the
    /// rows, so a failed save retries and a good one never seeds twice.
    private func migrateHistoryIfNeeded() {
        guard historyLoaded, trackerReadable, wireGuardDevices.loaded else { return }
        let migratedFlag = "tether.historyMigrated.v1"
        if history.seededFromTracker == nil, UserDefaults.standard.bool(forKey: migratedFlag) {
            history.seededFromTracker = true // seeded by an older Ferry
        }
        guard history.seededFromTracker != true else { return }
        var keyToPeer: [String: String] = [:]
        var names: [String: String] = [:]
        for peer in wireGuardDevices.setup.peers {
            keyToPeer[Self.key(for: peer)] = peer.id.uuidString
            names[Self.key(for: peer)] = peer.name
        }
        history.merge(UsageHistory.migrating(from: usage, keyToPeer: keyToPeer, names: names))
        history.seededFromTracker = true
        if UsageHistoryStore.save(history) {
            UserDefaults.standard.set(true, forKey: migratedFlag)
            historyDirty = false
        } else {
            historyDirty = true // the marker is in memory; the next flush retries
        }
    }

    /// Picks the history up after it couldn't be read at launch (the first
    /// unlock), merging whatever was recorded meanwhile. Called on the
    /// protected-data notification and before every save.
    private func retryHistoryLoad() {
        guard !historyLoaded else { return }
        switch UsageHistoryStore.loadResult(protectedDataAvailable: UIApplication.shared.isProtectedDataAvailable) {
        case .loaded(let saved):
            var merged = saved
            merged.merge(history)
            history = merged
            historyLoaded = true
            historyDirty = true
            migrateHistoryIfNeeded()
            reseedToday()
        case .missing, .corrupt:
            historyLoaded = true
            migrateHistoryIfNeeded()
        case .unreadable:
            break
        }
    }

    /// The tracker's today, reseeded from the history bucket for the current
    /// local date: caps and totals read the same dated record the history
    /// screen shows, on a fresh launch and after the date changes either way.
    private func reseedToday(now: Date = Date()) {
        let day = UsageTracker.stamp(for: now, calendar: UsageTracker.calendar)
        var totals: [String: DeviceUsage] = [:]
        for peer in wireGuardDevices.setup.serverPeers {
            let used = history.usage(onDay: day, peer: peer.id.uuidString)
            if used.total > 0 { totals[Self.key(for: peer)] = used }
        }
        usage.setToday(totals, day: day)
    }

    /// Saves the tracker and, when it changed, the history. Dirtiness clears
    /// only on a save that landed; an unreadable history is retried first and
    /// never saved over.
    private func flushUsage() {
        UsageStore.save(usage)
        retryHistoryLoad()
        if historyLoaded, historyDirty {
            historyDirty = !UsageHistoryStore.save(history)
        }
    }

    private static let sessionRecordKey = "tether.sessionRecord.v1"

    /// A session record still open at launch means the last session ended without
    /// Ferry seeing it (the app was killed, the phone restarted). It is closed at
    /// its last heartbeat and summarized, unless it is over a day old, when it is
    /// dropped quietly: a summary that late is noise.
    private func recoverSessionRecord() {
        guard let data = UserDefaults.standard.data(forKey: Self.sessionRecordKey),
              let record = try? JSONDecoder().decode(SessionRecord.self, from: data) else { return }
        UserDefaults.standard.removeObject(forKey: Self.sessionRecordKey)
        guard record.isOpen, !record.isStale(now: Date()) else { return }
        let closed = record.closedUnexpectedly()
        if SessionSummary.shouldPost(closed, now: Date()), notifyStopped {
            notifier.sessionSummary(title: SessionSummary.title(closed),
                                    body: SessionSummary.body(closed, now: Date()))
        }
    }

    private func saveSessionRecord() {
        if let sessionRecord, let data = try? JSONEncoder().encode(sessionRecord) {
            UserDefaults.standard.set(data, forKey: Self.sessionRecordKey)
        }
    }

    private func openSession(now: Date) {
        guard sessionRecord == nil else { return }
        sessionRecord = SessionRecord(startedAt: now, lastHeartbeatAt: now)
        saveSessionRecord()
    }

    /// Keeps the open record current: its heartbeat, each device's session usage,
    /// and the most devices connected at once.
    private func updateSessionRecord(now: Date) {
        guard var record = sessionRecord else { return }
        record.lastHeartbeatAt = now
        for peer in wireGuardPeers {
            record.perPeer[peer.id.uuidString] = usage.sessionUsage(for: Self.key(for: peer))
        }
        record.peakConcurrent = max(record.peakConcurrent, wireGuardConnected.count)
        sessionRecord = record
        saveSessionRecord()
    }

    /// Closes the open session record and presents its summary: as a sheet when the
    /// stop was made in the app on screen, as a notification otherwise, and as the
    /// Live Activity's final state either way. True when a summary was presented.
    @discardableResult
    private func closeSession(reason: String, now: Date) -> Bool {
        // The record is made current first, whichever stop this is: the periodic
        // update can be 10 seconds behind, and the summary used to miss the end.
        updateSessionRecord(now: now)
        guard var record = sessionRecord, record.isOpen else { return false }
        record.endedAt = now
        record.endReason = reason
        sessionRecord = nil
        UserDefaults.standard.removeObject(forKey: Self.sessionRecordKey)
        guard SessionSummary.shouldPost(record, now: now) else { return false }
        let body = SessionSummary.body(record, now: now)
        sharingActivity.endWithSummary(body, state: TetherActivityAttributes.ContentState(
            isSharing: false, connectedDevices: 0, downSpeed: 0, upSpeed: 0,
            usageToday: usageTodayTotal.total), now: now)
        if reason == "manual", sceneActive {
            sessionSummaryToShow = record
        } else if notifyStopped {
            notifier.sessionSummary(title: SessionSummary.title(record), body: body)
        }
        return true
    }

    private var watcher: Task<Void, Never>?
    /// When the hotspot went away, or Ferry was last on screen since. Nil while the hotspot is on.
    /// A launch starts long past, so only opening Ferry or Start Ferry (`wake`) gives it the
    /// idle timeout. "Is Ferry Sharing?" launches Ferry in the background too, and only reports.
    private var waitingSince: Date? = .distantPast
    private var sampler: Task<Void, Never>?
    private var lastSample: (up: UInt64, down: UInt64, at: Date)?
    /// The hotspot address the server is bound to, for the Diagnostics screen.
    @Published private(set) var boundHost: String?
    /// Every address Ferry listens on: 172.20.10.1, and the IPv6 hotspot address too when the
    /// bound host is one.
    var boundHosts: [String] { boundHost.map(Interfaces.hosts(for:)) ?? [] }
    /// Where a new device's config points, or nil when there is nowhere to point it yet: not
    /// sharing, on a carrier that gives the iPhone IPv6 only, the address only exists once a
    /// device joins the hotspot and the bridge appears. A Windows PC would take 172.20.10.1,
    /// but the code on screen is scanned by a phone or a Mac first, and a code that can't
    /// connect is worse than saying to join the hotspot first.
    var deviceHost: String? {
        if running { return boundHost ?? Hotspot.host }
        return onIPv6OnlyCarrier ? nil : Hotspot.host
    }

    /// This device's saved config points at a hotspot address Ferry no longer listens on, and
    /// it isn't connected: it needs a new config. Only known while sharing, and only for a
    /// device whose config address Ferry kept.
    func needsNewConfig(_ peer: WireGuardSetup.Peer) -> Bool {
        running && peer.host != nil && !boundHosts.contains(peer.host!)
            && !wireGuardConnected.contains(peer.address)
    }

    /// What the server lets in: the saved devices, and the ready one only while the add window
    /// is open (see AddWindow). A code from a closed window is refused like a removed device's,
    /// which is also what makes the stale-config notice fire for it.
    private var serverSetup: WireGuardSetup {
        var setup = wireGuardDevices.setup
        if !readyLetIn { setup.ready = nil }
        return setup
    }

    /// When the code behind Add a device works (see AddWindow).
    var addWindowOpen: Bool { addWindow.isOpen(now: Date(), sceneActive: sceneActive) }

    /// The Add a device sheet came on screen. Its code works from now on.
    func openAddWindow() {
        // A download from just before is another device's config: the page mustn't hand it out
        // as a repeat for this one. Downloads after this one are still repeated.
        pageHandler.forget()
        addWindow.sheetOpened()
        followAddWindow()
    }

    /// The Add a device sheet went away. Its code works 10 more minutes. Leaving the screen
    /// doesn't come through here, so the code still works then.
    func closeAddWindow() {
        addWindow.sheetClosed(now: Date(), sceneActive: sceneActive)
        followAddWindow()
        // The shared config file holds a private key; it goes when Add a device is done.
        ReadyCode.forget()
    }

    /// Puts the ready device on the server when the add window opens and takes it off when it
    /// closes. A window that opens from closed gets a new code first, so a code from an earlier
    /// window never works again, after a relaunch too, where the window starts closed. If the
    /// new code can't be saved there's none until a later round saves one, never the old one.
    /// Checked on every watcher round, sample and page request, and when the sheet comes or goes.
    private func followAddWindow() {
        let open = addWindowOpen
        if open, readyLetIn, wireGuardReady == nil, wireGuardDevices.loaded {
            // The new code couldn't be saved when the window opened; try again.
            if wireGuardDevices.replaceReady() {
                publishSetup()
                wireGuardPeersChanged()
            }
            return
        }
        // A setup that isn't read yet would bring back the saved code, so the new one waits for it.
        guard open != readyLetIn, !open || wireGuardDevices.loaded else { return }
        // A device whose first handshake came since the last read is listed before its code
        // goes, but only one from before the window ended: the next read can be 20 s later in
        // the background (#161).
        if !open, running, wireGuard.running {
            _ = wireGuard.snapshot()
            claimReady(connected: wireGuard.connectedAddresses, handshakeBy: addWindow.ends)
        }
        readyLetIn = open
        if open {
            append("WireGuard: Add a device opened, a new code for the next device")
            _ = wireGuardDevices.replaceReady()
            publishSetup()
        } else {
            append("WireGuard: Add a device closed 10 minutes ago, its code no longer works")
            ReadyCode.forget()
        }
        wireGuardPeersChanged()
        evaluateAccess(now: Date())
    }

    /// Where a device reaches Ferry, by where its page request came from: 172.20.10.1 from IPv4
    /// while Ferry listens there, else where a new device's config points (see `deviceHost`).
    private func host(reachedFrom client: String) -> String? {
        if !client.contains(":"), boundHosts.contains(Hotspot.host) { return Hotspot.host }
        return deviceHost
    }

    /// The addresses the config page is on, for Add a device to show. Empty before a device
    /// joins an IPv6-only hotspot, when there is no address to type yet.
    var pageHosts: [String] {
        running ? boundHosts : deviceHost.map { [$0] } ?? []
    }

    /// The config page's answer (see ConfigPageHandler). A download adds the device: it's
    /// listed, and the next device gets a new key, so two devices that download never share
    /// one. A device that never connects shows as Not connected, and can be removed like any
    /// other. With approval mode on it waits for approval like a QR-claimed device: the page
    /// hands out the credential, approval still decides whether it passes traffic.
    func pageResponse(_ request: ConfigPage.Request, from client: String) -> ConfigPage.Response {
        followAddWindow() // by the clock, not only at the watcher's last round
        let ready = wireGuardReady
        let now = Date()
        let host = host(reachedFrom: client)
        // Read now: only the on-screen sampler keeps the stale knock, and it can be stale.
        _ = wireGuard.snapshot()
        let readings = wireGuard.peerSnapshot()
        let live = readings.values.compactMap { reading -> String? in
            guard let handshake = reading.lastHandshake,
                  now.timeIntervalSince(handshake) < HotspotNeighbors.usingWithin,
                  let endpoint = reading.endpoint else { return nil }
            return Self.address(ofEndpoint: endpoint)
        }
        let inputs = ConfigPageHandler.Inputs(
            letIn: readyLetIn, onScreen: sceneActive, ready: ready, host: host,
            config: ready.flatMap { peer in host.map { wireGuardDevices.setup.clientConfig(for: peer, host: $0) } },
            stale: wireGuard.recentStale, hosts: boundHosts, now: now, nonce: ConfigPage.newNonce(),
            live: live, proxyOn: proxyOn, localNetworksAllowed: localNetworksAllowed)
        switch pageHandler.answer(request, from: client, inputs) {
        case let .answer(response):
            return response
        case let .download(ready, host, config):
            guard wireGuardDevices.claimReady(address: ready.address,
                                              approval: approvalMode ? .pending : .approved,
                                              host: host) else {
                append("WireGuard: a device asked for the config from the page, but the new device couldn't be saved")
                return ConfigPage.page(.noConfig, status: .unavailable)
            }
            append("WireGuard: a device downloaded the config from the page")
            // The download proves this hotspot address is the new device's, so the
            // proxy can serve it from there. Approval mode still holds it through
            // its policy until it is approved.
            if let peer = wireGuardDevices.setup.peers.first(where: { $0.address == ready.address }),
               let from = ConfigPageHandler.address(client) {
                proxyBindings.bind(from: from, peer: peer, until: now.addingTimeInterval(ProxyBindings.lasts),
                                   proof: .download, now: now)
            }
            wireGuardPeersChanged()
            evaluateAccess(now: now)
            let name = wireGuardDevices.setup.peers.first { $0.address == ready.address }?.name ?? ""
            let response = ConfigPage.config(config, fileName: WireGuardSetup.fileName(for: name))
            pageHandler.downloaded(response, by: client, nonce: request.nonce, host: host, at: now)
            return response
        }
    }

    /// The address in an endpoint, "ip:port" or "[ip]:port". Nil for anything else.
    private static func address(ofEndpoint endpoint: String) -> String? {
        if endpoint.hasPrefix("["), let close = endpoint.firstIndex(of: "]") {
            return String(endpoint[endpoint.index(after: endpoint.startIndex)..<close])
        }
        let parts = endpoint.split(separator: ":")
        return parts.count == 2 ? String(parts[0]) : nil
    }

    /// One round of the neighbor knock, every `HotspotNeighbors.every` while on screen. The
    /// knock waits off the main actor, and a round that sharing stopping or leaving the screen
    /// overtook is dropped.
    private func knockNeighbors() async {
        guard sharing, sceneActive, !localNetworkIntro.shown else { return forgetNeighbors() }
        knockRun += 1
        let run = knockRun
        let knocks = await knocker.knock(HotspotNeighbors.addresses, ports: HotspotNeighbors.ports,
                                         timeout: HotspotNeighbors.timeout)
        guard run == knockRun else { return }
        neighborsAnswered(knocks)
    }

    /// Adds a round of knocks and publishes who isn't using Ferry, only when that changed:
    /// every round would redraw the screen otherwise.
    private func neighborsAnswered(_ knocks: [HotspotKnock]) {
        guard sharing, sceneActive else { return forgetNeighbors() }
        let now = Date()
        neighbors.record(knocks, at: now)
        let readings = wireGuard.peerSnapshot()
        var byAddress: [String: (endpoint: String?, lastHandshake: Date?)] = [:]
        for (address, reading) in readings {
            byAddress[address] = (reading.endpoint, reading.lastHandshake)
        }
        let found = neighbors.notUsingFerry(wireGuard: byAddress, now: now)
        if found != hotspotNeighbors { hotspotNeighbors = found }
    }

    private func forgetNeighbors() {
        knockRun += 1
        neighbors = HotspotNeighbors()
        if !hotspotNeighbors.isEmpty { hotspotNeighbors = [] }
    }
    /// The last per-device readings fed to the usage tracker, and when, for device speeds.
    private var lastUsageReadings: [String: DeviceUsage] = [:]
    private var lastUsageAt: Date?
    /// When usage was last saved, on the monotonic clock: a wall-clock
    /// correction backwards used to stall saves until it caught up.
    private var lastUsageSaveUptime: TimeInterval = 0

    /// The hotspot interface exists only while Personal Hotspot is on. This starts WireGuard when
    /// it appears and stops it when it goes away or changes, so it never listens anywhere else.
    func syncWithHotspot() {
        // The battery guard stopped sharing: nothing starts again until the battery
        // recovers or the person resumes it (see checkBattery / resumeAfterBatteryGuard).
        // The recovery is checked here too, since the sampler's checks stop with sharing.
        if batteryBlocked {
            updateBatteryMonitoring()
            if !batteryRecovered() {
                proxyBindings.clear() // a new hotspot session proves its devices afresh
                if wireGuard.running { wireGuard.stop() }
                if configPage.running { configPage.stop(); pageHostsStarted = [] }
                if running { running = false }
                boundHost = nil
                // The sound keeps playing while the hotspot is on, or iOS suspends
                // Ferry and plugging in is never noticed: the guard's promise is
                // that plugging in starts sharing again on its own.
                keepAliveWhileSharing(hotspot: hotspotKeeper.address() != nil)
                publishExternalState()
                return
            }
            batteryBlocked = false
            batteryOverride = false
            batteryWarned = false
            append("battery recovered, the guard steps aside")
        }
        // A stop made on purpose (control, watch, in the app) holds while the hotspot
        // stays on. It clears when the hotspot goes, so the next hotspot is a fresh start.
        onIPv6OnlyCarrier = Interfaces.carrierIPv6Only()
        if manualStop {
            if hotspotKeeper.address() == nil {
                manualStop = false
            } else {
                proxyBindings.clear()
                if wireGuard.running { wireGuard.stop() }
                if configPage.running { configPage.stop(); pageHostsStarted = [] }
                if running { running = false }
                boundHost = nil
                // Alive while the hotspot stays on, so its going (and coming back)
                // is noticed: sharing starts again when the hotspot is next turned
                // on, as the Stop text promises, without opening Ferry.
                keepAliveWhileSharing(hotspot: true)
                publishExternalState()
                return
            }
        }
        let wasRunning = running
        let wasSharing = sharing
        let hotspot = hotspotKeeper.address()
        if running, hotspot != boundHost {
            if boundHost == Hotspot.host, let hotspot, hotspot.contains(":") {
                // The hotspot gained the iPhone's IPv6 address (a device that takes no IPv4
                // joined, say): listen there too, keeping every session, instead of restarting.
                do {
                    try wireGuard.listen(on: Interfaces.hosts(for: hotspot))
                    boundHost = hotspot
                    lastListenFailure = nil
                    append("listening on \(hotspot) too")
                } catch {
                    // Still listening on 172.20.10.1; the next round tries again.
                    if lastListenFailure != "\(error)" {
                        lastListenFailure = "\(error)"
                        append("couldn't listen on the IPv6 hotspot address yet: \(error)")
                    }
                }
            } else {
                append("hotspot address gone or changed, stopping")
                proxyBindings.clear()
                wireGuard.stop()
                running = false
                boundHost = nil
                // The final counters, before the session closes below: a stop the
                // sampler didn't make used to drop the last interval.
                recordUsage(now: Date())
                flushUsage()
            }
        }
        // A WireGuard start that failed (keys locked after a restart, say) is tried again here.
        if running, !wireGuard.running, let boundHost { startWireGuard(on: boundHost) }
        keepAliveWhileSharing(hotspot: hotspot != nil)
        if !running, let hotspot {
            append("binding to \(hotspot)")
            boundHost = hotspot
            startWireGuard(on: hotspot)
            // A restart (hotspot address change) never passes through running == false in the
            // sampler, so start the session's counters afresh here.
            lastSample = nil
            downSpeed = 0
            upSpeed = 0
            running = true
        }
        if running, !wasRunning {
            // A new run: its usage and its graph start from zero, and this is
            // the contextual moment to ask about notifications — never at first launch.
            usage.startSession()
            speedHistory = []
            if notifyJoins || notifyLeaves || notifyStopped { notifier.requestAuthorization() }
        }
        // The session record opens when sharing actually starts, not when the
        // hotspot appears: a failed start used to open one that survived the
        // hotspot going and inflated the next real session.
        if sharing, !wasSharing { openSession(now: Date()) }
        if wasSharing, !sharing {
            // The session summary replaces the plain stopped notice when there is a
            // session worth summarizing; a brief one still gets the old notice.
            if !closeSession(reason: "hotspot", now: Date()), notifyStopped {
                notifier.sharingStopped(reason: running
                    ? (wireGuardProblem ?? "WireGuard stopped.")
                    : "Personal Hotspot turned off.")
            }
        }
        if !running, sessionRecord != nil, !sharing {
            // Sharing ended without the transition above seeing it (a failed
            // start after a real session, say): the record closes here rather
            // than leaking into the next session.
            _ = closeSession(reason: "hotspot", now: Date())
        }
        updateBatteryMonitoring()
        followAddWindow()
        syncConfigPage()
        if !sharing { forgetNeighbors() }
        if running, !wasRunning, sceneActive { localNetworkIntro.check() }
        publishExternalState()
    }

    /// The config page listens on the hotspot addresses while sharing, and restarts when they
    /// change. It hands nothing out while the add window is closed or Ferry is off screen (see
    /// ConfigPageHandler), so listening is not handing out.
    private func syncConfigPage() {
        guard running, wireGuard.running else {
            if configPage.running { configPage.stop() }
            pageHostsStarted = []
            return
        }
        if !configPage.running || pageHostsStarted != boundHosts {
            pageHostsStarted = boundHosts
            configPage.start(hosts: boundHosts, port: ConfigPage.port)
        }
    }

    /// Stops sharing now, on purpose: from a control, the watch, or the app itself.
    /// The hotspot stays on; Ferry stops passing traffic and stays stopped until the
    /// hotspot goes or Ferry is started again. The end of a session has an order:
    /// a background task holds the app open, the server stops, the final usage is
    /// saved, the session record closes and its summary goes out, the widgets and
    /// controls are refreshed, and the keep-alive sound stops last, since stopping
    /// it is what lets iOS suspend Ferry.
    func stopSharingNow(reason: String) {
        guard running || wireGuard.running else { return }
        announce("Ferry stopped sharing")
        manualStop = true
        var task = UIBackgroundTaskIdentifier.invalid
        task = UIApplication.shared.beginBackgroundTask(withName: "Ferry session end") {
            if task != .invalid { UIApplication.shared.endBackgroundTask(task); task = .invalid }
        }
        defer { if task != .invalid { UIApplication.shared.endBackgroundTask(task) } }
        proxyBindings.clear()
        wireGuard.stop()
        configPage.stop()
        pageHostsStarted = []
        forgetNeighbors()
        running = false
        boundHost = nil
        wireGuardConnected = []
        downSpeed = 0
        upSpeed = 0
        lastSample = nil
        recordUsage(now: Date()) // the final counters, into the tracker and the history
        flushUsage()
        closeSession(reason: reason, now: Date())
        publishExternalState()
        // While the hotspot stays on the sound stays too, so the watcher notices
        // it going and coming back (see syncWithHotspot's manual-stop branch).
        // With no hotspot there is nothing to wait for.
        if hotspotKeeper.address() != nil {
            keepAliveWhileSharing(hotspot: true)
        } else {
            waitingSince = .distantPast
            keepAlive.stop()
        }
    }

    /// A Stop from outside with nothing running: the stop is recorded anyway, so
    /// a pending start's wait ends and a hotspot appearing later doesn't start
    /// sharing after an acknowledged stop. Opening Ferry or Start clears it.
    func stopRequested() {
        if running || wireGuard.running {
            stopSharingNow(reason: "control")
            return
        }
        manualStop = true
        waitingSince = .distantPast
        keepAlive.stop()
        publishExternalState()
    }

    /// For SharingControl: a Start that found no hotspot shouldn't leave the
    /// keep-alive running, or the watcher restarts it from the recent wait.
    func stopKeepAliveAfterFailedStart() {
        guard !running, hotspotKeeper.address() == nil else { return }
        waitingSince = .distantPast
        keepAlive.stop()
    }

    /// Looks at the hotspot without starting anything or undoing a Stop: the
    /// read-only status action on a cold launch. Sharing that is already running
    /// is reported as it is; a stopped Ferry stays stopped.
    func lookAtHotspot() {
        if manualStop || batteryBlocked {
            if hotspotKeeper.address() == nil { manualStop = false }
            return
        }
        syncWithHotspot()
    }

    /// For SharingControl: sharing was asked for with no hotspot to share.
    func notifyHotspotNeeded() {
        notifier.hotspotNeeded()
    }

    /// Acts on a Start or Stop left by the widget extension (see ControlRequestStore).
    /// Runs on the watcher's rounds, so a request is picked up within seconds while
    /// Ferry is alive in the background.
    private func consumeControlRequest() {
        guard let request = ControlRequestStore.consume() else { return }
        switch request {
        case .start:
            manualStop = false
            syncWithHotspot()
        case .stop:
            stopSharingNow(reason: "control")
        }
    }

    /// Plays the silent sound while the hotspot is on, and for a while after it goes, see
    /// `KeepAlivePolicy`. Once it stops, iOS suspends Ferry, and it starts again when opened.
    private func keepAliveWhileSharing(hotspot: Bool, now: Date = Date()) {
        // On screen the wait keeps starting again, so the sound never stops there, and the 10 minutes
        // run from leaving the screen, to turn on Personal Hotspot in Settings, say.
        // A call holds the audio and iOS suspends Ferry through it, hotspot and all: the wait
        // starts again while a call is on, so it runs from the call's end, not through it.
        let call = keepAlive.takeInterruption() || (keepAlive.playing && systemCalls.callOn)
        if hotspot { waitingSince = nil } else if sceneActive || call || waitingSince == nil { waitingSince = now }
        let plays = KeepAlivePolicy.plays(waitingSince: waitingSince, now: now, idleLimit: idleLimit)
        if plays { keepAlive.start() } else if keepAlive.playing {
            append("no hotspot for \(idleTimeoutMinutes) minutes, letting iOS suspend Ferry until it's opened")
            keepAlive.stop()
        }
    }

    /// If WireGuard can't start, the problem shows on the WireGuard screen. The watcher tries
    /// again on its next round, and a problem is logged once, not on every try.
    private func startWireGuard(on hotspot: String) {
        if !wireGuardDevices.loaded, !wireGuardDevices.needsReset {
            wireGuardDevices.load() // the Keychain can be locked until the first unlock after a restart
            publishSetup()
        }
        if let error = wireGuardDevices.loadError {
            wireGuardFailed(wireGuardDevices.needsReset
                ? "Its saved keys can't be read. Start over with new keys to use it."
                : "Its keys can't be read yet. Unlock this iPhone once.", error)
            return
        }
        // Lapsed passes and expired guests are settled, and the policies
        // computed, before the server starts: it installs policies before peers,
        // so no restricted device passes traffic in the gap. This is also where
        // a setup loaded after first unlock gets its pruning.
        evaluateAccess(now: Date())
        let wasSharing = sharing
        do {
            try wireGuard.start(hosts: Interfaces.hosts(for: hotspot), setup: serverSetup,
                                policies: wireGuard.lastPolicies)
            wireGuardProblem = nil
            if !wasSharing, running { announce("Ferry is sharing") }
            append("WireGuard on \(Interfaces.hosts(for: hotspot).joined(separator: ", ")):\(WireGuardSetup.port), \(wireGuardPeers.count) devices")
            // A new run starts with no DNS upstream and no local-network blocking: both go
            // in before the policies, and the VPN reading is fresh before access is decided.
            wireGuard.setDNS(dnsUpstream)
            wireGuard.setBlockLocal(!localNetworksAllowed)
            seedUsageBaselines()
            checkVPN(force: true)
            evaluateAccess(now: Date()) // the new run has no policies yet
        } catch {
            if "\(error)".contains("address already in use") {
                wireGuardFailed("Port \(WireGuardSetup.port) is already in use on this iPhone. Turn off the other WireGuard tunnel or app using it, then Ferry will try again.", error)
            } else {
                wireGuardFailed("It couldn't start: \(error)", error)
            }
        }
    }

    private func wireGuardFailed(_ problem: String, _ error: Error) {
        guard problem != wireGuardProblem else { return }
        wireGuardProblem = problem
        append("WireGuard not started: \(error)")
    }

    /// The same as opening Ferry, for Start Ferry in Shortcuts: the 10 minutes' wait for the hotspot
    /// starts again, and sharing starts now if the hotspot is on. True when the silent sound plays,
    /// so iOS keeps Ferry running after the action ends.
    @discardableResult
    func wake() -> Bool {
        #if DEBUG
        if demo != nil { return true }
        #endif
        manualStop = false // being opened or started again is the resume
        approvalAlertAttempted = [] // permission may have been granted in Settings since
        if waitingSince != nil { waitingSince = Date() }
        syncWithHotspot()
        return keepAlive.sounding
    }

    /// For the Shortcuts actions. Off screen the sampler doesn't run, so the connected devices are read now.
    func shortcutState() -> ShortcutReply.State {
        var connected = wireGuardConnected
        if running, wireGuard.running {
            _ = wireGuard.snapshot() // refreshes connectedAddresses
            connected = wireGuard.connectedAddresses
        }
        return ShortcutReply.State(running: running, connected: connected.count, problem: wireGuardProblem)
    }

    /// The devices for List Ferry Devices and the Pause/Resume picker, in the
    /// list's order, each with its row's status. Nil while the saved list can't
    /// be read. Id, name and status only: no keys travel into Shortcuts.
    func shortcutDevices() -> [ShortcutReply.Device]? {
        guard wireGuardDevices.loaded else { return nil }
        _ = shortcutState() // refreshes the connected set, like the status action
        return wireGuardPeers.map { peer in
            ShortcutReply.Device(id: peer.id, name: peer.name, status: shortcutStatus(of: peer))
        }
    }

    /// A device's row status in words, for the Shortcuts list: why it can't pass
    /// traffic if anything, else whether it's connected.
    private func shortcutStatus(of peer: WireGuardSetup.Peer) -> String {
        if let block = block(for: peer) {
            switch block {
            case .notApproved: return "Waiting for approval"
            case .paused(let until):
                return until == .distantFuture ? "Paused" : "Paused until \(Format.dateTime(until))"
            case .dailyCap: return "Paused · data cap reached"
            case .monthlyCap: return "Paused · monthly cap reached"
            case .guestAccessEnded: return "Guest access ended"
            case .keptOutWithoutVPN: return "Kept out · no VPN"
            }
        }
        if needsNewConfig(peer) { return "Needs a new config" }
        return wireGuardConnected.contains(peer.address) ? "Connected" : "Not connected"
    }

    /// Pause Ferry Device: the pause the Pause menu makes, and what to say. A
    /// device already paused takes the new length. Pausing touches only the
    /// pause: a device waiting for approval stays waiting. `name` is the
    /// shortcut's, for a device removed since it was picked.
    func shortcutPause(_ id: WireGuardSetup.Peer.ID, named name: String,
                       for length: ShortcutReply.PauseLength) -> String {
        guard wireGuardDevices.loaded else { return ShortcutReply.unreadable }
        guard let peer = wireGuardPeers.first(where: { $0.id == id }) else {
            return ShortcutReply.gone(name)
        }
        let now = Date()
        let until = length.until(from: now)
        guard setWireGuardDevicePausedUntil(peer, until) else { return ShortcutReply.notSaved }
        return ShortcutReply.paused(peer.name,
                                    until: until == .distantFuture ? nil : Format.dateTime(until),
                                    wasPaused: peer.isPaused(now: now),
                                    waitingForApproval: peer.approval == .pending)
    }

    /// Resume Ferry Device: lifts the pause, and what to say. Approval and caps
    /// are untouched, so a waiting device still can't connect.
    func shortcutResume(_ id: WireGuardSetup.Peer.ID, named name: String) -> String {
        guard wireGuardDevices.loaded else { return ShortcutReply.unreadable }
        guard let peer = wireGuardPeers.first(where: { $0.id == id }) else {
            return ShortcutReply.gone(name)
        }
        guard peer.isPaused(now: Date()) else { return ShortcutReply.notPaused(peer.name) }
        guard setWireGuardDevicePausedUntil(peer, nil) else { return ShortcutReply.notSaved }
        return ShortcutReply.resumed(peer.name, waitingForApproval: peer.approval == .pending)
    }

    var wireGuardNeedsReset: Bool { wireGuardDevices.needsReset }

    /// The Diagnostics screen's server counters, read now: off screen the sampler
    /// doesn't run, and the screen reads them each second it shows. See Diagnostics.
    var serverDiagnostics: ServerDiagnostics {
        if wireGuard.running { _ = wireGuard.snapshot() }
        return wireGuard.diagnostics
    }

    /// Gives up on saved keys this version can't read: a new server key and no devices.
    func resetWireGuard() {
        proxyBindings.clear()
        pageHandler.forget()
        ReadyCode.forget()
        wireGuardDevices.reset()
        publishSetup()
        wireGuardProblem = nil
        append("WireGuard keys started over")
        if running, let boundHost { startWireGuard(on: boundHost) }
    }

    /// Only the name Ferry shows changes. The tunnel already imported keeps its own name.
    func renameWireGuardDevice(_ id: WireGuardSetup.Peer.ID, to name: String) {
        if !wireGuardDevices.rename(id, to: name) { append("WireGuard: the new name couldn't be saved") }
        publishSetup()
        if let peer = wireGuardPeers.first(where: { $0.id == id }) {
            history.names[peer.id.uuidString] = peer.name
            historyDirty = true
        }
    }

    /// True when the removal was saved. A removal that couldn't be saved leaves
    /// the device listed but blocked, with its data kept, until a later save.
    @discardableResult
    func removeWireGuardDevice(_ id: WireGuardSetup.Peer.ID) -> Bool {
        pageHandler.forget()
        recordUsage(now: Date()) // its final bytes, before the counter goes
        let peer = wireGuardPeers.first(where: { $0.id == id })
        let removed = wireGuardDevices.remove(id)
        if removed {
            if let peer { forgetRemoved(peer) }
        } else {
            append("WireGuard: the removal couldn't be saved; the device stays blocked")
            unsavedRevocations.insert(id)
            if let peer { wireGuard.closePeer(address: peer.address) }
        }
        wireGuardPeersChanged()
        evaluateAccess(now: Date())
        publishExternalState()
        return removed
    }

    /// The key a device's usage, speeds and last-seen are filed under: its public key, so
    /// they follow the device even if its tunnel address is reused by another later.
    /// The calendar day as a stable key, for once-a-day notices.
    static func dayKey(_ date: Date) -> String {
        UsageTracker.stamp(for: date, calendar: UsageTracker.calendar)
    }

    static func key(for peer: WireGuardSetup.Peer) -> String {
        peer.publicKey.base64EncodedString()
    }

    /// Today and all time read the dated history, the same record the caps
    /// and the history screen use; the session is the tracker's.
    func usageToday(for peer: WireGuardSetup.Peer) -> DeviceUsage {
        history.usage(onDay: UsageTracker.stamp(for: Date(), calendar: UsageTracker.calendar),
                      peer: peer.id.uuidString)
    }
    func usageSession(for peer: WireGuardSetup.Peer) -> DeviceUsage { usage.sessionUsage(for: Self.key(for: peer)) }
    func usageAllTime(for peer: WireGuardSetup.Peer) -> DeviceUsage { history.allTime(peer: peer.id.uuidString) }
    func speed(for peer: WireGuardSetup.Peer) -> (down: Double, up: Double) { deviceSpeeds[Self.key(for: peer)] ?? (0, 0) }
    func lastSeen(for peer: WireGuardSetup.Peer) -> Date? { deviceLastSeen[Self.key(for: peer)] }
    func lastHandshake(for peer: WireGuardSetup.Peer) -> Date? { deviceHandshakes[Self.key(for: peer)] }

    /// Pauses a device until `until` (`.distantFuture` pauses it until it is resumed
    /// by hand), or resumes it with nil. The device stays in the server; the policy
    /// layer blocks it, and a timed pause ends by time passing alone.
    @discardableResult
    func setWireGuardDevicePausedUntil(_ peer: WireGuardSetup.Peer, _ until: Date?) -> Bool {
        let saved = wireGuardDevices.setPausedUntil(peer.id, until)
        if !saved { append("WireGuard: the pause couldn't be saved") }
        wireGuardPeersChanged()
        evaluateAccess(now: Date())
        return saved
    }

    /// Approves a device that was waiting, or sends an approved device back to waiting.
    func setWireGuardDeviceApproval(_ peer: WireGuardSetup.Peer, _ approval: WireGuardSetup.Approval) {
        if !wireGuardDevices.setApproval(peer.id, approval) { append("WireGuard: the approval couldn't be saved") }
        approvalNotified.remove(peer.id.uuidString)
        approvalAlertAttempted.remove(peer.id.uuidString)
        UserDefaults.standard.set(Array(approvalNotified), forKey: "tether.approvalNotified")
        notifier.removeApproval(id: peer.id) // answered: its banner goes too
        wireGuardPeersChanged()
        evaluateAccess(now: Date())
        publishExternalState()
        if approval == .approved, wireGuardConnected.contains(peer.address) {
            announce("\(peer.name) connected")
            if notifyJoins { notifier.deviceJoined(peer.name) }
        }
    }

    /// Sets a device's speed limits in bytes per second, or lifts them with nil.
    func setWireGuardDeviceSpeedLimits(_ peer: WireGuardSetup.Peer, down: UInt64?, up: UInt64?) {
        if !wireGuardDevices.setSpeedLimits(peer.id, down: down, up: up) { append("WireGuard: the speed limits couldn't be saved") }
        publishSetup()
        evaluateAccess(now: Date())
    }

    /// An approval answered from the notification (or anywhere else): the device id
    /// plus the key fingerprint the notification carried. A fingerprint that no
    /// longer matches means the notification is stale, and nothing happens.
    func resolveApproval(id: WireGuardSetup.Peer.ID, fingerprint: String, approve: Bool) {
        // Still waiting, with the same key: an old banner acted on after the
        // device was approved in the app must not deny it for good.
        guard let peer = wireGuardPeers.first(where: { $0.id == id }),
              peer.keyFingerprint == fingerprint, peer.approval == .pending else { return }
        if approve {
            setWireGuardDeviceApproval(peer, .approved)
        } else {
            // Denying is forever for this key, saved with the removal in one
            // edit; if that save fails the device stays, blocked, and the
            // denial is tried again on the next removal.
            if wireGuardDevices.denyAndRemove(peer.id) {
                forgetRemoved(peer)
            } else {
                append("WireGuard: the denial couldn't be saved; the device stays blocked")
                unsavedRevocations.insert(peer.id)
                wireGuard.closePeer(address: peer.address)
            }
            wireGuardPeersChanged()
            evaluateAccess(now: Date())
            publishExternalState()
        }
    }

    /// Everything a removed device leaves behind, once its removal is saved.
    private func forgetRemoved(_ peer: WireGuardSetup.Peer) {
        proxyBindings.remove(peerID: peer.id)
        usage.forget(Self.key(for: peer))
        lastUsageReadings[Self.key(for: peer)] = nil
        deviceSpeeds[Self.key(for: peer)] = nil
        wireGuard.closePeer(address: peer.address) // its streams end now, not at the next sample
        approvalNotified.remove(peer.id.uuidString)
        approvalAlertAttempted.remove(peer.id.uuidString)
        UserDefaults.standard.set(Array(approvalNotified), forKey: "tether.approvalNotified")
        notifier.removeApproval(id: peer.id)
        guestKeys[peer.id] = nil
        guestKeyIDs = Set(guestKeys.keys)
        unsavedRevocations.remove(peer.id)
    }

    /// The devices waiting for approval, for the main screen's section.
    var pendingDevices: [WireGuardSetup.Peer] {
        wireGuardPeers.filter { $0.approval == .pending }
    }

    /// Why this device may not pass traffic right now, if anything.
    func block(for peer: WireGuardSetup.Peer) -> AccessBlock? { deviceBlocks[peer.id] }

    /// Makes a device a guest until `expiresAt`, or permanent again with nil. Only the
    /// record changes; enforcement (removal at the date) happens on the sampler/watcher.
    func setWireGuardDeviceExpiry(_ peer: WireGuardSetup.Peer, to expiresAt: Date?) {
        if !wireGuardDevices.setExpiry(peer.id, to: expiresAt) { append("WireGuard: the guest change couldn't be saved") }
        publishSetup()
        evaluateAccess(now: Date()) // a date already past blocks now, not at the next sample
    }

    /// Sets the device's daily data cap. If it is already past the new cap, the next
    /// sample pauses it — usually the one a second later.
    func setWireGuardDeviceCap(_ peer: WireGuardSetup.Peer, to capBytes: UInt64?) {
        if !wireGuardDevices.setCap(peer.id, to: capBytes) { append("WireGuard: the cap couldn't be saved") }
        publishSetup()
        evaluateAccess(now: Date()) // already past the new cap means blocked now
    }

    func setWireGuardDeviceKind(_ peer: WireGuardSetup.Peer, to kind: WireGuardSetup.Kind) {
        if !wireGuardDevices.setKind(peer.id, to: kind) { append("WireGuard: the kind couldn't be saved") }
        publishSetup()
    }

    /// The Diagnostics screen reads these.
    var wireGuardRunning: Bool { wireGuard.running }
    var keepAliveActive: Bool { keepAlive.playing }
    /// Whether the silent sound is playing, for the Shortcuts reply.
    var keepAliveSounding: Bool { keepAlive.sounding }

    /// The config behind the QR code, or nil when there is no hotspot address to point it at
    /// yet (see `deviceHost`).
    func wireGuardConfig(for peer: WireGuardSetup.Peer) -> String? {
        deviceHost.map { wireGuardDevices.setup.clientConfig(for: peer, host: $0) }
    }

    private func publishSetup() {
        wireGuardPeers = wireGuardDevices.setup.peers
        wireGuardReady = wireGuardDevices.setup.ready
    }

    private func wireGuardPeersChanged() {
        publishSetup()
        seedUsageBaselines()
        do {
            try wireGuard.setPeers(serverSetup)
        } catch {
            // The server refused the new list and still lets the old devices in. Restart it on
            // the new list rather than leave a removed device working.
            append("WireGuard devices: \(error)")
            if running, let boundHost, wireGuardDevices.loaded {
                append("WireGuard refused the device list, restarting it")
                startWireGuard(on: boundHost)
            } else {
                wireGuard.stop()
            }
        }
        seedUsageBaselines() // again, now the server knows the new list
    }

    /// Reads the server's counters, see `startSampler`: which devices are connected, and the speeds
    /// from how far the counters moved since the last sample. A device that connected with the QR
    /// code is listed here, and the code changes for the next one.
    /// `snapshot()` reads a small JSON from Go, which is fine to do on the main actor.
    func sampleTraffic() {
        let now = Date()
        refreshExpiryWarning(now: now)
        followAddWindow()
        guard running else {
            // A new session starts with zero speeds and nobody connected.
            lastSample = nil
            if downSpeed != 0 { downSpeed = 0 }
            if upSpeed != 0 { upSpeed = 0 }
            if !wireGuardConnected.isEmpty { wireGuardConnected = [] }
            publishExternalState()
            return
        }
        let snap = wireGuard.snapshot()
        defer { lastSample = (snap.bytesUp, snap.bytesDown, now) }
        let connected = wireGuard.connectedAddresses // from the snapshot above
        let wasConnected = wireGuardConnected
        if connected != wireGuardConnected { wireGuardConnected = connected }
        claimReady(connected: connected)
        // After claiming, so a device that just paired is in the list and has its name.
        if connected != wasConnected { notifyConnectionChanges(from: wasConnected, to: connected) }
        recordUsage(now: now)
        evaluateAccess(now: now)
        checkBattery()
        let stale = wireGuard.staleConfig?.shown(at: now) ?? false
        if stale != staleConfigShown { staleConfigShown = stale }
        if sharing, now.timeIntervalSince(lastKnock) >= HotspotNeighbors.every {
            lastKnock = now
            Task { await knockNeighbors() }
        }
        guard let last = lastSample else { publishExternalState(); return } // the first sample has nothing to compare with
        let seconds = now.timeIntervalSince(last.at)
        guard seconds > 0 else { publishExternalState(); return }
        upSpeed = Self.bps(snap.bytesUp, last.up, seconds)
        downSpeed = Self.bps(snap.bytesDown, last.down, seconds)
        speedHistory.append(SpeedSample(date: now, down: downSpeed, up: upSpeed))
        if speedHistory.count > 3600 { speedHistory.removeFirst(speedHistory.count - 3600) }
        publishExternalState()
    }

    /// Feeds the server's per-device counters to the usage tracker, and works out each
    /// device's speed and last-seen from the same readings. The readings are cumulative
    /// (the server's carried totals), so what a device used while the screen was off is
    /// in the difference when the next sample arrives.
    private func recordUsage(now: Date) {
        let readings = wireGuard.peerSnapshot()
        var byKey: [String: DeviceUsage] = [:]
        var speeds: [String: (down: Double, up: Double)] = [:]
        let seconds = lastUsageAt.map { now.timeIntervalSince($0) } ?? 0
        let calendar = UsageTracker.calendar
        let today = UsageTracker.stamp(for: now, calendar: calendar)
        // The local date moved since the last sample, either way (midnight, or
        // flying west back into yesterday): today is reseeded from that date's
        // history bucket, so a revisited date keeps its cap balance.
        if usage.dayStamp != today { reseedToday(now: now) }
        // A sample spanning midnight is split at midnight in proportion to
        // time: charging it all to the later date moved usage across daily
        // caps and billing cycles. The server counts bytes, not dates, so
        // proportion is the honest split available here.
        var beforeMidnight = 0.0 // fraction of the interval before today's start
        var yesterday: String?
        if let last = lastUsageAt, seconds > 0 {
            let start = calendar.startOfDay(for: now)
            if last < start {
                beforeMidnight = min(1, start.timeIntervalSince(last) / seconds)
                yesterday = UsageTracker.stamp(for: start.addingTimeInterval(-1), calendar: calendar)
            }
        }
        for peer in wireGuardDevices.setup.serverPeers {
            guard let reading = readings[peer.address] else { continue }
            let key = Self.key(for: peer)
            let current = DeviceUsage(up: reading.totals.bytesUp, down: reading.totals.bytesDown)
            byKey[key] = current
            if let handshake = reading.lastHandshake {
                if handshake != deviceHandshakes[key] { deviceHandshakes[key] = handshake }
                markSeen(key, handshake)
            }
            // No baseline yet (a device that appeared without a seeding path):
            // this reading is the baseline, so nothing is invented. Baselines
            // are seeded when the server starts and whenever the device list
            // changes, which is what lets a new device's first bytes count.
            guard let before = lastUsageReadings[key] else { continue }
            let moved = DeviceUsage(up: UsageTracker.delta(new: current.up, old: before.up),
                                    down: UsageTracker.delta(new: current.down, old: before.down))
            if seconds > 0 {
                speeds[key] = (Double(moved.down) * 8 / seconds, Double(moved.up) * 8 / seconds)
            }
            // Bytes count however the wall clock moved: gating this on a
            // positive interval dropped deltas after a backward correction.
            guard moved.total > 0 else { continue }
            markSeen(key, now)
            // One delta, fed to the tracker and the history alike, so the two
            // records can't disagree about the same traffic.
            if beforeMidnight > 0, let yesterday {
                let early = DeviceUsage(up: UInt64(Double(moved.up) * beforeMidnight),
                                        down: UInt64(Double(moved.down) * beforeMidnight))
                let late = moved.saturatingSubtract(early)
                if early.total > 0 {
                    history.add(early, peer: peer.id.uuidString, name: peer.name, day: yesterday)
                    usage.addDelta(early, for: key, day: yesterday)
                }
                if late.total > 0 {
                    history.add(late, peer: peer.id.uuidString, name: peer.name, day: today)
                    usage.addDelta(late, for: key, day: today)
                }
            } else {
                history.add(moved, peer: peer.id.uuidString, name: peer.name, day: today)
                usage.addDelta(moved, for: key, day: today)
            }
            historyDirty = true
        }
        rememberHosts(readings: readings)
        // A live handshake renews the device's proxy binding from the address it
        // came from, and the proxy's own state rides the same sample.
        proxyBindings.renewFromHandshakes(peers: wireGuardPeers, readings: readings,
                                          readyAddress: wireGuardReady?.address, now: now)
        if wireGuard.proxy != proxyStats { proxyStats = wireGuard.proxy }
        lastUsageReadings = byKey
        lastUsageAt = now
        deviceSpeeds = speeds
        noticeApprovalArrivals(readings: readings)
        noticeGuestConsumption(readings: readings, now: now)
        updateSessionRecord(now: now)
        let uptime = ProcessInfo.processInfo.systemUptime
        if uptime - lastUsageSaveUptime > 10 {
            lastUsageSaveUptime = uptime
            flushUsage()
            saveSessionRecord()
        }
    }

    /// Baselines for devices that don't have one yet, read from the counters
    /// as they stand: called when the server starts and whenever the device
    /// list changes, before traffic can move uncounted. A device already
    /// baselined keeps its baseline, so a restart never re-baselines away the
    /// gap (the counters carry across runs, by key).
    private func seedUsageBaselines() {
        let readings = wireGuard.peerSnapshot()
        for peer in wireGuardDevices.setup.serverPeers {
            let key = Self.key(for: peer)
            guard lastUsageReadings[key] == nil, let reading = readings[peer.address] else { continue }
            lastUsageReadings[key] = DeviceUsage(up: reading.totals.bytesUp, down: reading.totals.bytesDown)
        }
    }

    /// A device waiting for approval announces itself by handshaking: it can pass no
    /// traffic, so the handshake is all it can do. Announced once per device, ever
    /// (the set is kept across launches), until it is approved, denied or removed.
    private func noticeApprovalArrivals(readings: [String: WireGuardServer.PeerReading]) {
        for peer in wireGuardPeers where peer.approval == .pending {
            guard readings[peer.address]?.lastHandshake != nil,
                  !approvalNotified.contains(peer.id.uuidString),
                  !approvalAlertAttempted.contains(peer.id.uuidString) else { continue }
            approvalAlertAttempted.insert(peer.id.uuidString)
            let id = peer.id, fingerprint = peer.keyFingerprint, name = peer.name
            // Marked notified only once the alert is actually scheduled: marking
            // first meant a denied permission lost the alert for good.
            notifier.requestAuthorization { [weak self] granted in
                guard let self, granted else { return }
                self.notifier.approvalRequested(id: id, fingerprint: fingerprint, name: name) { [weak self] scheduled in
                    guard let self, scheduled else { return }
                    self.approvalNotified.insert(id.uuidString)
                    UserDefaults.standard.set(Array(self.approvalNotified), forKey: "tether.approvalNotified")
                }
            }
        }
    }

    /// A guest pass is used the first time its device handshakes. Its key, which only
    /// ever lived in memory, is dropped; with approval mode on the guest then waits
    /// for approval like any new device.
    /// Consumes guest passes whose first handshake landed by the code's deadline.
    /// True when one was consumed; the caller evaluates once, so this never
    /// re-enters evaluateAccess. A handshake after the deadline doesn't consume:
    /// the pass lapses and is pruned, and its policy blocks it meanwhile.
    @discardableResult
    private func noticeGuestConsumption(readings: [String: WireGuardServer.PeerReading], now: Date) -> Bool {
        var changed = false
        for peer in wireGuardPeers where peer.guestPass != nil && peer.guestPass?.consumedAt == nil {
            guard let pass = peer.guestPass,
                  let handshake = readings[peer.address]?.lastHandshake,
                  handshake <= pass.qrExpiresAt else { continue }
            // Consumption and the approval wait save together or not at all.
            guard wireGuardDevices.consumeGuestPass(peer.id, at: handshake, approvalMode: approvalMode) else { continue }
            // The consumed pass's device may use the proxy from where it handshaked,
            // until its access ends. An unused pass never binds.
            if let from = ConfigPageHandler.address(readings[peer.address]?.endpoint) {
                proxyBindings.bind(from: from, peer: peer,
                                   until: min(pass.accessExpiresAt, now.addingTimeInterval(ProxyBindings.lasts)),
                                   proof: .guest, now: now)
            }
            guestKeys[peer.id] = nil
            guestKeyIDs = Set(guestKeys.keys)
            append("WireGuard: a guest pass was used")
            changed = true
        }
        if changed { publishSetup() }
        return changed
    }

    /// A connected device's config points where its handshake came from. Keeping that current
    /// is what lets `needsNewConfig` tell a stale config from a device that is just away.
    private func rememberHosts(readings: [String: WireGuardServer.PeerReading]) {
        guard running else { return }
        var byHost: [String: Set<String>] = [:]
        for peer in wireGuardPeers {
            guard let host = Interfaces.host(reachedFrom: readings[peer.address]?.endpoint, boundHost: boundHost),
                  peer.host != host else { continue }
            byHost[host, default: []].insert(peer.address)
        }
        for (host, addresses) in byHost {
            if wireGuardDevices.point(addresses, at: host) { publishSetup() }
        }
    }

    private func markSeen(_ key: String, _ date: Date) {
        if let current = deviceLastSeen[key], current >= date { return }
        deviceLastSeen[key] = date
    }

    /// The one place access is decided (see AccessControl): guest passes whose code
    /// lapsed are pruned and denied, guests whose time is up are removed, the billing
    /// cycle's alerts go out, and every device's block and policy are worked out and
    /// sent to the server. Runs on the sampler and the watcher, and after any change
    /// to a device or a setting it depends on. Blocks are derived from usage and
    /// dates, never stored, so a cap pause lifts by the day turning and a timed
    /// pause by its date passing, with nothing needing to run at that moment.
    private func evaluateAccess(now: Date) {
        checkVPN()
        // A guest pass used in time is consumed before anything is pruned, on
        // every path that evaluates: a claim evaluating first used to prune a
        // pass whose on-time handshake the sampler hadn't noticed yet.
        if wireGuard.running, noticeGuestConsumption(readings: wireGuard.peerSnapshot(), now: now) {
            wireGuardPeersChanged()
        }
        let pruned = wireGuardDevices.pruneLapsedGuestPasses(now: now)
        if !pruned.isEmpty {
            append("WireGuard: \(pruned.count) guest pass code(s) lapsed unused and were denied")
            for peer in pruned {
                guestKeys[peer.id] = nil
                unsavedRevocations.remove(peer.id)
            }
            guestKeyIDs = Set(guestKeys.keys)
            publishSetup()
        }
        var removedAny = false
        if !wireGuardDevices.setup.expiredPeers(now: now).isEmpty { recordUsage(now: now) }
        for peer in wireGuardDevices.setup.expiredPeers(now: now) {
            append("WireGuard: a guest expired, removing it")
            if wireGuardDevices.remove(peer.id) {
                usage.forget(Self.key(for: peer))
                guestKeys[peer.id] = nil
                unsavedRevocations.remove(peer.id)
                removedAny = true
            } else {
                // It stays in the list, blocked by its expiry in the policies
                // below, until a save removes it.
                append("WireGuard: removing the expired guest couldn't be saved; it stays blocked")
            }
        }
        guestKeyIDs = Set(guestKeys.keys)
        if removedAny || !pruned.isEmpty { wireGuardPeersChanged() }

        let cycleUsed = cycleUsageTotal(now: now)
        checkBillingAlerts(used: cycleUsed, now: now)
        let monthlyCapReached = monthlyCapBytes.map { $0 > 0 && cycleUsed >= $0 } ?? false

        var blocks: [WireGuardSetup.Peer.ID: AccessBlock] = [:]
        var policies: [WireGuardServer.PeerPolicy] = []
        for peer in serverSetup.serverPeers {
            var policy = WireGuardServer.PeerPolicy(address: peer.address)
            policy.downBps = peer.downLimitBps ?? 0
            policy.upBps = peer.upLimitBps ?? 0
            if peer.id == wireGuardReady?.id {
                // The ready device is held like a new device: with approval mode
                // on its code connects and waits to be claimed and approved, and
                // the monthly cap and VPN-only keep it out. It used to pass
                // traffic before either was asked.
                policy.noForward = approvalMode
                policy.blockedNow = monthlyCapReached || blockedWithoutVPN
            } else {
                let block = AccessControl.block(
                    approval: peer.approval, pausedUntil: peer.pausedUntil,
                    guestAccessExpiresAt: peer.guestPass?.consumedAt != nil ? peer.guestPass?.accessExpiresAt : nil,
                    capBytes: peer.capBytes,
                    usedToday: usageToday(for: peer).total,
                    monthlyCapReached: monthlyCapReached, now: now,
                    keptOutWithoutVPN: blockedWithoutVPN ? .some(vpnReading.onlyFamily) : nil,
                    expiresAt: peer.expiresAt)
                if let block { blocks[peer.id] = block }
                // Every restriction reaches the server at once, not only the one
                // the list shows: a timed pause used to hide a cap, an expiry or
                // the VPN wait until it ended.
                let enforcement = AccessControl.enforcement(
                    approval: peer.approval, pausedUntil: peer.pausedUntil,
                    expiresAt: peer.expiresAt, guestPass: peer.guestPass,
                    capBytes: peer.capBytes,
                    usedToday: usageToday(for: peer).total,
                    monthlyCapReached: monthlyCapReached, now: now,
                    keptOutWithoutVPN: blockedWithoutVPN,
                    revokedUnsaved: unsavedRevocations.contains(peer.id))
                policy.noForward = enforcement.noForward
                policy.blockedNow = enforcement.blockedNow
                policy.pausedUntil = enforcement.pausedUntil
                if block == .dailyCap {
                    let day = Self.dayKey(now)
                    if dailyCapNotified[peer.id.uuidString] != day {
                        dailyCapNotified[peer.id.uuidString] = day
                        UserDefaults.standard.set(dailyCapNotified, forKey: "tether.dailyCapNotified")
                        notifier.deviceCapped(peer.name)
                    }
                }
            }
            policies.append(policy)
        }
        if blocks != deviceBlocks { deviceBlocks = blocks }
        if policies == wireGuard.lastPolicies {
            lastPolicyRestartError = nil
        } else if !wireGuard.running {
            wireGuard.notePolicies(policies) // the next start installs these first
        } else if wireGuard.running {
            if let error = wireGuard.setPolicies(policies) {
                append("WireGuard policies: \(error)")
                // The server refused the policies and still enforces the old ones. Restart it
                // once per distinct error, so a repeating refusal doesn't loop.
                if error != lastPolicyRestartError {
                    lastPolicyRestartError = error
                    if running, let boundHost {
                        append("WireGuard refused the policies, restarting it")
                        startWireGuard(on: boundHost)
                    }
                }
            } else {
                lastPolicyRestartError = nil
            }
        }
        // The VPN went, or changed: what the devices have open was dialed on the old route,
        // so it ends now that the policies stopping new traffic are in (see checkVPN).
        if closeAllAfterPolicies {
            closeAllAfterPolicies = false
            for peer in serverSetup.serverPeers {
                wireGuard.closePeer(address: peer.address)
            }
        }
        // The proxy follows the same evaluation: bindings pruned to the devices as
        // they are, sent after the policies they are checked against.
        syncProxy(now: now)
    }

    /// Sends the proxy setting and the live bindings to the server. Pruning first
    /// means a removed, replaced or lapsed device's binding never goes out; the Go
    /// side checks key and policy again regardless, and closes the flows of a
    /// binding that went away.
    private func syncProxy(now: Date) {
        proxyBindings.prune(peers: wireGuardPeers, now: now)
        if let error = wireGuard.setProxy(on: proxyOn, clients: proxyBindings.clients(now: now)) {
            append("proxy: \(error)")
        }
    }

    /// Ferry usage over the current billing cycle, all devices together: the
    /// dated buckets inside the cycle, and nothing else. Undated usage (the
    /// migration's legacy, pruned days) belongs to no cycle: counting it into
    /// whichever cycle started before the records did charged a lifetime of
    /// usage to one month and tripped the cap on upgrade day.
    func cycleUsageTotal(now: Date) -> UInt64 {
        let range = BillingCycle.range(billingDay: billingDay, containing: now)
        let startDay = UsageTracker.stamp(for: range.start, calendar: UsageTracker.calendar)
        let endDay = UsageTracker.stamp(for: range.end, calendar: UsageTracker.calendar)
        return history.total(fromDay: startDay, toDayExclusive: endDay).total
    }

    /// Every device's usage today, departed devices included: the history
    /// bucket, so removing a guest doesn't shrink the day's total.
    var usageTodayTotal: DeviceUsage {
        history.total(onDay: UsageTracker.stamp(for: Date(), calendar: UsageTracker.calendar))
    }

    /// The current billing cycle, for the screens.
    func cycleRange(now: Date = Date()) -> (start: Date, end: Date) {
        BillingCycle.range(billingDay: billingDay, containing: now)
    }

    /// The 80% and 100% cap alerts, once per cycle each, only the highest newly
    /// crossed (see BillingCycle.crossedThreshold). The sent set is kept across
    /// launches, keyed by the cycle it belongs to.
    private func checkBillingAlerts(used: UInt64, now: Date) {
        guard let cap = monthlyCapBytes, cap > 0 else { return }
        let key = BillingCycle.key(forCycleStart: BillingCycle.start(billingDay: billingDay, containing: now))
        if key != billingAlertCycle {
            billingAlertCycle = key
            billingAlertsSent = []
            UserDefaults.standard.set(key, forKey: "tether.billingAlertCycle")
            UserDefaults.standard.set([Int](), forKey: "tether.billingAlertsSent")
        }
        guard let percent = BillingCycle.crossedThreshold(used: used, cap: cap, alreadySent: billingAlertsSent) else { return }
        billingAlertsSent.formUnion(percent >= 100 ? [80, 100] : [percent])
        UserDefaults.standard.set(Array(billingAlertsSent), forKey: "tether.billingAlertsSent")
        notifier.billingAlert(percent: percent, used: used, cap: cap)
    }

    /// A device that is waiting, paused or capped handshakes but passes no
    /// traffic: it isn't announced or counted as using Ferry. Approval has its
    /// own alert, and approving announces the join then.
    private func usingFerry(_ peer: WireGuardSetup.Peer) -> Bool {
        deviceBlocks[peer.id] == nil && !unsavedRevocations.contains(peer.id)
    }

    /// How many connected devices are actually passing traffic, for the widget,
    /// watch and Live Activity counts.
    private var usingFerryCount: Int {
        wireGuardPeers.filter { wireGuardConnected.contains($0.address) && usingFerry($0) }.count
    }

    private func notifyConnectionChanges(from old: Set<String>, to new: Set<String>) {
        for address in new.subtracting(old) {
            guard let peer = wireGuardPeers.first(where: { $0.address == address }), usingFerry(peer) else { continue }
            announce("\(peer.name) connected")
            if notifyJoins { notifier.deviceJoined(peer.name) }
        }
        for address in old.subtracting(new) {
            guard let peer = wireGuardPeers.first(where: { $0.address == address }), usingFerry(peer) else { continue }
            announce("\(peer.name) disconnected")
            if notifyLeaves { notifier.deviceLeft(peer.name) }
        }
    }

    /// VoiceOver hears the state changes the screen shows silently. Heard only
    /// while VoiceOver runs; the notifications above are the person's own choice.
    private func announce(_ text: String) {
        UIAccessibility.post(notification: .announcement, argument: text)
    }

    /// The battery guard: warn once on the way down, stop sharing at the chosen level
    /// while on battery, and stay stopped until the battery recovers or the person
    /// resumes. Runs on the sampler (on screen) and the watcher (background).
    ///
    /// Precedence with the other stops: the battery guard (including When unplugged, share
    /// only while charging) stops sharing itself and holds it stopped; plugging in is the
    /// recovery, and sharing starts again on its own. The idle timeout only lets the
    /// keep-alive sound end, which never restarts anything. A manual stop holds over both:
    /// recovering from the battery never clears it. Only share through a VPN doesn't stop
    /// sharing at all; it keeps the devices out while sharing runs.
    private func checkBattery() {
        updateBatteryMonitoring()
        let threshold = batteryThresholdPercent
        guard threshold > 0 else { batteryWarned = false; return }
        let device = UIDevice.current
        let level = device.batteryLevel
        let charging = device.batteryState == .charging || device.batteryState == .full
        if batteryBlocked || batteryOverride {
            if batteryRecovered() {
                let wasBlocked = batteryBlocked
                batteryBlocked = false
                batteryOverride = false
                batteryWarned = false
                append("battery recovered, the guard steps aside")
                if wasBlocked { syncWithHotspot() }
            }
            return
        }
        if BatteryGuard.shouldWarn(level: level, isCharging: charging, thresholdPercent: threshold) {
            if !batteryWarned {
                batteryWarned = true
                notifier.batteryWarning(percent: Int((level * 100).rounded()), threshold: threshold)
            }
        } else if level * 100 > Float(threshold) + 10 {
            batteryWarned = false
        }
        guard running, BatteryGuard.shouldStop(level: level, isCharging: charging, thresholdPercent: threshold) else { return }
        batteryBlocked = true
        wireGuard.stop()
        // The final counters, absorbed by the stop, before the session closes.
        recordUsage(now: Date())
        flushUsage()
        running = false
        boundHost = nil
        wireGuardConnected = []
        downSpeed = 0
        upSpeed = 0
        // The sound keeps playing while the hotspot is on, or iOS suspends Ferry
        // and plugging in is never noticed (see syncWithHotspot).
        keepAliveWhileSharing(hotspot: hotspotKeeper.address() != nil)
        let unplugged = threshold == BatteryGuard.unplugged
        append(unplugged ? "unplugged, sharing stopped until plugged in again"
                         : "battery at \(Int((level * 100).rounded()))%, the battery guard stopped sharing")
        if !closeSession(reason: "battery", now: Date()), notifyStopped {
            notifier.sharingStopped(reason: unplugged
                ? "Unplugged, so sharing stopped. Plug in, or resume in Ferry."
                : "Battery fell to \(Int((level * 100).rounded()))%. Plug in, or resume in Ferry.")
        }
        publishExternalState()
    }

    /// The battery is past the guard's stop level again: charging, or clear water above it.
    private func batteryRecovered() -> Bool {
        let device = UIDevice.current
        return BatteryGuard.recovered(level: device.batteryLevel,
                                      isCharging: device.batteryState == .charging || device.batteryState == .full,
                                      thresholdPercent: batteryThresholdPercent)
    }

    /// The Resume button on the battery section: sharing starts again now, and the guard
    /// stays out of the way until the battery recovers properly.
    func resumeAfterBatteryGuard() {
        batteryBlocked = false
        batteryOverride = true
        syncWithHotspot()
    }

    // MARK: - DNS, VPN-only sharing, link quality

    /// Who Ferry asks for the devices' lookups, from the setting as typed.
    var dnsUpstream: DNSChoice.Upstream {
        DNSChoice.upstream(choice: dnsChoice, other: dnsOther, controlD: dnsControlD)
    }

    /// A DNS setting changed: the server hears at once, so the next lookup uses it. The
    /// carrier card measures against the DNS server, so a series against the old one ends.
    private func dnsChanged() {
        wireGuard.setDNS(dnsUpstream)
        carrierNoAddress = nil
        wireGuard.stopCarrier()
    }

    private func onlyThroughVPNChanged() {
        if onlyThroughVPN {
            startPathMonitor()
            checkVPN(force: true)
            // What the devices have open was dialed before the setting: it ends, and what
            // they open next goes through the VPN or not at all.
            if vpnReading.vpn != nil { closeAllAfterPolicies = true }
        } else {
            pathMonitor?.cancel()
            pathMonitor = nil
            vpnReading = Interfaces.Reading(vpn: nil, onlyFamily: nil)
        }
        evaluateAccess(now: Date())
    }

    /// A VPN coming or going changes the path. The routes settle a moment after the path
    /// does, so the reading is taken again shortly after.
    private func startPathMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.onlyThroughVPN else { return }
                self.checkVPN(force: true)
                self.evaluateAccess(now: Date())
                try? await Task.sleep(for: .seconds(2))
                guard self.onlyThroughVPN else { return }
                self.checkVPN(force: true)
                self.evaluateAccess(now: Date())
            }
        }
        monitor.start(queue: .main)
        pathMonitor = monitor
    }

    /// Reads where the internet leaves this iPhone (see Interfaces.reading) while Only
    /// share through a VPN is on, at most every couple of seconds unless forced: the
    /// sampler and watcher call evaluateAccess far oftener than routes change, and the
    /// path monitor forces a reading the moment they do. A tunnel that went or changed
    /// ends what the devices have open once the new policies are in, so nothing dialed on
    /// the old route carries on outside the VPN.
    private func checkVPN(force: Bool = false) {
        guard onlyThroughVPN else { return }
        let now = Date()
        guard force || now.timeIntervalSince(lastVPNCheck) >= 2 else { return }
        lastVPNCheck = now
        let reading = Interfaces.reading(nat64: { wireGuard.nat64Prefix() }, noIPv6Route: noIPv6Route)
        guard reading != vpnReading else { return }
        let was = vpnReading.vpn
        vpnReading = reading
        if was != nil {
            closeAllAfterPolicies = true
            append(reading.vpn == nil
                ? "the VPN went, devices are kept out until one is on"
                : "the VPN changed, the devices' connections restart through it")
        } else if reading.vpn != nil {
            append("a VPN is carrying the internet, devices can share again")
        }
    }

    /// A device's link to this iPhone as last measured, nil before a series.
    func linkQuality(for peer: WireGuardSetup.Peer) -> LinkQuality? {
        wireGuard.links[peer.address]
    }

    /// Measures a device's link: 20 pings through its tunnel, about 5 seconds (see
    /// LinkQuality). The device screen asks when it shows and on Measure again; a device
    /// that isn't connected or is kept out isn't measured, and the screen says why.
    func measureLink(for peer: WireGuardSetup.Peer) {
        guard wireGuardConnected.contains(peer.address), deviceBlocks[peer.id] == nil else { return }
        wireGuard.probe(peer.address)
    }

    /// This iPhone's link to the internet as last measured, with what the session knew as
    /// the series started (see CarrierQuality).
    var carrierQuality: CarrierQuality {
        if let carrierNoAddress { return carrierNoAddress }
        var quality = wireGuard.carrier
        if let knew = carrierKnew[quality.series] {
            quality.network = knew.network
            quality.ipv6Only = knew.ipv6Only
            quality.throughVPN = knew.throughVPN
        }
        if quality.measuring, let knew = carrierKnew[quality.running] {
            quality.measuringTarget = knew.target
        }
        return quality
    }

    /// Measures the carrier link: 20 pings from this iPhone to the DNS server the devices
    /// use, about 12 seconds. The main screen asks when it shows while sharing and on
    /// Measure again, and ends the series when it goes away.
    func measureCarrier() {
        guard sharing, wireGuard.running else { return }
        let target = CarrierQuality.target(for: dnsUpstream)
        let knew = CarrierQuality(target: target, network: CarrierQuality.network(radio: SystemRadio.current()),
                                  ipv6Only: onIPv6OnlyCarrier || boundHost?.contains(":") == true,
                                  throughVPN: target.flatMap { Interfaces.vpn(toward: $0) } != nil,
                                  noAddress: target == nil)
        guard let target else {
            carrierNoAddress = knew
            return
        }
        carrierNoAddress = nil
        let series = wireGuard.probeCarrier(target)
        // A request while one runs gets the running one's number: that one keeps what it
        // started with.
        if series > 0, carrierKnew[series] == nil { carrierKnew[series] = knew }
    }

    /// The main screen went away: the carrier series ends with it.
    func carrierCardHidden() {
        wireGuard.stopCarrier()
    }

    /// Battery levels only read while sharing or while the guard is on. Monitoring once
    /// enabled is left on: it's the Diagnostics screen's battery row too.
    private func updateBatteryMonitoring() {
        if (running || batteryThresholdPercent > 0), !UIDevice.current.isBatteryMonitoringEnabled {
            UIDevice.current.isBatteryMonitoringEnabled = true
        }
    }

    /// The Live Activity and the widget snapshot follow the model from here, so every
    /// caller (sampler, watcher, sync) publishes the same way.
    private func publishExternalState() {
        let waiting = wireGuardPeers.filter { $0.approval == .pending }.count
        sharingActivity.update(sharing: sharing, connectedDevices: usingFerryCount,
                               downSpeed: downSpeed, upSpeed: upSpeed,
                               usageToday: usageTodayTotal.total, waitingCount: waiting)
        watchBridge.publish(sharing: sharing, connectedDevices: usingFerryCount,
                            downSpeed: downSpeed, upSpeed: upSpeed,
                            usageToday: usageTodayTotal.total, waitingCount: waiting)
    }

    /// A device that connected with the QR code is listed, and the code changes for the next one.
    /// Not saved means not claimed: the next check tries again.
    private func claimReady(connected: Set<String>, handshakeBy: Date? = nil) {
        guard let ready = wireGuardReady, connected.contains(ready.address) else { return }
        // The window ended: only a first handshake from before it ended claims the code. One
        // after it is a code used late, and the ready device leaves the server unclaimed (#161).
        if let handshakeBy {
            guard let handshake = wireGuard.peerSnapshot()[ready.address]?.lastHandshake,
                  handshake <= handshakeBy else { return }
        }
        let endpoint = wireGuard.peerSnapshot()[ready.address]?.endpoint
        let host = Interfaces.host(reachedFrom: endpoint, boundHost: boundHost) ?? deviceHost ?? Hotspot.host
        guard wireGuardDevices.claimReady(address: ready.address,
                                          approval: approvalMode ? .pending : .approved, host: host) else { return }
        // The claim's handshake proves the hotspot address, so the proxy can serve
        // the device from there. Approval mode still holds it through its policy.
        if let peer = wireGuardDevices.setup.peers.first(where: { $0.address == ready.address }),
           let from = ConfigPageHandler.address(endpoint) {
            proxyBindings.bind(from: from, peer: peer, until: Date().addingTimeInterval(ProxyBindings.lasts),
                               proof: .claim, now: Date())
        }
        append("WireGuard: a new device connected with the QR code")
        wireGuardPeersChanged()
        evaluateAccess(now: Date())
    }

    /// The watcher's check in the background, where the sampler doesn't run, so a device that
    /// connects then is listed too and the next one gets a new code. The usage, guest, cap
    /// and battery rules run here too, at the watcher's slower cadence: a cap or a guest
    /// expiry shouldn't wait for the screen to come back.
    private func claimReadyInBackground() {
        followAddWindow()
        guard running else { return }
        let snap = wireGuard.snapshot() // refreshes connectedAddresses
        // Speeds keep moving in the background too, from the same counters: the
        // widget and Live Activity used to freeze at the last foreground sample.
        let sampledAt = Date()
        if let last = lastSample {
            let seconds = sampledAt.timeIntervalSince(last.at)
            if seconds > 0 {
                upSpeed = Self.bps(snap.bytesUp, last.up, seconds)
                downSpeed = Self.bps(snap.bytesDown, last.down, seconds)
            }
        }
        lastSample = (snap.bytesUp, snap.bytesDown, sampledAt)
        let wasConnected = wireGuardConnected
        wireGuardConnected = wireGuard.connectedAddresses
        claimReady(connected: wireGuard.connectedAddresses)
        if wireGuardConnected != wasConnected { notifyConnectionChanges(from: wasConnected, to: wireGuardConnected) }
        let now = Date()
        recordUsage(now: now)
        evaluateAccess(now: now)
        checkBattery()
        flushUsage()
        lastUsageSaveUptime = ProcessInfo.processInfo.systemUptime
        publishExternalState()
    }

    /// The server's counters never go backwards. The guard is only a safety net.
    private static func bps(_ new: UInt64, _ old: UInt64, _ seconds: TimeInterval) -> Double {
        new >= old ? Double(new - old) * 8 / seconds : 0
    }

    // MARK: - One-time guest passes

    /// How many unused guest passes there can be at once: each holds a tunnel
    /// address, and addresses are finite.
    static let maxUnusedGuestPasses = 5

    /// Makes a one-time guest pass: its code works for 10 minutes, for one device,
    /// whose access then lasts 4 hours. The returned device carries its private key;
    /// Model keeps it in memory only (`guestKeys`), and the saved device has none.
    func createGuestPass(now: Date = Date()) -> WireGuardSetup.Peer? {
        guard wireGuardDevices.setup.unusedGuestPassCount < Self.maxUnusedGuestPasses else { return nil }
        guard let peer = wireGuardDevices.addGuestPass(qrExpiresAt: now.addingTimeInterval(10 * 60),
                                                       accessExpiresAt: now.addingTimeInterval(4 * 3600),
                                                       approval: approvalMode ? .pending : .approved) else {
            append("WireGuard: a guest pass couldn't be made or saved")
            return nil
        }
        guestKeys[peer.id] = peer.privateKey
        guestKeyIDs = Set(guestKeys.keys)
        wireGuardPeersChanged()
        evaluateAccess(now: now) // its policy is in before its code is shown
        return peer
    }

    /// The config a guest pass's QR code shows, while its key is still in memory.
    func guestConfig(for peer: WireGuardSetup.Peer) -> String? {
        // Only a live, unused pass inside its code's deadline has a config to
        // show: a revoked, used or lapsed code left on screen is a credential
        // that no longer works, or worse, one that still does.
        guard let live = wireGuardPeers.first(where: { $0.id == peer.id }),
              let pass = live.guestPass, pass.consumedAt == nil, Date() <= pass.qrExpiresAt,
              !unsavedRevocations.contains(peer.id),
              let key = guestKeys[peer.id], let host = deviceHost else { return nil }
        var withKey = live
        withKey.privateKey = key
        return wireGuardDevices.setup.clientConfig(for: withKey, host: host)
    }

    /// A guest pass's key is still in memory, so its code can be shown once there is a hotspot
    /// address to point it at.
    func guestKeyInMemory(_ peer: WireGuardSetup.Peer) -> Bool { guestKeys[peer.id] != nil }

    /// Forgets a guest pass's key: its code can never be shown again. The pass
    /// itself stays until it is used or its code lapses.
    func discardGuestKey(_ id: WireGuardSetup.Peer.ID) {
        guestKeys[id] = nil
        guestKeyIDs = Set(guestKeys.keys)
    }

    /// A fresh pass in place of this one (after a screenshot, say): the old device
    /// is removed and its key forgotten, a new one is made.
    func regenerateGuestPass(_ peer: WireGuardSetup.Peer) -> WireGuardSetup.Peer? {
        // The old key is denied for good, in the same save as its removal: a
        // screenshot of the old code must not keep working. No replacement is
        // made until that is saved.
        guard revokeGuestPass(peer) else { return nil }
        return createGuestPass()
    }

    /// Takes a guest pass back before it is used: its key is denied for good, so
    /// a copy of the code can't come back through a restore either. True when
    /// that was saved; otherwise the pass stays listed and blocked.
    @discardableResult
    func revokeGuestPass(_ peer: WireGuardSetup.Peer) -> Bool {
        pageHandler.forget()
        if wireGuardDevices.denyAndRemove(peer.id) {
            forgetRemoved(peer)
            wireGuardPeersChanged()
            evaluateAccess(now: Date())
            publishExternalState()
            return true
        }
        append("WireGuard: the revocation couldn't be saved; the pass stays blocked")
        unsavedRevocations.insert(peer.id)
        wireGuard.closePeer(address: peer.address)
        wireGuardPeersChanged()
        evaluateAccess(now: Date())
        publishExternalState()
        return false
    }

    // MARK: - Backup and restore

    /// The settings as a backup carries them.
    func backupSettings(includesKeys: Bool = true) -> FerryBackup.SettingsEntry {
        FerryBackup.SettingsEntry(idleTimeoutMinutes: idleTimeoutMinutes,
                                  batteryThresholdPercent: batteryThresholdPercent,
                                  notifyJoins: notifyJoins, notifyLeaves: notifyLeaves,
                                  notifyStopped: notifyStopped, approvalMode: approvalMode,
                                  billingDay: billingDay, monthlyCapBytes: monthlyCapBytes,
                                  dnsChoice: dnsChoice.rawValue, dnsOther: dnsOther,
                                  // The Control D profile is a personal resolver ID: only the
                                  // encrypted backup carries it, never the plain export.
                                  dnsControlD: includesKeys ? dnsControlD : nil,
                                  onlyThroughVPN: onlyThroughVPN,
                                  localNetworksAllowed: localNetworksAllowed,
                                  proxyOn: proxyOn)
    }

    private func applyBackupSettings(_ settings: FerryBackup.SettingsEntry) {
        applyingBackupSettings = true
        defer { applyingBackupSettings = false }
        idleTimeoutMinutes = settings.idleTimeoutMinutes
        batteryThresholdPercent = settings.batteryThresholdPercent
        notifyJoins = settings.notifyJoins
        notifyLeaves = settings.notifyLeaves
        notifyStopped = settings.notifyStopped
        approvalMode = settings.approvalMode
        billingDay = settings.billingDay
        monthlyCapBytes = settings.monthlyCapBytes
        // Nil in a backup from before these settings: restoring one leaves them as they are.
        if let choice = settings.dnsChoice, let parsed = DNSChoice(rawValue: choice) { dnsChoice = parsed }
        if let other = settings.dnsOther { dnsOther = other }
        if let profile = settings.dnsControlD { dnsControlD = profile }
        if let only = settings.onlyThroughVPN { onlyThroughVPN = only }
        if let allowed = settings.localNetworksAllowed { localNetworksAllowed = allowed }
        if let proxy = settings.proxyOn { proxyOn = proxy }
    }

    /// A backup of the current setup and settings. `includesKeys` is the full
    /// backup (server key and device keys); without it, the export is settings and
    /// device names only, and restoring it can only restore settings.
    /// Whether a backup with keys can be made: the saved setup must have been
    /// read. Exporting the fallback setup a failed load left behind would
    /// make a valid-looking backup of unrelated keys.
    var canExportKeys: Bool { wireGuardDevices.loaded }

    func makeBackup(includesKeys: Bool) -> FerryBackup {
        FerryBackup.make(from: wireGuardDevices.setup, settings: backupSettings(includesKeys: includesKeys),
                         includesKeys: includesKeys,
                         appVersion: (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "1.2.0",
                         now: Date())
    }

    /// Open a backup another app handed Ferry (Files, Mail, AirDrop) into the
    /// Restore sheet. The read can wait for a file provider, so it runs off the
    /// main actor; of two files opened in a row, the second is the one shown.
    /// A link isn't a backup and is ignored.
    func openBackup(_ url: URL) {
        openedBackups += 1
        let mine = openedBackups
        Task { @MainActor in
            let file = await Task.detached { RestoreFile.opened(url, inbox: RestoreFile.inbox) }.value
            if mine == openedBackups, let file { openedBackup = file }
        }
    }

    private var openedBackups = 0

    /// What restoring `backup` cuts off here, for the preview. Read from the
    /// current setup each time, so the sheet can ask again before applying.
    func cutOff(by backup: FerryBackup) -> [FerryBackup.CutOff] {
        backup.cutOff(from: wireGuardDevices.setup)
    }

    /// The settings restoring `backup` changes here, for the preview.
    func settingsChanges(in backup: FerryBackup) -> [FerryBackup.SettingsChange] {
        backup.settingsChanges(from: backupSettings(includesKeys: true))
    }

    /// Names in `backup` a restore drops (denied or expired), for the preview.
    func droppedDevices(in backup: FerryBackup) -> [String] {
        backup.droppedDevices(currentDeniedKeys: wireGuardDevices.setup.deniedKeys, now: Date())
    }

    /// Restores a validated backup: settings always; the setup too when the backup
    /// carries keys. The server stops, the setup is replaced, and the server starts
    /// again, so nothing runs on a half-restored setup. Throws BackupError.
    /// `encrypted` is how the file arrived; only the encrypted envelope may
    /// replace keys (see FerryBackup.validated).
    func restoreBackup(_ backup: FerryBackup, encrypted: Bool) throws {
        let validated = try backup.validated(encrypted: encrypted)
        recordUsage(now: Date()) // final counters of the setup being replaced
        flushUsage()
        if validated.serverPrivateKey != nil {
            var setup = try validated.makeSetup(currentDeniedKeys: wireGuardDevices.setup.deniedKeys, now: Date())
            // Where a device's config points now is newer than where the backup says it did.
            let currentHosts = Dictionary(wireGuardDevices.setup.peers.compactMap { peer in
                peer.host.map { (peer.publicKey, $0) }
            }, uniquingKeysWith: { first, _ in first })
            for i in setup.peers.indices {
                if let host = currentHosts[setup.peers[i].publicKey] { setup.peers[i].host = host }
            }
            let wasRunning = wireGuard.running
            if wasRunning { wireGuard.stop() }
            guard wireGuardDevices.replaceSetup(setup) else {
                if wasRunning, let boundHost { startWireGuard(on: boundHost) }
                throw RestoreSaveFailed()
            }
            guestKeys = [:]
            guestKeyIDs = []
            unsavedRevocations = []
            proxyBindings.clear() // restored devices prove their addresses afresh
            pageHandler.forget()
            ReadyCode.forget()
            publishSetup()
            // Baselines for the restored devices from their carried counters
            // (by key), so the next sample counts only new traffic.
            lastUsageReadings = lastUsageReadings.filter { key, _ in
                setup.peers.contains { Self.key(for: $0) == key }
            }
            if wasRunning, let boundHost {
                startWireGuard(on: boundHost)
                seedUsageBaselines()
                if !wireGuard.running {
                    // The restore committed but sharing didn't come back: say
                    // so instead of announcing success. Settings still apply.
                    applyBackupSettings(validated.settings)
                    evaluateAccess(now: Date())
                    throw RestoreRestartFailed(problem: wireGuardProblem)
                }
            } else {
                seedUsageBaselines()
            }
        }
        applyBackupSettings(validated.settings)
        evaluateAccess(now: Date())
        append("backup restored")
    }

    private func observeScene() {
        let center = NotificationCenter.default
        func observe(_ name: Notification.Name, _ action: @escaping @MainActor (Model) -> Void) {
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { if let self { action(self) } }
            }
        }
        observe(UIApplication.didBecomeActiveNotification) { model in
            model.sceneActive = true
            // Opening Ferry starts the wait again, so there's time to turn on Personal Hotspot in Settings.
            // A transient interruption returning within seconds is not an opening:
            // it doesn't undo a Stop made just before it.
            let transient = model.resignedAt.map { Date().timeIntervalSince($0) < 10 } ?? false
            model.resignedAt = nil
            if transient, model.manualStop {
                model.syncWithHotspot()
            } else {
                model.wake()
            }
            model.startSampler() // samples at once, then every second again
            // A change in Settings means leaving Ferry, so coming back reads it afresh.
            model.localNetworkIntro.check()
            model.followAddWindow()
        }
        observe(UIApplication.willResignActiveNotification) { model in
            model.sceneActive = false
            model.resignedAt = Date()
            // The 10 minutes run from leaving the screen with Add a device open (see AddWindow).
            model.addWindow.leftScreen(now: Date())
            model.followAddWindow()
            model.forgetNeighbors()
            model.localNetwork.stop()
            model.sampler?.cancel()
            model.lastSample = nil // or the first speed back on screen averages the whole time away
            model.downSpeed = 0 // the background round measures afresh; no frozen speed meanwhile
            model.upSpeed = 0
            model.flushUsage()
            model.saveSessionRecord()
        }
        observe(UIApplication.didReceiveMemoryWarningNotification) { $0.wireGuard.freeMemory() }
        observe(UIApplication.protectedDataDidBecomeAvailableNotification) { model in
            // The first unlock: a history (or setup) that couldn't be read at
            // launch is picked up now, before anything saves over it.
            model.retryHistoryLoad()
            if !model.wireGuardDevices.loaded, !model.wireGuardDevices.needsReset {
                model.wireGuardDevices.load()
                model.publishSetup()
                model.migrateHistoryIfNeeded()
            }
        }
    }

    /// Internal log, read in Console.app. Nothing in the app shows it. Device names come out
    /// first, then keys and addresses are shortened (see LogRedaction), so a log pasted into a
    /// bug report doesn't name the devices or where they went.
    private func append(_ s: String) {
        var line = s
        let names = (wireGuardPeers.map(\.name) + [wireGuardReady?.name].compactMap { $0 })
            .filter { !$0.isEmpty }.sorted { $0.count > $1.count }
        for name in names { line = line.replacingOccurrences(of: name, with: "[device]") }
        Self.logger.info("\(LogRedaction.redact(line), privacy: .public)")
    }
}

/// Restoring a backup failed at the last step: the new setup couldn't be saved.
/// Nothing was changed.
struct RestoreSaveFailed: Error, CustomStringConvertible {
    var description: String { "The restored setup couldn't be saved, so nothing was changed." }
}

/// The restore was saved, but sharing didn't restart on the restored setup.
struct RestoreRestartFailed: Error, CustomStringConvertible {
    var problem: String?
    var description: String {
        "The backup was restored, but sharing couldn't restart.\(problem.map { " \($0)" } ?? "") Ferry will keep trying while the hotspot is on."
    }
}

