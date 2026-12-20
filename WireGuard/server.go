// Package main is Ferry's WireGuard server, built as a C archive and linked into the app.
//
// wireguard-go decrypts what the devices send, a gVisor userspace TCP/IP stack ends their TCP
// connections and UDP flows, and each one is made again with the iPhone's own sockets. So to the
// carrier it is all iPhone traffic, and nothing needs root or a
// network extension. exports.go is the C API the Swift side calls.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// MTU matches the MTU line in the client config Swift writes. The hotspot's Wi-Fi and USB carry
// 1500 bytes, and WireGuard adds 80 at most (IPv6, UDP, its own header), which leaves 1420.
// Devices set up when this was 1280 keep 1280 in their config. Their TCP still works, since each
// SYN asks for segments that fit the device's own MTU.
const MTU = 1420

// queueLen is how many packets wait between the stack and wireguard-go, both ways. Past it a
// packet is dropped, like on a real network card.
const queueLen = 1024

const (
	dialTimeout = 10 * time.Second
	udpIdle     = 60 * time.Second
	// dnsIdle is for a cone that has only sent DNS lookups. A lookup takes a new port every time,
	// so with a minute each, browsing would keep hundreds of sockets open.
	dnsIdle = 10 * time.Second
	// The caps below are per device, a router and the devices behind it counting as one, so one
	// busy or misbehaving device can't use up what the others need. The budget is SetMemoryLimit's
	// 192 MB, which a few devices at their caps together must stay inside.
	//
	// maxCones caps a device's UDP sockets, about 70 KB each with their buffers, so 18 MB at the
	// cap. A lookup takes a port for dnsIdle, so a busy browser keeps a few dozen. Past it a new
	// port of that device's gets nothing, and the other devices keep theirs, DNS included.
	maxCones = 256
	// maxDials caps a device's TCP connections still being dialed, each up to dialTimeout. A page
	// load asks for a hundred or so at once, and they're done within a round trip. A port scan
	// against hosts that drop SYNs fills it, and its device's next ones are refused.
	maxDials = 256
	// maxConns caps a device's TCP connections, open or being dialed. An idle one measured under
	// 80 KB: copy buffers, three goroutines and gVisor's endpoint. So under 40 MB at the cap. One
	// whose device stopped taking data while the far end keeps sending holds its send buffer on
	// top: about 100 KB when it stalled cold, about 50 MB more at the cap. One that ran fast first
	// keeps the buffer it grew, which can reach the 2 MB send maximum (750 KB measured), since
	// gVisor doesn't shrink it. A browser stays well below it, a torrent client with a thousand
	// peers reaches it and is refused more.
	maxConns = 512
	// maxInFlight caps the TCP connections being dialed for all devices together, like gVisor's
	// own cap it replaces, see handleTCP.
	maxInFlight = 4096
	// timeWaitTimeout is how long the device's side of a connection the far end closed first stays
	// in TIME_WAIT, where gVisor drops a new connection from the same device port. gVisor's 60 s is
	// for the internet. This side is the tunnel, with a round trip of milliseconds, and it ends
	// before the device sends its SYN again after a second.
	timeWaitTimeout = 500 * time.Millisecond
	// drainGrace is the longest a failed connection's other side keeps what's already on its way
	// to it before it's reset too, the way a direct connection would have delivered it. The far
	// end's side ends sooner, once the kernel says its queue is empty, see sendQueue. gVisor
	// doesn't say that for the device's side, which waits all of it. Its buffer is at most 2 MB,
	// about a second at hotspot speeds.
	drainGrace = 2 * time.Second
	// handshakeEvery is how often the devices' last handshakes are read back from wireguard-go.
	// They come every 2 minutes, so more often only wakes the iPhone.
	handshakeEvery = 10 * time.Second
	// onlineWithin is how recent a device's last handshake must be for it to count as online.
	// WireGuard makes a new one every 2 minutes while packets flow, and the client config's
	// PersistentKeepalive keeps them flowing on an idle tunnel.
	onlineWithin = 3 * time.Minute
	// sessionOver is how long without a handshake the server watched before it closes a device's
	// connections: WireGuard's sessions last 3 minutes, plus room for a late rekey.
	sessionOver = onlineWithin + 30*time.Second
	// localEvery is how often the iPhone's own addresses are read again, see refreshLocal. So a VPN
	// that comes up, or a new cellular address, is out of the devices' reach within it.
	localEvery = 5 * time.Second
)

func init() {
	// iOS ends a background app that grows too big. The GC works harder near this instead.
	debug.SetMemoryLimit(192 << 20)
}

// Peer is one device: its public key and its address inside the tunnel.
type Peer struct {
	PublicKey [32]byte
	Address   netip.Addr
}

// PeerPolicy is one device's forwarding policy, set from Swift (see SetPolicies). The rules live
// here, next to the counters, because only the forwarders can enforce them without racing the
// traffic: a Swift-side check would always be a step behind the packets.
type PeerPolicy struct {
	Address netip.Addr
	// NoForward: the device may handshake but passes no traffic (it is waiting for approval). It
	// is configured with no allowed IPs, so wireguard-go drops its data packets at the source
	// check. Its handshakes still show in the stats, which is how Swift notices it arrived.
	NoForward bool
	// Blocked: the device is configured normally, but the forwarders refuse its new connections
	// and drop its UDP (a daily cap, the monthly cap, a guest pass that ended). Becoming blocked
	// also closes its open connections, see SetPolicies.
	Blocked bool
	// PausedUntil is a Unix time until which the device is paused, 0 for no timed pause. The
	// forwarders check it per new connection, so a pause ends by time passing, with nothing
	// needing to run to end it.
	PausedUntil int64
	// Speed limits in bytes per second, 0 for no limit. Down is towards the device, up from it.
	DownBps uint64
	UpBps   uint64
}

// policy is a PeerPolicy with its rate limiters, see peerLimiters.
type policy struct {
	PeerPolicy
	lim *peerLimiters
}

// peerLimiters is one device's speed limiters, kept across SetPolicies calls and consulted
// per chunk or packet, so a limit set, changed or lifted reaches the connections already
// open, and an unrelated policy update can't split a device onto two buckets. A limiter
// whose rate changes is mutated, not replaced: a wait already reserved keeps its old time,
// which is one chunk at most, and every chunk after it follows the new rate.
type peerLimiters struct {
	up, down atomic.Pointer[rate.Limiter]
	// The rates the limiters were last set to, read and written with s.mu held.
	upBps, downBps uint64
}

// set makes the limiters match bps, with s.mu held.
func (l *peerLimiters) set(upBps, downBps uint64) {
	l.upBps, l.downBps = upBps, downBps
	setLimiter(&l.up, upBps)
	setLimiter(&l.down, downBps)
}

func setLimiter(slot *atomic.Pointer[rate.Limiter], bps uint64) {
	if bps == 0 {
		slot.Store(nil)
		return
	}
	if lim := slot.Load(); lim != nil {
		lim.SetLimit(rate.Limit(bps))
		lim.SetBurst(limiterBurst(bps))
		return
	}
	slot.Store(makeLimiter(bps))
}

// limiter is the current limiter for one direction, nil without a limit.
func (l *peerLimiters) limiter(up bool) *rate.Limiter {
	if l == nil {
		return nil
	}
	if up {
		return l.up.Load()
	}
	return l.down.Load()
}

// stopsTraffic says whether the device's packets go nowhere right now.
func (p *policy) stopsTraffic(now time.Time) bool {
	if p == nil {
		return false
	}
	return p.NoForward || p.Blocked || (p.PausedUntil > 0 && now.Unix() < p.PausedUntil)
}

// limiterBurst is a quarter second of the rate, at least 64 KiB so one copy-loop chunk always
// fits (WaitN refuses a chunk bigger than the burst), and at most 1 MiB, so a burst can't
// spend much memory.
func limiterBurst(bps uint64) int {
	burst := int(bps / 4)
	if burst < 64<<10 {
		burst = 64 << 10
	}
	if burst > 1<<20 {
		burst = 1 << 20
	}
	return burst
}

func makeLimiter(bps uint64) *rate.Limiter {
	if bps == 0 {
		return nil
	}
	return rate.NewLimiter(rate.Limit(bps), limiterBurst(bps))
}

// routedNets are the addresses a router may send from besides its own: the private ranges a travel
// router gives its clients, for one that doesn't rewrite them to its tunnel address. Nothing says
// which device is a router. The first time wireguard-go drops a device's packet for its source
// address, that device gets these ranges, see noticeRouter. wireguard-go gives each range to one
// peer only, so there is one router at a time: the newest one that sent for others. Its traffic is
// the router's, since Ferry can't tell the devices behind it apart. The tunnel's own addresses
// are left out, or a reply to a removed device's address would go to the router.
var routedNets = append(without(netip.MustParsePrefix("10.0.0.0/8"), tunnelNet),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fd00::/8"), // IPv6 private addresses. TCP only, like all IPv6, see udp.go
)

// without splits p into the prefixes that cover it all but hole, since wireguard-go's allowed IPs
// can't leave a hole. Both are IPv4, and hole is inside p.
func without(p, hole netip.Prefix) []netip.Prefix {
	if p == hole {
		return nil
	}
	// Each half of p: the one without hole is kept whole, the other is split again.
	bits := p.Bits() + 1
	lo := netip.PrefixFrom(p.Addr(), bits)
	hiAddr := p.Addr().AsSlice()
	hiAddr[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	hi := netip.PrefixFrom(netip.AddrFrom4([4]byte(hiAddr)), bits)
	if lo.Contains(hole.Addr()) {
		return append(without(lo, hole), hi)
	}
	return append([]netip.Prefix{lo}, without(hi, hole)...)
}

type Stats struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
	// Connected holds the tunnel addresses with a recent handshake, so the app can say which
	// WireGuard device is set up and working, also before it sent any traffic.
	Connected []string `json:"connected"`
	// Peers holds the byte totals per device (tunnel address), so the app can show each
	// device's usage and enforce per-device data caps. Sorted by address.
	Peers []PeerStats `json:"peers"`
	// Stale is the last config that knocked but no longer works, see stale.go. Nil once it
	// last knocked staleFor ago, so the key is absent until one does.
	Stale *staleStats `json:"stale,omitempty"`
	// Recent is each address's stale config from the last minute, oldest first, so the config
	// page can tell each device its own (#63).
	Recent []staleStats `json:"recent,omitempty"`
	// Links is each device's link to this iPhone as last measured, see probe.go. Empty until
	// a device's screen asks for a series.
	Links []probeResult `json:"links,omitempty"`
	// Carrier is this iPhone's link to the internet as last measured, see carrier.go.
	Carrier carrierResult `json:"carrier"`
	// Diag is the Diagnostics screen's counters, see diagnostics.go.
	Diag diagStats `json:"diag"`
	// Proxy is the proxy's state for the settings and Diagnostics screens, see proxy.go.
	Proxy ProxyStats `json:"proxy"`
}

// PeerStats is one device's byte totals. Up is what the device sent out through Ferry,
// Down what came back to it: the same directions as Stats.Up and Stats.Down.
type PeerStats struct {
	Address string `json:"address"`
	Up      uint64 `json:"up"`
	Down    uint64 `json:"down"`
	// Handshake is the device's latest WireGuard handshake, Unix seconds. 0 when it has
	// never handshaked in this run.
	Handshake int64 `json:"handshake"`
	// Endpoint is where the device last connected from, "ip:port" or "[ip]:port". Empty when
	// it never has in this run. Swift reads the family to remember which hotspot address the
	// device's config points at.
	Endpoint string `json:"endpoint"`
}

// peerCounter is one device's running totals. Atomic, like the server-wide ones: every
// connection adds to them.
type peerCounter struct {
	up, down atomic.Uint64
}

type Server struct {
	bind  *hostBind
	dev   *device.Device
	stack *stack.Stack
	tun   *stackTun
	// dial makes the iPhone-side TCP connection. toNet and fromNet translate UDP and ping
	// addresses on the way out and back. Tests swap all three to reach listeners on loopback,
	// and sendTo, which sends a cone's packet, to fail as an iPhone without IPv4 does.
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	toNet   func(netip.AddrPort) netip.AddrPort
	fromNet func(netip.AddrPort) netip.AddrPort
	sendTo  func(c *net.UDPConn, payload []byte, to netip.AddrPort) error
	// nat64 reaches IPv4 addresses from an iPhone that has no IPv4 route, see nat64.go.
	nat64 nat64
	// pings are the devices' echo requests waiting for their replies, see icmp.go.
	pings pinger
	// DNS on 10.7.0.1, see dns.go. Tests swap dohClient, dohSpare, lookupTimeout and plainTimeout.
	upstream      atomic.Pointer[dnsUpstream]
	dohClient     *http.Client
	dohSpare      *http.Client // asks again next to a slow request, on a new connection each time, see doh
	lookupTimeout time.Duration
	plainTimeout  time.Duration
	dnsFailing    atomic.Bool        // see dnsResult
	lookups       map[netip.Addr]int // each device's UDP lookups waiting, see maxLookups
	// looking counts the UDP lookups, DNS-over-TCP connections and NAT64 lookups, for Close to wait for.
	looking sync.WaitGroup
	// diag counts where a device's traffic stops, for the Diagnostics screen, see diagnostics.go.
	diag diagnostics
	// probes are the devices' link series and carrier the iPhone's own, see probe.go and carrier.go.
	// ownPing sends one of the carrier's pings, sendOwnPing but for tests, which answer without
	// the network, and carrierWait is how long the carrier's replies are waited for.
	probes      probes
	carrier     carrierProbe
	ownPing     func(run *carrierRun, seq int) error
	carrierWait time.Duration
	// ctx ends with Close, and the dials still being made end with it.
	ctx    context.Context
	cancel context.CancelFunc
	ipID   atomic.Uint32 // IPv4 identification for the UDP and ping replies we build
	// up and down are the byte totals. Atomic, since every read and write of every connection
	// adds to them, and a lock there would make them all take turns.
	up, down atomic.Uint64
	// peerTraffic holds each device's totals, by tunnel address. A sync.Map with atomic
	// counters, so the packet path never takes mu for counting, like the totals above.
	peerTraffic sync.Map // netip.Addr -> *peerCounter
	// now is the server's clock, and after runs f once d has passed on it, unless the func it
	// returns stops it first. Both are read without a lock, so start sets them and nothing changes
	// them after. Tests that age a handshake or a cone give start a clock they move.
	now   func() time.Time
	after func(d time.Duration, f func()) func() bool

	// The handshake refresher, and SetPeers, read wireguard-go's status. Nothing on the packet path
	// does, since that would wait on wireguard-go's config lock, which Close and SetPeers hold
	// while they wait for the packet path to stop. reading keeps the two reads in order.
	stop    chan struct{}
	found   chan struct{} // asks the refresher to look at candidate
	shake   chan struct{} // asks the refresher to read the handshakes now, see noticeHandshake
	dead    chan struct{} // asks the refresher to listen again, see reopen
	stopped sync.WaitGroup
	// reopened is when the refresher last tried to listen again, and retryAt when it tries next,
	// see retryIn. Only the refresher reads them.
	reopened, retryAt time.Time
	// closeOnce makes Close safe to call twice: close(stop) would panic.
	closeOnce sync.Once
	reading   sync.Mutex
	// applying keeps changes to wireguard-go's peers in order: SetPeers from Swift, and the
	// refresher making a newly found router.
	applying sync.Mutex

	mu sync.Mutex
	// logNames is wireguard-go's name for a peer to its tunnel address, for the error log.
	// Read without mu: wireguard-go logs from inside calls made with mu held.
	logNames atomic.Pointer[map[string]string]
	peers    map[[32]byte]netip.Addr // public key -> tunnel address
	keys     map[netip.Addr][32]byte // tunnel address -> public key
	names    map[string]netip.Addr   // wireguard-go's name for a peer -> tunnel address, see peerName
	router   netip.Addr              // the router's tunnel address, invalid without one
	// routed says a flow from one of the router's clients has started since it got the role. The
	// log line that makes a router doesn't say which address was dropped, so a device can get the
	// role with a packet from an address no client has, like a tunnel address that isn't its own.
	// Until it carries a client's flow it holds no claim, see makeRouter.
	routed bool
	// policies holds each device's forwarding policy, by tunnel address.
	// noForwardApplied records which devices were last configured without allowed IPs, so apply
	// rewrites a device when its approval changes. buffersClamped is whether gVisor's receive
	// buffers are at the smaller sizes a speed limit needs, see setBufferSizes.
	policies         map[netip.Addr]*policy
	noForwardApplied map[netip.Addr]bool
	// limiters holds each device's speed limiters by tunnel address, made when first asked
	// for and kept while the address is the same device's, see peerLimiters.
	limiters       map[netip.Addr]*peerLimiters
	buffersClamped bool
	// candidate is the latest device that sent for others, for the refresher to make the router.
	// The latest one is kept, so none is lost while the refresher is busy.
	candidate netip.Addr
	// refused is the last device kept from the router's role because the router was online, and
	// when. It isn't looked at again for handshakeEvery, so its dropped packets cost no status reads.
	refused   netip.Addr
	refusedAt time.Time
	shaken    map[netip.Addr]time.Time // tunnel address -> when its last handshake was
	// readAt is when readHandshakes last ran, and watchingSince when its reads started coming every
	// handshakeEvery again, after a suspension or a clock jump. See sessionOver.
	readAt, watchingSince time.Time
	endpoints             map[netip.Addr]string                 // tunnel address -> where it last connected from, ip:port
	knocks                knocks                                // handshakes from configs that no longer work, see stale.go
	flows                 map[netip.Addr]map[io.Closer]struct{} // open connections, to close a removed device's
	// proxy is the HTTP/SOCKS5 proxy's state, and proxyFlows its open connections by
	// closer, kept apart from flows so a device with no WireGuard session (it only
	// uses the proxy) isn't closed by the handshake refresher. Revocation closes both.
	proxy        *proxyState
	proxyFlows   map[io.Closer]proxyFlowMeta
	cones        map[netip.AddrPort]*cone // UDP, by device port, see udp.go
	conesOf      map[netip.Addr]int       // how many cones each device has
	conesRunning sync.WaitGroup
	// arriving holds the TCP connections between their SYN and the end of their dial, see
	// handleTCP. dials and conns count each device's, see maxDials and maxConns.
	forwarder *tcp.Forwarder
	arriving  map[stack.TransportEndpointID]*arrival
	dials     map[netip.Addr]int
	conns     map[netip.Addr]int
	// totalConns is every device's TCP connections together, capped at maxInFlight like the
	// dials, so many devices at their own caps can't grow the app past its memory either.
	totalConns int
	// syns keeps a SYN's arrival and gVisor's take on it together, apart from a forwardTCP that
	// finds no arrival of its own and hands gVisor's slot back, see forwardTCP.
	syns sync.Mutex
	// The caps, see the constants. Tests lower them.
	maxCones, maxDials, maxConns, maxPings, maxLookups int
	// keepIdle and keepInterval are the keepalive on the devices' side of TCP, see forwardTCP.
	// Tests shorten them.
	keepIdle, keepInterval time.Duration
	// local is the iPhone's own addresses, which no device reaches, see refreshLocal. The packet
	// path reads it without a lock. listAddrs lists them, and tests swap it. listing keeps two reads
	// from storing out of order. hotspot6 is the hotspot's IPv6 subnet, whose clients are
	// neighbours on the hotspot, like 172.20.10.0/28; nil without one.
	local    atomic.Pointer[map[netip.Addr]struct{}]
	hotspot6 atomic.Pointer[netip.Prefix]
	// bridgeNets are the hotspot bridges' subnets, read with local, see bridgeNetsOf.
	bridgeNets atomic.Pointer[[]netip.Prefix]
	// epoch counts the times an address changed hands, so a packet queued for the device
	// before can't be handed to the one after, see stackTun.
	epoch atomic.Uint64
	// onLink is the networks the iPhone is on, read with local. blockLocal is the
	// local-networks setting, read on the packet path without a lock and set under mu, see
	// SetBlockLocal. tcpTo is where each open TCP connection goes, for the setting to check.
	onLink         atomic.Pointer[[]netip.Prefix]
	blockLocal     atomic.Bool
	tcpTo          map[io.Closer]netip.Addr
	listAddrs      func() ([]net.Addr, error)
	listInterfaces func() ([]net.Interface, error)
	listing        sync.Mutex
	// closed is set by Close. From then on handleTCP, track and cone let nothing new in.
	closed bool
	// forwarding counts the forwardTCP goroutines handleTCP let in, for Close to wait for.
	forwarding sync.WaitGroup
}

// arrival is a TCP connection a device asked for, from its SYN until its dial ends.
type arrival struct {
	owner  netip.Addr // whose connection it is, read when the SYN came in
	key    [32]byte   // the owner's key then, see track
	refuse bool       // nobody owns it, or its owner is at a cap. It isn't counted
	taken  bool       // a forwardTCP is making it
}

// Start listens for WireGuard on port at each of hosts, with the server's private key. An address
// that can't be listened on fails it, and so does a failed first read of the iPhone's own
// addresses. Peers come from SetPeers.
func Start(hosts []netip.Addr, port int, privateKey [32]byte) (*Server, error) {
	return start(hosts, port, privateKey, net.InterfaceAddrs, time.Now, afterFunc)
}

// start is Start with the iPhone's own addresses read by listAddrs, and the clock now and after.
// Tests give a listAddrs that fails, and a clock they move.
func start(hosts []netip.Addr, port int, privateKey [32]byte, listAddrs func() ([]net.Addr, error), now func() time.Time, after func(time.Duration, func()) func() bool) (*Server, error) {
	// Go's default keepalive probes every idle connection every 15 s, which keeps the cellular
	// radio awake. Probing is still needed: when the device closes first, forwardTCP half-closes
	// and waits for the remote, so a remote that silently went away would hold it forever.
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: 10 * time.Minute, Interval: 30 * time.Second, Count: 4,
	}}
	s := &Server{
		peers:            map[[32]byte]netip.Addr{},
		keys:             map[netip.Addr][32]byte{},
		names:            map[string]netip.Addr{},
		policies:         map[netip.Addr]*policy{},
		noForwardApplied: map[netip.Addr]bool{},
		limiters:         map[netip.Addr]*peerLimiters{},
		shaken:           map[netip.Addr]time.Time{},
		endpoints:        map[netip.Addr]string{},
		knocks:           newKnocks(),
		now:              now,
		after:            after,
		flows:            map[netip.Addr]map[io.Closer]struct{}{},
		proxy:            newProxyState(),
		proxyFlows:       map[io.Closer]proxyFlowMeta{},
		cones:            map[netip.AddrPort]*cone{},
		conesOf:          map[netip.Addr]int{},
		arriving:         map[stack.TransportEndpointID]*arrival{},
		dials:            map[netip.Addr]int{},
		conns:            map[netip.Addr]int{},
		tcpTo:            map[io.Closer]netip.Addr{},
		maxCones:         maxCones,
		maxDials:         maxDials,
		maxConns:         maxConns,
		maxPings:         maxPings,
		maxLookups:       maxLookups,
		dial:             dialer.DialContext, // see dialer above
		toNet:            func(a netip.AddrPort) netip.AddrPort { return a },
		fromNet:          func(a netip.AddrPort) netip.AddrPort { return a },
		sendTo: func(c *net.UDPConn, payload []byte, to netip.AddrPort) error {
			_, err := c.WriteToUDPAddrPort(payload, to)
			return err
		},
		stop:           make(chan struct{}),
		found:          make(chan struct{}, 1),
		shake:          make(chan struct{}, 1),
		dead:           make(chan struct{}, 1),
		listAddrs:      listAddrs,
		listInterfaces: net.Interfaces,
	}
	s.local.Store(&map[netip.Addr]struct{}{})
	s.onLink.Store(&[]netip.Prefix{})
	s.logNames.Store(&map[string]string{})
	s.bind = &hostBind{hosts: hosts, died: s.socketDied}
	// Before any device's packet can come in. Without it every own address is open, so a failed
	// read fails the start and Swift tries again on its next round. Nothing is running yet.
	if err := s.refreshLocal(); err != nil {
		return nil, fmt.Errorf("can't read the iPhone's own addresses: %v", err)
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.lookups = map[netip.Addr]int{}
	// A lookup's DoH dial is held like its other sockets, so a pause waits for it too, see holdDial.
	// Through s.dial, which is dialer.DialContext but for tests.
	dohDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return holdDial(ctx, func(ctx context.Context) (net.Conn, error) { return s.dial(ctx, network, address) })
	}
	s.dohClient, s.dohSpare, s.lookupTimeout = newDoHClient(dohDial), newDoHSpare(dohDial), lookupTimeout
	s.plainTimeout = plainTimeout
	s.ownPing, s.carrierWait = s.sendOwnPing, carrierWait
	// A device that leaves the hotspot is found in 2 minutes: 60 s idle, then 4 probes 15 s apart.
	s.keepIdle, s.keepInterval = 60*time.Second, 15*time.Second
	s.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	// gVisor's defaults are 1 MB each way per connection. Smaller, auto-tuned buffers keep a page
	// with dozens of connections well inside a background app's memory, and a device at maxConns
	// whose connections stalled early too. A fast flow grows its own toward the max, see maxConns.
	recv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 2 << 20}
	send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 2 << 20}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &recv)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &send)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
	timeWait := tcpip.TCPTimeWaitTimeoutOption(timeWaitTimeout)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &timeWait)
	s.tun = newStackTun()
	s.tun.timeWait = s.synInTimeWait
	s.tun.epoch = &s.epoch
	if err := s.stack.CreateNIC(1, s.tun.ep); err != nil {
		s.cancel()
		return nil, fmt.Errorf("create NIC: %v", err)
	}
	// Take packets for any address and answer as that address: a transparent proxy.
	s.stack.SetPromiscuousMode(1, true)
	s.stack.SetSpoofing(1, true)
	s.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	s.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	// gVisor's own cap is above maxInFlight, so it never drops a SYN handleTCP has counted.
	s.forwarder = tcp.NewForwarder(s.stack, 0, 2*maxInFlight, func(r *tcp.ForwarderRequest) { s.forwardTCP(r) })
	s.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, s.handleTCP)
	s.stack.SetTransportProtocolHandler(udp.ProtocolNumber, s.handleUDP)
	s.stack.SetTransportProtocolHandler(icmp.ProtocolNumber4, s.handlePing)

	logger := &device.Logger{Verbosef: s.notice, Errorf: s.noticeError}
	s.dev = device.NewDevice(countingTun{s.tun, &s.diag.packetsIn}, s.bind, logger)
	if err := s.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(privateKey[:]), port)); err != nil {
		s.dev.Close()
		s.stack.Close()
		s.cancel()
		return nil, err
	}
	if err := s.dev.Up(); err != nil {
		s.dev.Close()
		s.stack.Close()
		s.cancel()
		return nil, err
	}
	s.stopped.Add(1)
	go s.refresh()
	return s, nil
}

// Close stops the server. Once it returns, no connection or UDP socket of a device's is left open
// on the iPhone's side: the open ones are closed here, the ones being made are refused and waited
// for, and their dials end at once. Calling it again does nothing.
func (s *Server) Close() { s.closeOnce.Do(s.close) }

// afterFunc is the real clock's after.
func afterFunc(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }

func (s *Server) close() {
	close(s.stop)
	s.stopped.Wait()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.stopProxy() // listeners, handlers and associations end with sharing
	s.dev.Close() // closes the tun too
	s.stack.Close()
	s.closePings()
	// The open connections and cones close, and the connections being made stop waiting for their
	// device. The closed stack doesn't end a handshake that starts after a pass, so the passes go
	// on until every forwardTCP is done.
	done := make(chan struct{})
	go func() { s.forwarding.Wait(); close(done) }()
	for {
		s.mu.Lock()
		var open []io.Closer
		for _, set := range s.flows {
			for c := range set {
				open = append(open, c)
			}
		}
		s.mu.Unlock()
		for _, c := range open {
			c.Close()
		}
		select {
		case <-done:
			s.conesRunning.Wait() // closing the socket ends them at once
			s.looking.Wait()      // the cancelled context ends their requests
			s.probes.done.Wait()  // and the link series
			if c := s.dohNow(); c != nil {
				c.CloseIdleConnections()
			}
			if s.dohSpare != nil {
				s.dohSpare.CloseIdleConnections()
			}
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// SetPeers makes the allowed devices exactly these. Only the ones that changed are touched, so a
// device added or removed doesn't drop everyone else's session. A removed device's open
// connections are closed, so a device that gets its tunnel address later can't receive them.
func (s *Server) SetPeers(peers []Peer) error {
	want := map[[32]byte]netip.Addr{}
	for _, p := range peers {
		want[p.PublicKey] = p.Address
	}
	s.applying.Lock()
	defer s.applying.Unlock()
	// The router stays the router while its key keeps its address and its policy lets traffic
	// through. A paused or capped router still handshakes, so it would look online to makeRouter
	// and keep every other router out. Once it may pass traffic again, its next packet for a
	// client asks for the role back like any device's, see makeRouter.
	s.mu.Lock()
	router := s.router
	for key, addr := range s.peers {
		if addr == router && (want[key] != router || s.policies[addr].stopsTraffic(s.now())) {
			router = netip.Addr{}
		}
	}
	s.mu.Unlock()
	return s.apply(want, router)
}

// limitersOf is the device's speed limiters, made the first time they're asked for, so a
// connection opened before any limit was set still picks one up when it is. With s.mu held.
func (s *Server) limitersOfLocked(addr netip.Addr) *peerLimiters {
	if s.limiters == nil {
		s.limiters = map[netip.Addr]*peerLimiters{}
	}
	lim := s.limiters[addr]
	if lim == nil {
		lim = &peerLimiters{}
		s.limiters[addr] = lim
	}
	return lim
}

func (s *Server) limitersOf(addr netip.Addr) *peerLimiters {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limitersOfLocked(addr)
}

// SetPolicies replaces the devices' forwarding policies. A device that becomes blocked loses its
// open connections at once, like a removed device does, so a pause or a cap stops its streams,
// not only its next connection. A device whose approval changed is reconfigured, since approval
// is wireguard-go's allowed IPs, see apply.
func (s *Server) SetPolicies(list []PeerPolicy) error {
	anyLimit := false
	for _, p := range list {
		anyLimit = anyLimit || p.DownBps > 0 || p.UpBps > 0
	}
	now := s.now()
	s.mu.Lock()
	old := s.policies
	next := make(map[netip.Addr]*policy, len(list))
	for _, p := range list {
		lim := s.limitersOfLocked(p.Address)
		lim.set(p.UpBps, p.DownBps)
		next[p.Address] = &policy{PeerPolicy: p, lim: lim}
	}
	// A device left out of the list has no limit either, or its open connections would
	// keep one nothing asked for any more.
	for addr := range old {
		if next[addr] == nil {
			if lim := s.limiters[addr]; lim != nil {
				lim.set(0, 0)
			}
		}
	}
	s.policies = next
	var closing []netip.Addr
	// A device that starts or stops being stopped swaps the DoH client, as a pause does
	// upstream: with Only share through a VPN that's when the VPN went or came back, and a
	// kept-alive DoH connection made over another route would carry lookups on through it.
	stopsChanged := false
	for addr, p := range next {
		if p.stopsTraffic(now) != old[addr].stopsTraffic(now) {
			stopsChanged = true
		}
	}
	for addr, p := range old {
		if next[addr] == nil && p.stopsTraffic(now) {
			stopsChanged = true
		}
	}
	var swapCloser io.Closer
	if stopsChanged {
		swapCloser = s.swapDoHLocked()
	}
	for addr, p := range next {
		if p.stopsTraffic(now) && !old[addr].stopsTraffic(now) {
			closing = append(closing, addr)
		}
	}
	clamp := anyLimit && !s.buffersClamped
	unclamp := !anyLimit && s.buffersClamped
	if clamp || unclamp {
		s.buffersClamped = anyLimit
	}
	// A router whose policy now stops its traffic gives up the role, as in SetPeers.
	routerStopped := s.router.IsValid() && next[s.router].stopsTraffic(now)
	s.mu.Unlock()
	if swapCloser != nil {
		swapCloser.Close()
	}
	for _, addr := range closing {
		s.ClosePeer(addr)
	}
	if clamp {
		s.setBufferSizes(true)
	} else if unclamp {
		s.setBufferSizes(false)
	}
	// Against what wireguard-go was last given, not the last list: when an apply failed,
	// the same list sent again still has to make it, or an approved device stays without
	// allowed IPs for good.
	s.mu.Lock()
	approvalChanged := false
	for addr, p := range next {
		if s.noForwardApplied[addr] != p.NoForward {
			approvalChanged = true
		}
	}
	for addr, applied := range s.noForwardApplied {
		if applied && (next[addr] == nil || !next[addr].NoForward) {
			approvalChanged = true
		}
	}
	s.mu.Unlock()
	if approvalChanged || routerStopped {
		s.applying.Lock()
		s.mu.Lock()
		want := make(map[[32]byte]netip.Addr, len(s.peers))
		for key, addr := range s.peers {
			want[key] = addr
		}
		router := s.router
		if routerStopped {
			router = netip.Addr{}
		}
		s.mu.Unlock()
		err := s.apply(want, router)
		s.applying.Unlock()
		return err
	}
	return nil
}

// ClosePeer closes the device's open connections and UDP flows at once.
func (s *Server) ClosePeer(addr netip.Addr) {
	s.mu.Lock()
	var closing []io.Closer
	for c := range s.flows[addr] {
		closing = append(closing, c)
	}
	closing = append(closing, s.proxyFlowsOfLocked(addr)...)
	s.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
}

// setBufferSizes clamps gVisor's per-connection receive buffer while any speed limit is on.
// Throttled flows hold data in these buffers, and at the default sizes a few busy devices could
// grow the app past its memory limit. The defaults in Start come back when no limit is left.
func (s *Server) setBufferSizes(clamped bool) {
	if clamped {
		recv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 1 << 20}
		moderate := tcpip.TCPModerateReceiveBufferOption(false)
		s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &recv)
		s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
		return
	}
	recv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 2 << 20}
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &recv)
	s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
}

// makeRouter gives the private ranges to the device at addr. It takes them from the router before
// only once that one is offline or has carried nothing for a client, so a device that sends for
// others by mistake can't cut off the devices behind a router in use.
func (s *Server) makeRouter(addr netip.Addr) {
	if !addr.IsValid() {
		return
	}
	s.readHandshakes() // the router's last handshake, fresh
	s.applying.Lock()
	defer s.applying.Unlock()
	s.mu.Lock()
	want := map[[32]byte]netip.Addr{}
	known := false
	for key, a := range s.peers {
		want[key] = a
		// A device whose policy stops its traffic since it was picked isn't made the router,
		// see noticeRouter.
		known = known || (a == addr && !s.policies[a].stopsTraffic(s.now()))
	}
	at, shook := s.shaken[s.router]
	taken := s.router.IsValid() && s.router != addr && s.routed && shook && s.now().Sub(at) < onlineWithin
	already := s.router == addr
	s.mu.Unlock()
	if taken {
		s.mu.Lock()
		s.refused, s.refusedAt = addr, s.now()
		s.mu.Unlock()
		return
	}
	if known && !already {
		s.apply(want, addr)
	}
}

// notice is wireguard-go's verbose logger. A few of the things it says matter here, see
// noticeHandshake, noticeRouter and noticeStale. The rest is dropped. Router detection, the fast
// handshake refresh and stale-config detection match wireguard-go's wording, so a wireguard-go
// upgrade that rewords a line breaks them without an error: check those strings when upgrading it.
func (s *Server) notice(format string, args ...any) {
	s.diag.heard(format)
	s.noticeHandshake(format)
	s.noticeRouter(format, args...)
	s.noticeStale(format, args...)
}

var (
	peerLogName = regexp.MustCompile(`peer\([^)]*\)`)
	ipv4LogAddr = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b`)
	ipv6LogAddr = regexp.MustCompile(`\b([0-9A-Fa-f]{1,4}):([0-9A-Fa-f]{1,4})(?::[0-9A-Fa-f]{0,4}){2,}\b`)
)

// logLine writes one of the server's own lines to the log, redacted like noticeError's.
func (s *Server) logLine(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "wireguard:", s.redactLogLine(fmt.Sprintf(format, args...)))
}

// noticeError is wireguard-go's error logger, redacted like the Swift log: a peer's key
// fragments become its tunnel address, and public addresses keep only their first part, so a
// log pasted into a bug report doesn't name a device or where it connected from.
func (s *Server) noticeError(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "wireguard:", s.redactLogLine(fmt.Sprintf(format, args...)))
}

func (s *Server) redactLogLine(line string) string {
	names := s.logNames.Load()
	line = peerLogName.ReplaceAllStringFunc(line, func(name string) string {
		if names != nil {
			if addr, ok := (*names)[name]; ok {
				return "device " + addr
			}
		}
		return "unknown device"
	})
	line = ipv6LogAddr.ReplaceAllString(line, "$1:$2:…")
	line = ipv4LogAddr.ReplaceAllStringFunc(line, func(addr string) string {
		a, err := netip.ParseAddr(addr)
		if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return addr
		}
		b := a.As4()
		return fmt.Sprintf("%d.%d.…", b[0], b[1])
	})
	return line
}

// noticeHandshake has the refresher read the handshakes a second after the server answers one.
// By then the device's first packet has confirmed the session, which is when wireguard-go stamps
// it, so a new device shows as connected (and the QR code changes) without waiting for the next
// tick.
func (s *Server) noticeHandshake(format string) {
	if !strings.Contains(format, "Sending handshake response") {
		return
	}
	s.after(time.Second, func() {
		select {
		case s.shake <- struct{}{}:
		default:
		}
	})
}

// noticeRouter looks for a dropped IPv4 packet: a device sent from an address that isn't its own,
// which only a router does for the devices behind it. wireguard-go names the device but not the
// address, so the log line's IP version is all there is to go on. IPv6 doesn't count: a Linux
// laptop routes IPv6 into the tunnel from its Wi-Fi address, since the client config sends ::/0
// there but gives it no IPv6 address. A router is found by its IPv4 clients, and the IPv6 ones in
// routedNets come with the role.
func (s *Server) noticeRouter(format string, args ...any) {
	if !strings.HasPrefix(format, "IPv4 packet with disallowed source address") || len(args) != 1 {
		return
	}
	name := fmt.Sprint(args[0])
	s.mu.Lock()
	addr := s.names[name]
	// A device whose policy stops its traffic can't carry a client's flow, and mustn't take the role.
	if !addr.IsValid() || addr == s.router || s.policies[addr].stopsTraffic(s.now()) ||
		(addr == s.refused && s.now().Sub(s.refusedAt) < handshakeEvery) {
		s.mu.Unlock()
		return
	}
	s.candidate = addr
	s.mu.Unlock()
	// The packet path can't change wireguard-go's peers itself, so the refresher does it.
	select {
	case s.found <- struct{}{}:
	default:
	}
}

// setPeersLocked sets the peers and their names in wireguard-go's log together. Runs with s.mu held.
func (s *Server) setPeersLocked(peers map[[32]byte]netip.Addr) {
	s.peers = peers
	s.keys = make(map[netip.Addr][32]byte, len(peers))
	s.names = make(map[string]netip.Addr, len(peers))
	live := make(map[netip.Addr]bool, len(peers))
	for key, addr := range peers {
		s.keys[addr] = key
		s.names[peerName(key)] = addr
		live[addr] = true
	}
	names := make(map[string]string, len(peers))
	for key, addr := range peers {
		names[peerName(key)] = addr.String()
	}
	s.logNames.Store(&names)
	// A device that's gone loses its counters with it, so its address going to a new device
	// later doesn't hand the new one the old one's usage.
	s.peerTraffic.Range(func(addr, _ any) bool {
		if !live[addr.(netip.Addr)] {
			s.peerTraffic.Delete(addr)
		}
		return true
	})
}

// peerName is how wireguard-go names a peer in its log: the start and end of its public key.
func peerName(key [32]byte) string {
	b := base64.StdEncoding.EncodeToString(key[:])
	return "peer(" + b[0:4] + "\u2026" + b[39:43] + ")"
}

// apply makes wireguard-go's peers want, with the private ranges going to router. Runs with
// s.applying held.
func (s *Server) apply(want map[[32]byte]netip.Addr, router netip.Addr) error {
	s.mu.Lock()
	have, wasRouter, wasRouted := s.peers, s.router, s.routed
	// An address that changes hands, or goes away, leaves its policy and limiters behind
	// with the old device: the next device given the address must not inherit a pause, a
	// cap, an approval wait or a speed limit that was never its. A policy set for an
	// address no device had yet is the new device's own, and stays.
	stale := map[netip.Addr]bool{}
	for key, addr := range have {
		if want[key] != addr {
			stale[addr] = true
		}
	}
	for key, addr := range want {
		if have[key] == addr {
			delete(stale, addr) // the same device keeps its address, whatever else changed
		}
	}
	noForward := make(map[netip.Addr]bool, len(s.policies))
	for addr, p := range s.policies {
		if p.NoForward && !stale[addr] {
			noForward[addr] = true
		}
	}
	appliedNoForward := s.noForwardApplied
	s.mu.Unlock()
	var b strings.Builder
	for key := range have {
		if _, ok := want[key]; !ok {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", hex.EncodeToString(key[:]))
		}
	}
	for key, addr := range want {
		isRouter := addr == router
		if old, ok := have[key]; !ok || old != addr || (old == wasRouter) != isRouter || noForward[addr] != appliedNoForward[addr] {
			fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(key[:]))
			if noForward[addr] {
				continue // handshakes only: no allowed IPs, so no data packet gets through
			}
			fmt.Fprintf(&b, "allowed_ip=%s\n", netip.PrefixFrom(addr, addr.BitLen()))
			if isRouter {
				for _, n := range routedNets {
					fmt.Fprintf(&b, "allowed_ip=%s\n", n)
				}
			}
		}
	}
	// The flows of the devices that change close before wireguard-go routes differently.
	// Otherwise a reply on such a flow could go to whichever device takes over its address, the
	// router's ranges included. Until wireguard-go has the change, only the devices that keep
	// their address are known: wireguard-go still lets a removed key's packets in until IpcSet
	// removes it, which waits for the ones it has queued. So an address changing hands has no
	// owner meanwhile, or the old key's packets would start flows as the new key's.
	kept := map[[32]byte]netip.Addr{}
	for key, addr := range want {
		if old, ok := have[key]; ok && old == addr {
			kept[key] = addr
		}
	}
	s.mu.Lock()
	s.setPeersLocked(kept)
	ownershipChanged := router != wasRouter
	for key, addr := range want {
		ownershipChanged = ownershipChanged || have[key] != addr
	}
	for key, addr := range have {
		ownershipChanged = ownershipChanged || want[key] != addr
	}
	if ownershipChanged {
		// Packets already queued for a device that's leaving, or for the old router's
		// clients, must not be handed to whoever takes the address or the role, see stackTun.
		s.epoch.Add(1)
	}
	if router != wasRouter {
		s.router, s.routed = netip.Addr{}, false
		// A router made where there was none owns its clients' packets from now on, since
		// wireguard-go lets them in before IpcSet returns, and a SYN refused meanwhile ends its
		// client's connection with a reset. No other device had the ranges to send from.
		if _, ok := s.keys[router]; ok && !wasRouter.IsValid() {
			s.router = router
		}
		// A device kept out for the old router may have the role on its next packet.
		s.refused = netip.Addr{}
	}
	var closing []io.Closer
	for key, addr := range have {
		// A router that stops being one, or that another device takes over from, loses its
		// clients' connections too, or their UDP flows would still count as its own.
		if want[key] != addr || (addr == wasRouter && addr != router) {
			s.probes.forget(addr) // nor its measured link, which was the old key's
			delete(s.shaken, addr)
			delete(s.endpoints, addr)
			for c := range s.flows[addr] {
				closing = append(closing, c)
			}
			closing = append(closing, s.proxyFlowsOfLocked(addr)...)
		}
	}
	s.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
	if b.Len() > 0 {
		if err := s.dev.IpcSet(b.String()); err != nil {
			s.mu.Lock()
			s.setPeersLocked(have)
			s.router, s.routed = wasRouter, wasRouted
			s.mu.Unlock()
			return err
		}
	}
	s.mu.Lock()
	s.setPeersLocked(want)
	s.router = router
	s.noForwardApplied = noForward
	for addr := range stale {
		delete(s.policies, addr)
		delete(s.limiters, addr)
	}
	s.mu.Unlock()
	s.readHandshakes()
	return nil
}

// Stats returns the traffic totals, which only grow, and the tunnel addresses of the devices with a
// recent handshake, also before they sent any traffic.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Up: s.up.Load(), Down: s.down.Load(), Connected: []string{}, Peers: []PeerStats{}}
	now := s.now()
	for addr, at := range s.shaken {
		if now.Sub(at) < onlineWithin {
			st.Connected = append(st.Connected, addr.String())
		}
	}
	seen := map[netip.Addr]bool{}
	for _, addr := range s.peers {
		if seen[addr] {
			continue
		}
		seen[addr] = true
		ps := PeerStats{Address: addr.String()}
		if c, ok := s.peerTraffic.Load(addr); ok {
			counter := c.(*peerCounter)
			ps.Up, ps.Down = counter.up.Load(), counter.down.Load()
		}
		if at, ok := s.shaken[addr]; ok {
			ps.Handshake = at.Unix()
		}
		ps.Endpoint = s.endpoints[addr]
		st.Peers = append(st.Peers, ps)
	}
	sort.Slice(st.Peers, func(i, j int) bool { return st.Peers[i].Address < st.Peers[j].Address })
	if latest := s.knocks.latest; latest.Kind != "" && now.Sub(time.Unix(latest.At, 0)) < staleFor {
		named := s.namedLocked(latest)
		st.Stale = &named
	}
	st.Recent = s.knocks.recentAt(now)
	for i, r := range st.Recent {
		st.Recent[i] = s.namedLocked(r)
	}
	addresses := make([]string, 0, len(st.Peers))
	for _, p := range st.Peers {
		addresses = append(addresses, p.Address)
	}
	st.Links = s.probeResultsLocked(addresses)
	st.Carrier = s.carrier.result()
	st.Diag = s.diagStatsLocked()
	st.Proxy = s.proxyStatsLocked()
	return st
}

// refresh reads the handshakes and the iPhone's own addresses again on their tickers, makes a
// newly found router, and listens again after iOS closed the socket, until Close.
func (s *Server) refresh() {
	defer s.stopped.Done()
	t := time.NewTicker(handshakeEvery)
	defer t.Stop()
	local := time.NewTicker(localEvery)
	defer local.Stop()
	s.readHandshakes()
	for {
		select {
		case <-local.C:
			s.refreshLocal()
			continue // not a reason to read the handshakes
		case <-t.C:
		case <-s.shake:
		case <-s.found:
			s.mu.Lock()
			addr := s.candidate
			s.candidate = netip.Addr{}
			s.mu.Unlock()
			s.makeRouter(addr)
		case <-s.dead:
			s.reopen()
		case <-s.stop:
			return
		}
		s.readHandshakes()
	}
}

// readHandshakes reads each peer's last handshake and endpoint from wireguard-go's status text.
// The maps are built from the peers as they are when they're published, so a removed device never
// comes back from an old read.
func (s *Server) readHandshakes() {
	s.reading.Lock()
	defer s.reading.Unlock()
	status, err := s.dev.IpcGet()
	if err != nil {
		return
	}
	handshakes := map[[32]byte]time.Time{}
	endpoints := map[[32]byte]string{}
	var key [32]byte
	sc := bufio.NewScanner(strings.NewReader(status))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "public_key":
			b, _ := hex.DecodeString(v)
			copy(key[:], b)
		case "last_handshake_time_sec":
			// 0 until the first handshake. The nanoseconds line after it doesn't matter at minutes.
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				handshakes[key] = time.Unix(sec, 0)
			}
		case "endpoint":
			endpoints[key] = v
		}
	}
	s.mu.Lock()
	shaken := map[netip.Addr]time.Time{}
	where := map[netip.Addr]string{}
	for key, addr := range s.peers {
		if at, ok := handshakes[key]; ok {
			shaken[addr] = at
		}
		if ep, ok := endpoints[key]; ok {
			where[addr] = ep
		}
	}
	s.shaken = shaken
	s.endpoints = where
	// A device whose session ended can't take or send anything more, so its connections only hold
	// memory. Keepalive finds an idle one, but it waits while data waits for the device's ack, so a
	// device gone mid-download kept its connections and their full send buffers while gVisor resent
	// for minutes. A live device that stopped reading still handshakes, so it keeps them.
	// Only time the server watched counts: after Ferry was suspended, or the clock jumped, every
	// handshake looks old until the devices had a chance to make a new one. Handshake times are wall
	// clock only, so the gap is too: a monotonic reading would miss the wall clock jumping ahead, and
	// on Darwin it doesn't count the time the iPhone slept.
	now := s.now().Round(0)
	if now.Sub(s.readAt) > 2*handshakeEvery || now.Before(s.readAt) {
		s.watchingSince = now
	}
	s.readAt = now
	var closing []io.Closer
	for addr, set := range s.flows {
		at, ok := shaken[addr]
		if at.Before(s.watchingSince) {
			at = s.watchingSince
		}
		if ok && now.Sub(at) > sessionOver && len(set) > 0 {
			for c := range set {
				closing = append(closing, c)
			}
		}
	}
	s.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
}

var tunnelNet = netip.MustParsePrefix("10.7.0.0/24")

// hotspotNet is the hotspot's own IPv4 subnet: the iPhone is .1 and the other devices on it are
// the rest. None of it is forwardable, see forwardable in local.go.
var hotspotNet = netip.MustParsePrefix("172.20.10.0/28")

// serverAddr is Ferry's own address inside the tunnel. A ping to it is answered there, see
// icmp.go, and the client config names it as the DNS server, see dns.go.
var serverAddr = netip.MustParseAddr("10.7.0.1")

// owner is the tunnel address whose traffic a packet from src is: its own for a device, the
// router's for a device behind it. wireguard-go only takes routedNets sources from the router, so
// no other device can send as one of its clients. Invalid when nobody may send from src: a device
// just removed, a tunnel address no device has (which the router's ranges cover too), or a device
// whose policy stops its traffic (waiting for approval, paused, capped, guest access ended), and
// a stopped router's clients with it. So every way in (TCP, UDP, ping and their replies) refuses
// them here. A flow from an invalid source would go to the device that gets that address later.
func (s *Server) owner(src netip.Addr) netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ownerLocked(src)
}

func (s *Server) ownerLocked(src netip.Addr) netip.Addr {
	owner := s.unstoppedOwnerLocked(src)
	if owner.IsValid() && s.policies[owner].stopsTraffic(s.now()) {
		return netip.Addr{}
	}
	return owner
}

func (s *Server) unstoppedOwnerLocked(src netip.Addr) netip.Addr {
	// One lookup: cone() asks for every outgoing UDP packet, with s.mu held.
	if _, ok := s.keys[src]; ok {
		return src
	}
	if s.router.IsValid() && !tunnelNet.Contains(src) {
		for _, n := range routedNets {
			if n.Contains(src) {
				return s.router
			}
		}
	}
	return netip.Addr{}
}

// track keeps a connection's sockets so SetPeers, SetPolicies, Close and readHandshakes can close
// them. The returned func forgets them. ok is false when the server is closing, or src no longer
// belongs to device under the key that asked for the connection: SetPeers changed the devices
// while it was being made, after it closed the ones it knew about. The key matters when an address
// changes hands, since the address alone would let the old key's connection open as the new key's.
// A policy that stops the device also refuses here, since ownerLocked reads it: a dial tracked
// before the pause is closed by SetPolicies, and one asked for after it never starts.
// to is the connection's destination when the local-networks setting covers it, invalid when
// it doesn't (DNS, UDP).
func (s *Server) track(src, device netip.Addr, key [32]byte, to netip.Addr, conns ...io.Closer) (untrack func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The setting is read under mu, so it can't turn on between this and the connection being kept.
	if s.closed || s.keys[device] != key || s.ownerLocked(src) != device || to.IsValid() && s.blocks(to) {
		return nil, false
	}
	if src != device {
		s.routed = true // a client's connection through the router
	}
	return s.trackLocked(device, to, conns...), true
}

// trackLocked keeps conns as device's, and a valid to in tcpTo, for the local-networks setting
// to check, see track.
func (s *Server) trackLocked(device, to netip.Addr, conns ...io.Closer) (untrack func()) {
	set := s.flows[device]
	if set == nil {
		set = map[io.Closer]struct{}{}
		s.flows[device] = set
	}
	for _, c := range conns {
		set[c] = struct{}{}
		if to.IsValid() {
			s.tcpTo[c] = to
		}
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range conns {
			delete(s.flows[device], c)
			delete(s.tcpTo, c)
		}
	}
}

// countOn adds n bytes to the totals and to t, the counter of the device the flow belongs to.
// A lookup takes its device's counter when it starts, so counting takes no lock and a device
// given the address later doesn't inherit it.
func (s *Server) countOn(t *peerCounter, up bool, n int) {
	s.count(up, n)
	if t == nil || n <= 0 {
		return
	}
	if up {
		t.up.Add(uint64(n))
	} else {
		t.down.Add(uint64(n))
	}
}

// trafficOfLocked is the device's counter, made the first time. A flow of a device that's gone
// gets one of its own that nothing keeps, so a device given that address later doesn't inherit it.
// Runs with s.mu held.
func (s *Server) trafficOfLocked(owner netip.Addr) *peerCounter {
	if _, ok := s.keys[owner]; !ok {
		return &peerCounter{}
	}
	c, _ := s.peerTraffic.LoadOrStore(owner, &peerCounter{})
	return c.(*peerCounter)
}

// count adds n bytes to the totals.
func (s *Server) count(up bool, n int) {
	if up {
		s.up.Add(uint64(n))
	} else {
		s.down.Add(uint64(n))
	}
}
