package main

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The 1.4.0 audit's Go findings, as tests: each one fails on the code the audit read and
// passes on the fix, or pins behaviour the port already had.

// The CLAT address and "this host" range stay inside even before the iPhone's own
// addresses have been read, and a hotspot bridge's whole subnet does too.
func TestAuditOwnAndBridgeAddressesStayInside(t *testing.T) {
	for _, a := range []string{"192.0.0.2", "192.0.0.7", "0.0.0.1", "0.1.2.3"} {
		if forwardable(netip.MustParseAddr(a)) {
			t.Errorf("%s should stay inside", a)
		}
	}
	nets := bridgeNetsOf([]net.Interface{
		{Index: 1 << 30, Name: "bridge100"},
		{Index: 1 << 30, Name: "en0"},
	})
	if len(nets) != 0 {
		t.Fatalf("bridgeNetsOf with no addresses = %v, want none", nets)
	}
	s, _ := setup(t)
	bridge := []netip.Prefix{netip.MustParsePrefix("172.20.10.16/28")}
	s.bridgeNets.Store(&bridge)
	if s.leaves(netip.MustParseAddr("172.20.10.17")) {
		t.Fatal("a neighbouring hotspot device on a second bridge subnet was reachable")
	}
}

// A device waiting for approval can't take the router role from a log line.
func TestAuditPendingDeviceIsNotARouter(t *testing.T) {
	s, _ := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, NoForward: true}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	name := ""
	for n := range s.names {
		name = n
	}
	s.mu.Unlock()
	s.noticeRouter("IPv4 packet with disallowed source address from %s", name)
	s.mu.Lock()
	candidate, router := s.candidate, s.router
	s.mu.Unlock()
	if candidate.IsValid() || router.IsValid() {
		t.Fatalf("candidate %v router %v, want neither for a pending device", candidate, router)
	}
	s.makeRouter(addr)
	s.mu.Lock()
	router = s.router
	s.mu.Unlock()
	if router.IsValid() {
		t.Fatalf("router %v, want none: makeRouter took a pending device", router)
	}
}

// One device keeps one limiter per direction across policy updates, and a changed rate
// mutates it instead of splitting the device onto two buckets.
func TestAuditLimiterSurvivesPolicyCalls(t *testing.T) {
	s, _ := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	other := netip.MustParseAddr("10.7.0.3")
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, DownBps: 125_000}}); err != nil {
		t.Fatal(err)
	}
	lim := s.limitersOf(addr)
	first := lim.limiter(false)
	if first == nil {
		t.Fatal("no down limiter after setting one")
	}
	// An unrelated device's policy, and the same list again: same bucket.
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, DownBps: 125_000}, {Address: other, Blocked: true}}); err != nil {
		t.Fatal(err)
	}
	if s.limitersOf(addr) != lim || lim.limiter(false) != first {
		t.Fatal("an unrelated policy update replaced the limiter")
	}
	// A changed rate mutates the same limiter, so open connections follow it.
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, DownBps: 250_000}}); err != nil {
		t.Fatal(err)
	}
	if lim.limiter(false) != first || first.Limit() != 250_000 {
		t.Fatalf("limiter %p at %v, want the same one at 250000", lim.limiter(false), first.Limit())
	}
	// Lifting the limit clears it, and leaving the device out of the list does too.
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, DownBps: 125_000}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicies(nil); err != nil {
		t.Fatal(err)
	}
	if lim.limiter(false) != nil {
		t.Fatal("a device left out of the policy list kept its limit")
	}
}

// An address that changes hands leaves its policy and limiters with the old device.
func TestAuditAddressReuseInheritsNoPolicy(t *testing.T) {
	s, _ := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, NoForward: true, DownBps: 125_000}}); err != nil {
		t.Fatal(err)
	}
	_, newPub := keyPair(t)
	if err := s.SetPeers([]Peer{{PublicKey: newPub, Address: addr}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	pol, lim := s.policies[addr], s.limiters[addr]
	s.mu.Unlock()
	if pol != nil || lim != nil {
		t.Fatalf("policy %v limiters %v survived the address changing hands", pol, lim)
	}
	if !s.owner(addr).IsValid() {
		t.Fatal("the new device at the address is still stopped by the old one's policy")
	}
	status, _ := s.dev.IpcGet()
	if !strings.Contains(status, "allowed_ip=10.7.0.2/32") {
		t.Fatalf("the new device has no allowed IP:\n%s", status)
	}
}

// Bytes counted by a flow of a device that's gone don't land on the next device at its
// address, however late they are counted.
func TestAuditCounterDoesntBleedIntoAddressReuse(t *testing.T) {
	s, _ := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	s.mu.Lock()
	counts := s.trafficOfLocked(addr)
	s.mu.Unlock()
	s.countOn(counts, true, 500)
	if err := s.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	s.countOn(counts, true, 700) // a late write from the old device's flow
	_, newPub := keyPair(t)
	if err := s.SetPeers([]Peer{{PublicKey: newPub, Address: addr}}); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if len(st.Peers) != 1 || st.Peers[0].Up != 0 {
		t.Fatalf("peers %+v, want the new device at zero", st.Peers)
	}
	if st.Up != 1200 {
		t.Fatalf("total up %d, want both writes in the server total", st.Up)
	}
}

// A cone that closed is replaced, not handed out again to absorb the next packet.
func TestAuditClosedConeIsReplaced(t *testing.T) {
	s, _ := setup(t)
	device := netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), 5000)
	first := s.cone(device)
	if first == nil {
		t.Fatal("first cone refused")
	}
	first.Close()
	second := s.cone(device)
	if second == nil || second == first || second.closed() {
		t.Fatalf("second cone %p, want a fresh open one (first %p)", second, first)
	}
}

// A computed zero UDP checksum goes out as 0xffff, never as "no checksum".
func TestAuditUDPChecksumZeroGoesOutAsOnes(t *testing.T) {
	src := netip.MustParseAddrPort("198.51.100.7:53")
	dst := netip.MustParseAddrPort("10.7.0.2:5000")
	ones := 0
	for i := range 1 << 16 {
		packets := replyPackets(src, dst, []byte{byte(i >> 8), byte(i)}, 1)
		if len(packets) != 1 {
			t.Fatalf("packets %d for a two-byte payload", len(packets))
		}
		sum := uint16(packets[0][26])<<8 | uint16(packets[0][27])
		if sum == 0 {
			t.Fatalf("payload %d went out with a zero checksum", i)
		}
		if sum == 0xffff {
			ones++
		}
	}
	if ones == 0 {
		t.Fatal("no payload in the sweep hit the computed-zero case, so nothing was proved")
	}
}

// A packet queued before an address changed hands is dropped, not delivered to the
// device that took the address.
func TestAuditQueuedPacketDoesntReachTheNextDevice(t *testing.T) {
	tun := newStackTun()
	defer tun.Close()
	var epoch atomic.Uint64
	tun.epoch = &epoch
	if !tun.inject([]byte{0x45, 1}) {
		t.Fatal("first packet not queued")
	}
	epoch.Add(1) // the address changed hands
	if !tun.inject([]byte{0x45, 2}) {
		t.Fatal("second packet not queued")
	}
	buf := make([]byte, 64)
	sizes := make([]int, 1)
	n, err := tun.Read([][]byte{buf}, sizes, 0)
	if err != nil || n != 1 || sizes[0] != 2 || buf[1] != 2 {
		t.Fatalf("read %d packets, %d bytes %v (%v), want the packet queued after the change", n, sizes[0], buf[:sizes[0]], err)
	}
}

// copyLimited counts what was written, a partial write included, and no more.
func TestAuditPartialWriteCountsWhatWasWritten(t *testing.T) {
	s := &Server{now: time.Now}
	counts := &peerCounter{}
	dst := &shortWriter{n: 3}
	_, writing := s.copyLimited(dst, bytes.NewReader(make([]byte, 100)), true, counts, &peerLimiters{}, make(chan struct{}), nil)
	if !writing {
		t.Fatal("a failed write wasn't reported as the writing side")
	}
	if counts.up.Load() != 3 || s.up.Load() != 3 {
		t.Fatalf("counted peer %d total %d, want the 3 bytes written", counts.up.Load(), s.up.Load())
	}
}

type shortWriter struct{ n int }

func (w *shortWriter) Write(p []byte) (int, error) { return w.n, errors.New("reset") }

// Closing a throttled flow cancels its limiter wait at once.
func TestAuditCloseCancelsLimiterWait(t *testing.T) {
	s := &Server{now: time.Now}
	lim := &peerLimiters{}
	lim.set(1000, 0) // 1 KB/s up, burst 64 KiB
	lim.limiter(true).AllowN(time.Now(), 64<<10)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		s.copyLimited(&bytes.Buffer{}, bytes.NewReader(make([]byte, 16<<10)), true, &peerCounter{}, lim, done, nil)
	}()
	time.Sleep(100 * time.Millisecond)
	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("the copy stayed in its limiter wait after the flow closed")
	}
}

// A UDP packet that couldn't be sent isn't counted.
func TestAuditFailedUDPSendIsntCounted(t *testing.T) {
	s, _ := setup(t)
	device := netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), 5001)
	c := s.cone(device)
	if c == nil {
		t.Fatal("cone refused")
	}
	s.sendTo = func(*net.UDPConn, []byte, netip.AddrPort) error { return errors.New("unreachable") }
	c.out <- outgoing{netip.MustParseAddrPort("198.51.100.7:53"), []byte("ping")}
	time.Sleep(300 * time.Millisecond)
	if c.counts.up.Load() != 0 || s.up.Load() != 0 {
		t.Fatalf("counted peer %d total %d for a packet that never left", c.counts.up.Load(), s.up.Load())
	}
}

// Approving a device whose allowed IPs wireguard-go doesn't have yet is applied even
// when the policy list is the same as last time: a failed apply is retried, not cached.
func TestAuditApprovalApplyIsRetried(t *testing.T) {
	s, _ := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, NoForward: true}}); err != nil {
		t.Fatal(err)
	}
	// As if the approval apply failed after the list was accepted: the policy says
	// approved, wireguard-go still has no allowed IPs for the device.
	s.mu.Lock()
	s.policies[addr] = &policy{PeerPolicy: PeerPolicy{Address: addr}}
	s.mu.Unlock()
	if err := s.SetPolicies([]PeerPolicy{{Address: addr}}); err != nil {
		t.Fatal(err)
	}
	status, _ := s.dev.IpcGet()
	if !strings.Contains(status, "allowed_ip=10.7.0.2/32") {
		t.Fatalf("the approved device still has no allowed IP:\n%s", status)
	}
}

// A transient read error on the bind socket is retried, not handed to wireguard-go.
func TestAuditTransientBindRead(t *testing.T) {
	for _, err := range []error{syscall.ENOBUFS, syscall.EMSGSIZE, syscall.EINTR, syscall.EAGAIN} {
		if !transientRead(err) {
			t.Errorf("%v should be transient", err)
		}
	}
	for _, err := range []error{syscall.EPIPE, syscall.ENOTCONN, net.ErrClosed} {
		if transientRead(err) {
			t.Errorf("%v should not be transient", err)
		}
	}
}
