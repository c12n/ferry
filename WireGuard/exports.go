package main

// The C API WireGuardServer.swift calls. One server at a time. Strings Go returns are malloc'd and
// the caller frees them with TetherWGFree. Keys are 32 raw bytes.

/*
#include <stdlib.h>
#include <stdint.h>
*/
import "C"

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"
)

var (
	mu     sync.Mutex
	server *Server
	// The last policies Swift sent, kept across a stop: a restart applies them before it
	// returns, so the peers Swift installs next are restricted from the first moment
	// even if its own policy call is delayed or lost. Peers themselves are never kept:
	// a device removed while stopped must not come back for a moment at the next start.
	keptPolicies []PeerPolicy
	keptDNS      *dnsUpstream
	keptBlock    bool
	// The last proxy setting and bindings, kept across a stop like the policies.
	// A binding is only a claim (see ProxyClient): the new server checks it against
	// its peers and policies before serving anyone, and its expiry still applies, so
	// keeping it can't resurrect a removed device.
	keptProxyOn      bool
	keptProxyClients []ProxyClient
)

func cerr(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
}

// survive turns a panic into an error message. A panic that leaves an exported function would end
// the whole app, not just the WireGuard server. Call it deferred, with the result to set.
func survive(result **C.char) {
	if r := recover(); r != nil {
		*result = C.CString(fmt.Sprint("wireguard: ", r))
	}
}

// TetherWGStart listens on port at each address in hosts, comma-separated: 172.20.10.1, and the
// iPhone's IPv6 hotspot address too on a carrier that gives it IPv6 only. Returns nil, or an
// error message. A taken port is an error, never a random one.
//
//export TetherWGStart
func TetherWGStart(hosts *C.char, port C.int, privateKey *C.uint8_t) (result *C.char) {
	defer survive(&result)
	mu.Lock()
	defer mu.Unlock()
	if hosts == nil || privateKey == nil {
		return C.CString("no address or key")
	}
	addrs, err := parseHosts(C.GoString(hosts))
	if err != nil {
		return cerr(err)
	}
	if server != nil {
		server.Close()
		server = nil
	}
	var key [32]byte
	copy(key[:], unsafe.Slice((*byte)(privateKey), 32))
	s, err := Start(addrs, int(port), key)
	if err != nil {
		return cerr(err)
	}
	// Policies before peers, so a device waiting for approval is configured without
	// allowed IPs from the first moment, never briefly with them.
	if err := s.SetPolicies(keptPolicies); err != nil {
		s.Close()
		return cerr(err)
	}
	s.SetDNS(keptDNS)
	s.SetBlockLocal(keptBlock)
	if err := s.SetProxy(keptProxyOn, keptProxyClients); err != nil {
		s.Close()
		return cerr(err)
	}
	server = s
	return nil
}

//export TetherWGStop
func TetherWGStop() {
	mu.Lock()
	defer mu.Unlock()
	if server == nil {
		return
	}
	s := server
	server = nil
	// A panic that leaves here would end the whole app, see survive. There's no error to return.
	defer func() { _ = recover() }()
	s.Close()
}

// TetherWGSetPeers replaces the devices. keys holds count public keys back to back, addresses is
// their tunnel addresses separated by newlines, in the same order.
//
//export TetherWGSetPeers
func TetherWGSetPeers(keys *C.uint8_t, addresses *C.char, count C.int) (result *C.char) {
	defer survive(&result)
	mu.Lock()
	defer mu.Unlock()
	if count > 0 && (keys == nil || addresses == nil) {
		return C.CString("no keys or addresses")
	}
	var raw []byte
	if count > 0 {
		raw = unsafe.Slice((*byte)(keys), int(count)*32)
	}
	peers, err := parsePeers(raw, C.GoString(addresses))
	if err != nil {
		return cerr(err)
	}
	if server == nil {
		return nil
	}
	return cerr(server.SetPeers(peers))
}

// parsePeers pairs 32-byte keys with newline-separated addresses. A count that doesn't match is an
// error, so a device can't be shown as set up while the server leaves it out.
func parsePeers(keys []byte, addresses string) ([]Peer, error) {
	var lines []string
	if addresses != "" {
		lines = strings.Split(addresses, "\n")
	}
	if len(keys) != 32*len(lines) {
		return nil, fmt.Errorf("%d keys but %d addresses", len(keys)/32, len(lines))
	}
	peers := make([]Peer, 0, len(lines))
	seenKeys := map[[32]byte]bool{}
	seenAddrs := map[netip.Addr]bool{}
	for i, line := range lines {
		a, err := netip.ParseAddr(line)
		if err != nil {
			return nil, err
		}
		if !a.Is4() || !tunnelNet.Contains(a) || a == serverAddr {
			return nil, fmt.Errorf("device %d has address %s, not a tunnel address", i+1, a)
		}
		var key [32]byte
		copy(key[:], keys[i*32:])
		if seenKeys[key] || seenAddrs[a] {
			return nil, fmt.Errorf("device %d repeats a key or address", i+1)
		}
		seenKeys[key], seenAddrs[a] = true, true
		peers = append(peers, Peer{PublicKey: key, Address: a})
	}
	return peers, nil
}

// policyJSON is one device's policy as Swift sends it, see PeerPolicy in server.go.
type policyJSON struct {
	Address     string `json:"address"`
	NoForward   bool   `json:"noForward"`
	Blocked     bool   `json:"blocked"`
	PausedUntil int64  `json:"pausedUntil"`
	DownBps     uint64 `json:"downBps"`
	UpBps       uint64 `json:"upBps"`
}

// TetherWGSetPolicies replaces the devices' forwarding policies: approval, pauses and caps as
// blocked states, and speed limits. policies is a JSON array of policyJSON.
//
//export TetherWGSetPolicies
func TetherWGSetPolicies(policies *C.char) (result *C.char) {
	defer survive(&result)
	mu.Lock()
	defer mu.Unlock()
	if policies == nil {
		return C.CString("no policies")
	}
	var decoded []policyJSON
	if err := json.Unmarshal([]byte(C.GoString(policies)), &decoded); err != nil {
		return cerr(err)
	}
	list := make([]PeerPolicy, 0, len(decoded))
	seen := map[netip.Addr]bool{}
	for _, p := range decoded {
		addr, err := netip.ParseAddr(p.Address)
		if err != nil {
			return cerr(err)
		}
		if !addr.Is4() || !tunnelNet.Contains(addr) || addr == serverAddr {
			return cerr(fmt.Errorf("policy for %s, not a tunnel address", addr))
		}
		if seen[addr] {
			return cerr(fmt.Errorf("two policies for %s", addr))
		}
		seen[addr] = true
		list = append(list, PeerPolicy{Address: addr, NoForward: p.NoForward, Blocked: p.Blocked,
			PausedUntil: p.PausedUntil, DownBps: p.DownBps, UpBps: p.UpBps})
	}
	keptPolicies = list
	if server == nil {
		return nil
	}
	return cerr(server.SetPolicies(list))
}

// parseHosts reads the comma-separated listen addresses Swift sends.
func parseHosts(hosts string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	for _, host := range strings.Split(hosts, ",") {
		addr, err := netip.ParseAddr(strings.TrimSpace(host))
		if err != nil {
			return nil, err
		}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no address to listen on")
	}
	return addrs, nil
}

// TetherWGListenOn listens on hosts instead, on the same port, keeping every device's session.
// hosts is comma-separated, as in TetherWGStart.
//
//export TetherWGListenOn
func TetherWGListenOn(hosts *C.char) (result *C.char) {
	defer survive(&result)
	mu.Lock()
	defer mu.Unlock()
	if server == nil {
		return nil
	}
	if hosts == nil {
		return C.CString("no address")
	}
	addrs, err := parseHosts(C.GoString(hosts))
	if err != nil {
		return cerr(err)
	}
	return cerr(server.ListenOn(addrs))
}

// TetherWGClosePeer closes a device's open connections at once.
//
//export TetherWGClosePeer
func TetherWGClosePeer(address *C.char) {
	mu.Lock()
	defer mu.Unlock()
	if server == nil || address == nil {
		return
	}
	defer func() { _ = recover() }() // no error to return, see TetherWGStop
	addr, err := netip.ParseAddr(C.GoString(address))
	if err != nil {
		return
	}
	server.ClosePeer(addr)
}

// TetherWGFreeMemory gives memory the GC has freed back to iOS. Swift calls it on a memory warning.
//
//export TetherWGFreeMemory
func TetherWGFreeMemory() { debug.FreeOSMemory() }

// TetherWGStats returns the counters as JSON, or nil when the server isn't running.
//
//export TetherWGStats
func TetherWGStats() *C.char {
	mu.Lock()
	defer mu.Unlock()
	if server == nil {
		return nil
	}
	b, _ := json.Marshal(server.Stats())
	return C.CString(string(b))
}

// TetherWGSetDNS sets where lookups to 10.7.0.1 go, see dns.go: a JSON configDNS, a DoH URL or
// one or two plain servers. An empty string keeps them inside. Returns nil, or an error message.
//
//export TetherWGSetDNS
func TetherWGSetDNS(message *C.char) (result *C.char) {
	defer survive(&result)
	if message == nil {
		return C.CString("no DNS setting")
	}
	text := C.GoString(message)
	var upstream *dnsUpstream
	if text != "" {
		var decoded configDNS
		if err := json.Unmarshal([]byte(text), &decoded); err != nil {
			return cerr(err)
		}
		u, err := parseDNS(&decoded)
		if err != nil {
			return cerr(err)
		}
		upstream = u
	}
	mu.Lock()
	defer mu.Unlock()
	keptDNS = upstream
	if server != nil {
		server.SetDNS(upstream)
	}
	return nil
}

// TetherWGSetBlockLocal keeps the devices out of the iPhone's local networks, or lets them in,
// see local.go.
//
//export TetherWGSetBlockLocal
func TetherWGSetBlockLocal(block C.int) (result *C.char) {
	defer survive(&result)
	mu.Lock()
	defer mu.Unlock()
	keptBlock = block != 0
	if server != nil {
		server.SetBlockLocal(block != 0)
	}
	return nil
}

// proxyJSON is the proxy setting as Swift sends it: on, and the hotspot addresses
// bound to paired devices, each with the device's tunnel address, public key
// (base64) and the binding's expiry as Unix seconds. See ProxyClient.
type proxyJSON struct {
	On      bool `json:"on"`
	Clients []struct {
		From    string `json:"from"`
		Address string `json:"address"`
		Key     string `json:"key"`
		Until   int64  `json:"until"`
	} `json:"clients"`
}

// TetherWGSetProxy turns the HTTP/SOCKS5 proxy on or off and replaces its device
// bindings. message is a JSON proxyJSON.
//
//export TetherWGSetProxy
func TetherWGSetProxy(message *C.char) (result *C.char) {
	defer survive(&result)
	if message == nil {
		return C.CString("no proxy setting")
	}
	var decoded proxyJSON
	if err := json.Unmarshal([]byte(C.GoString(message)), &decoded); err != nil {
		return cerr(err)
	}
	if len(decoded.Clients) > 512 {
		return C.CString("too many proxy clients")
	}
	clients := make([]ProxyClient, 0, len(decoded.Clients))
	for _, c := range decoded.Clients {
		from, err := netip.ParseAddr(c.From)
		if err != nil {
			return cerr(err)
		}
		address, err := netip.ParseAddr(c.Address)
		if err != nil {
			return cerr(err)
		}
		key, err := base64.StdEncoding.DecodeString(c.Key)
		if err != nil || len(key) != 32 {
			return C.CString("proxy client key isn't 32 bytes")
		}
		var k [32]byte
		copy(k[:], key)
		clients = append(clients, ProxyClient{
			From: from.Unmap(), Address: address, Key: k,
			Until: time.Unix(c.Until, 0),
		})
	}
	mu.Lock()
	defer mu.Unlock()
	keptProxyOn, keptProxyClients = decoded.On, clients
	if server != nil {
		return cerr(server.SetProxy(decoded.On, clients))
	}
	return nil
}

// TetherWGNAT64 returns the NAT64 prefix the server reaches IPv4 addresses through, like
// "64:ff9b::/96", "" while the first lookup of it runs, or nil when the server isn't running.
// See Server.NAT64.
//
//export TetherWGNAT64
func TetherWGNAT64() (result *C.char) {
	// A panic that leaves here would end the whole app, see survive. Dropped like TetherWGStats:
	// Swift reads nil as no server.
	defer func() {
		if recover() != nil {
			result = nil
		}
	}()
	mu.Lock()
	defer mu.Unlock()
	if server == nil {
		return nil
	}
	return C.CString(server.NAT64())
}

// probeTarget reads a probe's target and series shape, shared by both probes.
func probeTarget(target string, count, every int) (netip.Addr, error) {
	addr, err := netip.ParseAddr(target)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("probe: %q isn't an IPv4 address", target)
	}
	if count < 1 || count > 50 || every < 100 {
		return netip.Addr{}, fmt.Errorf("probe: %d pings %d ms apart, want 1 to 50 at least 100 ms apart", count, every)
	}
	return addr, nil
}

// TetherWGProbe pings the device at target, count times, everyMs apart, to measure its link to
// this iPhone (#378). The result comes in the stats. Returns nil, or an error message.
//
//export TetherWGProbe
func TetherWGProbe(target *C.char, count, everyMs C.int) (result *C.char) {
	defer survive(&result)
	if target == nil {
		return C.CString("no address")
	}
	addr, err := probeTarget(C.GoString(target), int(count), int(everyMs))
	if err != nil {
		return cerr(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if server == nil {
		return C.CString("probe: not running")
	}
	return cerr(server.Probe(addr, int(count), time.Duration(everyMs)*time.Millisecond))
}

// TetherWGProbeCarrier pings target from the iPhone, count times, everyMs apart, to measure its
// link to the internet (#378). The result comes in the stats. series gets the series' number,
// the running one's while one runs, 0 on an error. Returns nil, or an error message.
//
//export TetherWGProbeCarrier
func TetherWGProbeCarrier(target *C.char, count, everyMs C.int, series *C.int) (result *C.char) {
	if series != nil {
		*series = 0 // until a series has its number, so an error or a panic says none
	}
	defer survive(&result)
	if target == nil {
		return C.CString("no address")
	}
	addr, err := probeTarget(C.GoString(target), int(count), int(everyMs))
	if err != nil {
		return cerr(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if server == nil {
		return C.CString("carrier: not running")
	}
	n, err := server.ProbeCarrier(addr, int(count), time.Duration(everyMs)*time.Millisecond)
	if series != nil {
		*series = C.int(n)
	}
	return cerr(err)
}

// TetherWGStopProbes ends the running series, the carrier's too, when Ferry leaves the screen.
//
//export TetherWGStopProbes
func TetherWGStopProbes() {
	// A panic that leaves here would end the whole app, see survive. There's no error to return.
	defer func() { _ = recover() }()
	mu.Lock()
	defer mu.Unlock()
	if server != nil {
		server.StopProbes()
	}
}

// TetherWGStopCarrier ends the carrier's running series alone, when the main screen goes behind
// another screen.
//
//export TetherWGStopCarrier
func TetherWGStopCarrier() {
	defer func() { _ = recover() }()
	mu.Lock()
	defer mu.Unlock()
	if server != nil {
		server.StopCarrier()
	}
}

//export TetherWGFree
func TetherWGFree(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
