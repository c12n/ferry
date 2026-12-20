package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5 (RFC 1928) on the proxy port, no login: the device is known by its bound
// hotspot address, checked at admission and again at every dial, lookup and datagram,
// like the HTTP proxy. CONNECT relays like HTTP CONNECT. UDP ASSOCIATE gives the device
// a UDP socket on the hotspot address it reached Ferry on; datagrams leave through a
// cone (see udp.go), so replies from anyone reach it, counted and limited as the
// device's, and a revocation closes the association with the device's other flows.
// IPv4 only for associations and their far ends, as the tunnel's UDP is; a name must
// answer with an IPv4 address, which still leaves through NAT64 on an IPv6-only carrier.

const (
	maxSocksAssocs     = 64
	maxSocksPerClient  = 32
	maxSocksQueued     = 256 << 10 // bytes waiting in one association's cone queue
	maxSocksNames      = 64        // names remembered per association
	socksNameFor       = time.Minute
	socksNameFailedFor = 5 * time.Second
)

// SOCKS reply codes, RFC 1928 section 6.
const (
	socksOK             = 0
	socksGeneralFailure = 1
	socksNotAllowed     = 2
	socksNetworkUnreach = 3
	socksHostUnreach    = 4
	socksRefused        = 5
	socksCommandNotSupp = 7
	socksAddressNotSupp = 8
)

// serveSOCKS runs one SOCKS5 control connection. The first byte, 5, was sniffed by
// handleConn and is still in pc.first.
func (r *proxyRun) serveSOCKS(pc *proxyConn) {
	s := r.s
	s.mu.Lock()
	handshake := s.ensureProxyLocked().handshake
	s.mu.Unlock()
	pc.Conn.SetDeadline(time.Now().Add(handshake))
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(pc, greeting); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(pc, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		pc.Write([]byte{5, 0xff})
		return
	}
	if _, err := pc.Write([]byte{5, 0}); err != nil {
		return
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(pc, head); err != nil || head[0] != 5 || head[2] != 0 {
		return
	}
	cmd, atyp := head[1], head[3]
	host, port, err := readSocksTarget(pc, atyp)
	if err != nil {
		if errors.Is(err, errSocksAddress) {
			writeSocksReply(pc, socksAddressNotSupp, netip.AddrPort{})
		}
		return
	}
	if !s.proxySessionValid(pc.sess) {
		writeSocksReply(pc, socksNotAllowed, netip.AddrPort{})
		return
	}
	switch cmd {
	case 1: // CONNECT
		if port == 0 {
			writeSocksReply(pc, socksNotAllowed, netip.AddrPort{})
			return
		}
		out, err := r.dial(pc.context(r.ctx), pc.sess, host, port)
		if err != nil {
			writeSocksReply(pc, socksHostUnreach, netip.AddrPort{})
			return
		}
		// BND.ADDR is the address the client reached Ferry on, not the
		// iPhone-side socket's: that one names the carrier address the
		// tunnel exists to keep to itself.
		bound, _ := addrPortOf(pc.Conn.LocalAddr())
		pc.Conn.SetDeadline(time.Time{})
		if err := writeSocksReply(pc, socksOK, bound); err != nil {
			out.Close()
			return
		}
		r.relay(pc, pc, out)
	case 3: // UDP ASSOCIATE
		local, ok := addrPortOf(pc.Conn.LocalAddr())
		if !ok || !local.Addr().Is4() {
			// The association socket is IPv4, like the tunnel's UDP. A device that
			// reached Ferry over IPv6 can still CONNECT, and use WireGuard for UDP.
			writeSocksReply(pc, socksCommandNotSupp, netip.AddrPort{})
			return
		}
		assoc, err := r.newSocksAssoc(pc, local.Addr(), port)
		if err != nil {
			writeSocksReply(pc, socksNotAllowed, netip.AddrPort{})
			return
		}
		defer assoc.Close()
		pc.Conn.SetDeadline(time.Time{})
		if err := writeSocksReply(pc, socksOK, assoc.relayAddr()); err != nil {
			return
		}
		// The association lasts while the control connection does. Anything else
		// the client sends on it is discarded; the association's own idle time
		// ends it when no datagram has gone out for udpIdle.
		io.Copy(io.Discard, pc)
	default:
		writeSocksReply(pc, socksCommandNotSupp, netip.AddrPort{})
	}
}

var errSocksAddress = errors.New("socks: address type not supported")

// readSocksTarget reads the address and port of a SOCKS request.
func readSocksTarget(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
		if !validProxyName(host) {
			return "", 0, errSocksAddress
		}
	default:
		return "", 0, errSocksAddress
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

func writeSocksReply(w io.Writer, code byte, bound netip.AddrPort) error {
	reply := []byte{5, code, 0}
	addr := bound.Addr().Unmap()
	switch {
	case addr.Is4():
		reply = append(reply, 1)
		b := addr.As4()
		reply = append(reply, b[:]...)
	case addr.Is6():
		reply = append(reply, 4)
		b := addr.As16()
		reply = append(reply, b[:]...)
	default:
		reply = append(reply, 1, 0, 0, 0, 0)
	}
	reply = binary.BigEndian.AppendUint16(reply, bound.Port())
	_, err := w.Write(reply)
	return err
}

// socksAssoc is one UDP association: a relay socket on the hotspot, a cone out to the
// internet, and the client address datagrams may come from.
type socksAssoc struct {
	run   *proxyRun
	sess  *proxySession
	pc    *proxyConn
	relay *net.UDPConn
	cone  *cone
	// clientPort is the UDP port datagrams come from: the one the request named, or
	// the first datagram's when the request named none. The address must always be
	// the control connection's.
	clientPort atomic.Uint32
	namesMu    sync.Mutex
	names      map[string]socksName
	done       chan struct{}
	once       sync.Once
	untrack    func()
	// ctx ends with the association, so a name lookup it started doesn't
	// outlive it; the run's context alone would let it run on.
	ctx    context.Context
	cancel context.CancelFunc
}

type socksName struct {
	addr  netip.Addr // invalid when the lookup failed
	until time.Time
}

func (r *proxyRun) newSocksAssoc(pc *proxyConn, local netip.Addr, clientPort uint16) (*socksAssoc, error) {
	s := r.s
	sess := pc.sess
	if !s.proxySessionValid(sess) {
		return nil, errors.New("socks: this device isn't allowed right now")
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local.AsSlice()})
	if err != nil {
		return nil, err
	}
	out, err := net.ListenUDP("udp4", nil)
	if err != nil {
		relay.Close()
		return nil, err
	}
	a := &socksAssoc{
		run: r, sess: sess, pc: pc, relay: relay,
		names: map[string]socksName{}, done: make(chan struct{}),
	}
	a.ctx, a.cancel = context.WithCancel(r.ctx)
	a.clientPort.Store(uint32(clientPort))
	c := &cone{
		device:    netip.AddrPortFrom(sess.from, clientPort),
		owner:     sess.owner,
		lim:       sess.lim,
		counts:    sess.counts,
		conn:      out,
		out:       make(chan outgoing, 64),
		done:      make(chan struct{}),
		lock:      &s.mu,
		deliver:   a.deliver,
		proxySess: sess,
		maxQueued: maxSocksQueued,
	}
	c.last.Store(s.now().UnixNano())
	// dnsOnly stays false: an association idles out after udpIdle without a datagram
	// going out, whatever port they went to.
	a.cone = c
	s.mu.Lock()
	p := s.ensureProxyLocked()
	if p.assocs >= maxSocksAssocs || p.assocsBy[sess.owner] >= maxSocksPerClient || !s.proxySessionLocked(sess) {
		s.mu.Unlock()
		relay.Close()
		out.Close()
		return nil, errors.New("socks: too many UDP associations")
	}
	p.assocs++
	p.assocsBy[sess.owner]++
	meta := proxyFlowMeta{from: sess.from, owner: sess.owner, key: sess.key, until: sess.until}
	a.untrack = s.trackProxyLocked(meta, netip.Addr{}, a)
	s.conesRunning.Add(2)
	// The association's goroutines are the run's handlers too, so stopping
	// the proxy waits for them instead of returning while they still read
	// the relay socket and the cone.
	r.handlers.Add(3)
	s.mu.Unlock()
	go func() { defer r.handlers.Done(); defer s.conesRunning.Done(); s.send(c) }()
	go func() {
		defer r.handlers.Done()
		defer s.conesRunning.Done()
		s.receive(c)
		a.Close() // idle, or the cone's socket died: the association is over
	}()
	go func() { defer r.handlers.Done(); a.fromClient() }()
	return a, nil
}

func (a *socksAssoc) relayAddr() netip.AddrPort {
	addr, _ := netip.AddrFromSlice(a.relay.LocalAddr().(*net.UDPAddr).IP)
	return netip.AddrPortFrom(addr.Unmap(), uint16(a.relay.LocalAddr().(*net.UDPAddr).Port))
}

// Close ends the association: relay socket, cone, control connection, and its place in
// the caps. Safe to call twice, and from a revocation while datagrams are in flight.
func (a *socksAssoc) Close() error {
	a.once.Do(func() {
		close(a.done)
		a.cancel()
		a.relay.Close()
		a.cone.Close()
		a.pc.Close()
		if a.untrack != nil {
			a.untrack()
		}
		s := a.run.s
		s.mu.Lock()
		p := s.ensureProxyLocked()
		p.assocs--
		release(p.assocsBy, a.sess.owner)
		s.mu.Unlock()
	})
	return nil
}

// fromClient reads datagrams from the device and queues them on the cone. Anything
// from another address or port, fragmented, or for a destination that doesn't leave is
// dropped without a word, as UDP through the tunnel is.
func (a *socksAssoc) fromClient() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if from.Addr() != a.sess.from {
			continue
		}
		dst, payload, ok := a.parseDatagram(buf[:n])
		if !ok || !a.run.s.leaves(dst.Addr()) || !a.run.s.proxySessionValid(a.sess) {
			continue
		}
		// The reply port follows the last valid datagram instead of locking
		// to the first: a forged datagram from the device's address (the
		// identity the proxy has) could otherwise lock the real device out
		// of its own association for good, and a device whose port changes
		// (a NAT rebinding on its side) keeps working. A port the request
		// named is still the one replies go to until a datagram proves
		// another.
		a.clientPort.Store(uint32(from.Port()))
		a.cone.sentTo(dst)
		if a.cone.queued.Add(int64(len(payload))) > a.cone.maxQueued {
			a.cone.queued.Add(-int64(len(payload)))
			continue
		}
		queued := append([]byte(nil), payload...)
		select {
		case a.cone.out <- outgoing{dst, queued}:
		default:
			a.cone.queued.Add(-int64(len(payload)))
		}
	}
}

// parseDatagram reads a SOCKS UDP header: RSV, FRAG, address, port, then the payload.
// A name is resolved (and remembered briefly) to an IPv4 address.
func (a *socksAssoc) parseDatagram(b []byte) (netip.AddrPort, []byte, bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return netip.AddrPort{}, nil, false // RSV must be zero, fragments aren't reassembled
	}
	rest := b[3:]
	var host string
	switch rest[0] {
	case 1:
		if len(rest) < 1+4+2 {
			return netip.AddrPort{}, nil, false
		}
		host = netip.AddrFrom4([4]byte(rest[1:5])).String()
		rest = rest[5:]
	case 3:
		if len(rest) < 2 || len(rest) < 2+int(rest[1])+2 {
			return netip.AddrPort{}, nil, false
		}
		host = string(rest[2 : 2+int(rest[1])])
		rest = rest[2+int(rest[1]):]
	default:
		return netip.AddrPort{}, nil, false // IPv6 far ends aren't carried, see above
	}
	port := binary.BigEndian.Uint16(rest[:2])
	if port == 0 {
		return netip.AddrPort{}, nil, false
	}
	addr, ok := a.resolve(host)
	if !ok {
		return netip.AddrPort{}, nil, false
	}
	return netip.AddrPortFrom(addr, port), rest[2:], true
}

// resolve answers a datagram's name from the association's short memory, or Ferry's
// DNS. A failed name is remembered briefly too, so a device asking again and again
// for a name that isn't there costs one lookup, not one per datagram.
func (a *socksAssoc) resolve(host string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr, addr.Is4()
	}
	if !validProxyName(host) {
		return netip.Addr{}, false
	}
	now := a.run.s.now()
	a.namesMu.Lock()
	if remembered, ok := a.names[host]; ok && remembered.until.After(now) {
		a.namesMu.Unlock()
		return remembered.addr, remembered.addr.IsValid()
	}
	a.namesMu.Unlock()
	addrs, err := a.run.lookup(a.ctx, a.sess, host, true)
	remembered := socksName{until: now.Add(socksNameFailedFor)}
	if err == nil && len(addrs) > 0 {
		remembered = socksName{addr: addrs[0], until: now.Add(socksNameFor)}
	}
	a.namesMu.Lock()
	if len(a.names) >= maxSocksNames {
		for name, entry := range a.names {
			if !entry.until.After(now) {
				delete(a.names, name)
			}
		}
	}
	if len(a.names) < maxSocksNames {
		a.names[host] = remembered
	}
	a.namesMu.Unlock()
	return remembered.addr, remembered.addr.IsValid()
}

// deliver hands a reply to the device with its SOCKS UDP header. True when it was
// sent, which is when the cone counts it.
func (a *socksAssoc) deliver(from netip.AddrPort, payload []byte) bool {
	port := a.clientPort.Load()
	if port == 0 || !from.Addr().Is4() {
		return false
	}
	header := []byte{0, 0, 0, 1}
	b := from.Addr().As4()
	header = append(header, b[:]...)
	header = binary.BigEndian.AppendUint16(header, from.Port())
	datagram := append(header, payload...)
	a.relay.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := a.relay.WriteToUDPAddrPort(datagram, netip.AddrPortFrom(a.sess.from, uint16(port)))
	return err == nil
}
