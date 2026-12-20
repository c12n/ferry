package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/time/rate"
)

// The proxy is a second way out for a paired device: an HTTP proxy (CONNECT and plain
// http:// requests) and a SOCKS5 proxy on the same port, on the hotspot addresses. It is
// for a device that can set a proxy but can't run WireGuard, or an app that should go
// through Ferry while the rest of the device doesn't. It is not a way around Ferry's
// rules: Swift binds a hotspot address to a paired device (see ProxyClient), and every
// connection, dial and lookup checks that binding, the device's key and its policy again,
// exactly as tunnel traffic does. An address with no binding, a device waiting for
// approval, paused, capped, expired or kept out without a VPN gets no service and no
// name is looked up for it. Bytes count on the device's own counter under its speed
// limiters, and revoking the device closes its proxy connections with its tunnel flows.
//
// Destinations go through leaves, the same check tunnel traffic uses, with no exception
// for the config page: the proxy can't reach this iPhone, a hotspot neighbour, the
// tunnel, loopback, link-local, CLAT or a bridge subnet, and the local-networks setting
// applies as it does in the tunnel. Names are resolved first and the resolved address
// is checked and dialed directly, so a name that answers with a local address (DNS
// rebinding) is refused, never dialed by name.

const (
	proxyPort = 8118
	// Caps, global and per device. A browser opens a few dozen connections; 128 for one
	// device is generous, and 256 together bounds what many devices can hold.
	maxProxyConns     = 256
	maxProxyPerClient = 128
	maxProxyDials     = 128
	// One device may hold at most a quarter of the dials and lookups being made,
	// so it can't starve the others of new connections by holding its own open.
	maxProxyDialsPerClient   = 32
	maxProxyLookups          = 128
	maxProxyLookupsPerClient = 32
	proxyHandshake           = 10 * time.Second // first byte and request headers
	proxyIdle                = 2 * time.Minute  // an HTTP keep-alive connection between requests
	// A binding with no connection open and no fresh proof or use for this long
	// lapses early, whatever its Until says: the address may be another
	// device's by then, and a device that comes back proves itself again.
	proxyBindingIdle = 20 * time.Minute
)

// ProxyClient binds one hotspot address to a paired device. Swift makes the binding when
// the device proves itself: a WireGuard handshake from that address, a config page
// download from it, or a guest pass consumed from it. Until is when the binding lapses
// without a fresh proof. The key is checked against the server's peers on every use, so
// a binding for a removed or replaced device is worth nothing, and an address handed to
// a different hotspot client after Until gets nothing.
type ProxyClient struct {
	From    netip.Addr // the device's address on the hotspot
	Address netip.Addr // the device's tunnel address
	Key     [32]byte   // the device's public key
	Until   time.Time
}

// proxySession is one admitted proxy client's device, held for the connection's life.
// counts and lim are the device's own, taken at admission like a tunnel flow's, so its
// bytes and speed limit are the device's and a later device at the same tunnel address
// never inherits them.
type proxySession struct {
	from   netip.Addr
	owner  netip.Addr
	key    [32]byte
	until  time.Time
	counts *peerCounter
	lim    *peerLimiters
}

// proxyFlowMeta is what a tracked proxy closer belongs to, so a binding change, a
// removal or a policy change can close exactly the flows it should.
type proxyFlowMeta struct {
	from  netip.Addr
	owner netip.Addr
	key   [32]byte
	until time.Time
}

type proxyState struct {
	on         bool
	clients    map[netip.Addr]ProxyClient
	generation uint64 // bumped on every SetProxy, so an old expiry timer does nothing
	run        *proxyRun
	open       int
	openByFrom map[netip.Addr]int
	openBy     map[netip.Addr]int // by device tunnel address
	dials      int
	dialsBy    map[netip.Addr]int
	lookups    int // proxy lookups waiting, all devices; each device also counts in Server.lookups
	assocs     int
	assocsBy   map[netip.Addr]int
	refused    uint64
	refusedLog time.Time
	// lastUse is when a binding was last proved (installed or renewed by
	// SetProxy) or used (a connection admitted), for the idle lapse above.
	lastUse map[netip.Addr]time.Time
	// at and clientsNet are for tests: listen on at instead of the hotspot address, and
	// take clients from clientsNet. port6 overrides the IPv6 port likewise.
	at         netip.AddrPort
	clientsNet netip.Prefix
	port6      uint16
	// systemLookup resolves a name when Ferry has no DNS upstream set. Tests swap it.
	systemLookup func(ctx context.Context, host string) ([]netip.Addr, error)
	handshake    time.Duration
}

func newProxyState() *proxyState {
	return &proxyState{
		clients:    map[netip.Addr]ProxyClient{},
		openByFrom: map[netip.Addr]int{},
		openBy:     map[netip.Addr]int{},
		dialsBy:    map[netip.Addr]int{},
		assocsBy:   map[netip.Addr]int{},
		lastUse:    map[netip.Addr]time.Time{},
		handshake:  proxyHandshake,
		systemLookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var addrs []netip.Addr
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip.IP); ok {
					addrs = append(addrs, a.Unmap())
				}
			}
			return addrs, nil
		},
	}
}

// ensureProxyLocked makes the proxy state on a bare Server. Runs with s.mu held.
func (s *Server) ensureProxyLocked() *proxyState {
	if s.proxy == nil {
		s.proxy = newProxyState()
	}
	if s.proxyFlows == nil {
		s.proxyFlows = map[io.Closer]proxyFlowMeta{}
	}
	if s.lookups == nil {
		s.lookups = map[netip.Addr]int{}
	}
	return s.proxy
}

// SetProxy turns the proxy on or off and replaces the hotspot-address bindings. A flow
// whose binding went away, moved to another device or key, or now ends sooner closes at
// once, the way a removed device's tunnel flows do. Turning it off closes the listeners
// and every proxy connection. The bindings themselves are only ever a claim: admission
// and every dial check them against the current peers and policies.
func (s *Server) SetProxy(on bool, clients []ProxyClient) error {
	seen := map[netip.Addr]bool{}
	for i, c := range clients {
		// One address, one spelling: a 4-in-6 form of a hotspot address is that
		// address, or the same device could be bound twice under two spellings
		// and every later SetProxy refused as a duplicate.
		c.From, c.Address = c.From.Unmap(), c.Address.Unmap()
		clients[i] = c
		if !c.From.IsValid() || c.From.Zone() != "" || !c.Address.Is4() || !tunnelNet.Contains(c.Address) || c.Address == serverAddr {
			return fmt.Errorf("proxy client %s for %s isn't a hotspot address and a tunnel address", c.From, c.Address)
		}
		if seen[c.From] {
			return fmt.Errorf("two proxy clients from %s", c.From)
		}
		seen[c.From] = true
	}
	s.mu.Lock()
	p := s.ensureProxyLocked()
	next := make(map[netip.Addr]ProxyClient, len(clients))
	for _, c := range clients {
		next[c.From] = c
	}
	// The same setting again is nothing to do: Swift renews bindings from
	// handshakes as it samples, and each resend used to bump the generation,
	// reschedule the expiry timer and rescan every flow.
	if on == p.on && len(next) == len(p.clients) && (!on || p.run != nil || s.closed) {
		same := true
		for from, c := range next {
			if p.clients[from] != c {
				same = false
				break
			}
		}
		if same {
			s.mu.Unlock()
			return nil
		}
	}
	p.generation++
	generation := p.generation
	now := s.now()
	for from, c := range next {
		if p.clients[from] != c {
			p.lastUse[from] = now // installed or renewed: fresh proof
		}
	}
	for from := range p.lastUse {
		if _, ok := next[from]; !ok {
			delete(p.lastUse, from)
		}
	}
	p.clients = next
	var closing []io.Closer
	for closer, meta := range s.proxyFlows {
		b, ok := next[meta.from]
		if !ok || b.Address != meta.owner || b.Key != meta.key || b.Until.Before(meta.until) {
			closing = append(closing, closer)
		}
	}
	wasOn := p.on
	p.on = on
	var run *proxyRun
	var stop *proxyRun
	if on && !s.closed {
		if p.run == nil {
			p.run = newProxyRun(s)
			run = p.run
		}
	} else if !on && p.run != nil {
		stop, p.run = p.run, nil
	}
	s.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
	if stop != nil {
		stop.stop()
	}
	if run != nil {
		run.start()
	} else if on {
		s.wakeProxy(false)
	}
	if wasOn != on {
		if on {
			s.logLine("proxy on, port %d, for paired devices only", proxyPort)
		} else {
			s.logLine("proxy off")
		}
	}
	s.scheduleProxyExpiry(generation)
	return nil
}

// scheduleProxyExpiry closes the flows of bindings that lapse, at the earliest lapse.
// A binding renewed by a fresh handshake arrives through SetProxy with a new generation,
// so the old timer does nothing.
func (s *Server) scheduleProxyExpiry(generation uint64) {
	s.mu.Lock()
	p := s.ensureProxyLocked()
	if p.generation != generation || s.after == nil {
		s.mu.Unlock()
		return
	}
	var earliest time.Time
	now := s.now()
	for from, c := range p.clients {
		at := c.Until
		if idle := p.lastUse[from].Add(proxyBindingIdle); idle.Before(at) {
			at = idle
			if p.openByFrom[from] > 0 && !at.After(now) {
				// In use: look again in a minute, not in a busy loop. The
				// binding lapses once its last connection has closed and
				// the idle time has passed.
				at = now.Add(time.Minute)
			}
		}
		if earliest.IsZero() || at.Before(earliest) {
			earliest = at
		}
	}
	s.mu.Unlock()
	if earliest.IsZero() {
		return
	}
	wait := earliest.Sub(s.now())
	if wait < 0 {
		wait = 0
	}
	s.after(wait, func() { s.expireProxy(generation) })
}

func (s *Server) expireProxy(generation uint64) {
	s.mu.Lock()
	p := s.ensureProxyLocked()
	if p.generation != generation {
		s.mu.Unlock()
		return
	}
	now := s.now()
	for from, c := range p.clients {
		idle := p.openByFrom[from] == 0 && !p.lastUse[from].Add(proxyBindingIdle).After(now)
		if !c.Until.After(now) || idle {
			delete(p.clients, from)
			delete(p.lastUse, from)
		}
	}
	var closing []io.Closer
	for closer, meta := range s.proxyFlows {
		if _, ok := p.clients[meta.from]; !ok {
			closing = append(closing, closer)
		}
	}
	s.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
	s.scheduleProxyExpiry(generation)
}

// stopProxy ends the proxy run for Close: listeners, handlers, associations and flows,
// nothing left listening on the hotspot after sharing stops.
func (s *Server) stopProxy() {
	s.mu.Lock()
	p := s.ensureProxyLocked()
	p.on = false
	run := p.run
	p.run = nil
	s.mu.Unlock()
	if run != nil {
		run.stop()
	}
}

// wakeProxy asks the listeners to look at the hotspot addresses again. closed says iOS
// may have closed the sockets (a suspension, a listen_port change), so they listen
// again even at the same address.
func (s *Server) wakeProxy(closed bool) {
	s.mu.Lock()
	p := s.proxy
	var run *proxyRun
	if p != nil {
		run = p.run
	}
	s.mu.Unlock()
	if run != nil {
		run.wake(closed)
	}
}

// trackProxyLocked keeps closers as a proxy flow of meta's device, and a valid to in
// tcpTo, so the local-networks setting and a new own address close it like a tunnel
// connection. Runs with s.mu held.
func (s *Server) trackProxyLocked(meta proxyFlowMeta, to netip.Addr, closers ...io.Closer) (untrack func()) {
	s.ensureProxyLocked()
	for _, c := range closers {
		s.proxyFlows[c] = meta
		if to.IsValid() {
			s.tcpTo[c] = to
		}
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range closers {
			delete(s.proxyFlows, c)
			delete(s.tcpTo, c)
		}
	}
}

// proxyFlowsOfLocked collects a device's proxy closers. Runs with s.mu held.
func (s *Server) proxyFlowsOfLocked(owner netip.Addr) []io.Closer {
	var closing []io.Closer
	for c, meta := range s.proxyFlows {
		if meta.owner == owner {
			closing = append(closing, c)
		}
	}
	return closing
}

// proxySessionLocked checks a session against the bindings, peers and policies as they
// are now. This is the gate every admission, request, dial and lookup passes: approval,
// pause, caps, guest expiry and VPN kept-out all arrive here as the device's policy,
// computed by Swift the same way as for the tunnel. Runs with s.mu held.
func (s *Server) proxySessionLocked(sess *proxySession) bool {
	p := s.proxy
	if p == nil || !p.on || s.closed {
		return false
	}
	b, ok := p.clients[sess.from]
	if !ok || b.Address != sess.owner || b.Key != sess.key || !b.Until.After(s.now()) {
		return false
	}
	if s.keys[sess.owner] != sess.key {
		return false
	}
	return !s.policies[sess.owner].stopsTraffic(s.now())
}

func (s *Server) proxySessionValid(sess *proxySession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proxySessionLocked(sess)
}

// onHotspotSource says whether from is a hotspot client's address: in the hotspot's
// IPv4 subnet or a bridge subnet, or in the hotspot's IPv6 subnet. The iPhone's own
// addresses and the tunnel never are, whatever a binding claims.
func (s *Server) onHotspotSource(from netip.Addr) bool {
	from = from.Unmap()
	if !from.IsValid() || from.Zone() != "" || tunnelNet.Contains(from) {
		return false
	}
	if local := s.local.Load(); local != nil {
		if _, own := (*local)[from]; own {
			return false
		}
	}
	s.mu.Lock()
	p := s.proxy
	s.mu.Unlock()
	if p != nil && p.clientsNet.IsValid() && p.clientsNet.Contains(from) {
		return true
	}
	if from.Is4() {
		if hotspotNet.Contains(from) {
			return true
		}
		if nets := s.bridgeNets.Load(); nets != nil {
			for _, n := range *nets {
				if n.Contains(from) {
					return true
				}
			}
		}
		return false
	}
	if p6 := s.hotspot6.Load(); p6 != nil && p6.Contains(from) {
		return true
	}
	return false
}

// proxyWantLocked is where the proxy should listen: the hotspot IPv4 address and the
// hotspot IPv6 address, on proxyPort. Runs with s.mu held (it reads the bind hosts).
func (s *Server) proxyWantLocked() (v4, v6 netip.AddrPort, ok4, ok6 bool) {
	p := s.ensureProxyLocked()
	if p.at.IsValid() {
		return p.at, netip.AddrPort{}, true, false
	}
	if s.bind == nil {
		return netip.AddrPort{}, netip.AddrPort{}, false, false
	}
	s.bind.mu.Lock()
	hosts := append([]netip.Addr(nil), s.bind.hosts...)
	s.bind.mu.Unlock()
	for _, h := range hosts {
		h = h.Unmap()
		switch {
		case h.Is4() && hotspotNet.Contains(h):
			v4, ok4 = netip.AddrPortFrom(h, proxyPort), true
		case h.Is6():
			port := uint16(proxyPort)
			if p.port6 != 0 {
				port = p.port6
			}
			v6, ok6 = netip.AddrPortFrom(h, port), true
		}
	}
	return v4, v6, ok4, ok6
}

// proxyRun is one on-period of the proxy: its sockets, its HTTP server and the
// connections it admitted. Turning the proxy off or closing the server stops the run
// whole, so nothing of it can outlive the setting.
type proxyRun struct {
	s         *Server
	ctx       context.Context
	cancel    context.CancelFunc
	srv       *http.Server
	forward   *httputil.ReverseProxy
	transport *http.Transport
	httpConns chan net.Conn
	socks     [2]*proxySocket // IPv4, IPv6
	handlers  sync.WaitGroup  // admitted connections, counted at admission
	stopped   atomic.Bool
}

func newProxyRun(s *Server) *proxyRun {
	ctx, cancel := context.WithCancel(s.ctx)
	r := &proxyRun{s: s, ctx: ctx, cancel: cancel, httpConns: make(chan net.Conn, maxProxyConns)}
	r.transport = &http.Transport{
		Proxy: nil,
		// No pooled connection is ever reused for another request: a pooled socket
		// would carry one device's bytes on another's counter and past a revocation.
		// Plain http:// through a proxy is mostly small requests, so the cost is a
		// handshake each, paid for exact attribution.
		DisableKeepAlives:      true,
		MaxIdleConns:           0,
		IdleConnTimeout:        proxyIdle,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			sess, _ := ctx.Value(proxySessionKey{}).(*proxySession)
			if sess == nil {
				return nil, errors.New("proxy: no device for this request")
			}
			host, port, err := splitProxyTarget(addr, 80)
			if err != nil {
				return nil, err
			}
			return r.dial(ctx, sess, host, port)
		},
	}
	r.forward = &httputil.ReverseProxy{
		Transport: r.transport,
		Rewrite: func(req *httputil.ProxyRequest) {
			// The request already names its far end in full; SetURL would join
			// its path and query onto themselves.
			u := *req.In.URL
			req.Out.URL = &u
			req.Out.Host = req.In.Host
			if req.Out.Host == "" {
				req.Out.Host = req.In.URL.Host
			}
			stripProxyHeaders(req.Out.Header)
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			http.Error(w, "Ferry couldn't reach that address.", http.StatusBadGateway)
		},
	}
	r.srv = &http.Server{
		Handler:           http.HandlerFunc(r.serveHTTP),
		ReadHeaderTimeout: proxyHandshake,
		IdleTimeout:       proxyIdle,
		MaxHeaderBytes:    64 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(*proxyConn); ok {
				return context.WithValue(ctx, proxyConnKey{}, pc)
			}
			return ctx
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			// Closed or hijacked: the server is done with the connection, so
			// handleConn may release its place in the caps. Closing the
			// socket alone (a revocation) isn't that moment: the handler may
			// still be running, holding what the caps bound.
			if pc, ok := c.(*proxyConn); ok &&
				(state == http.StateClosed || state == http.StateHijacked) {
				pc.markServed()
			}
		},
	}
	for i := range r.socks {
		r.socks[i] = &proxySocket{run: r, v6: i == 1, wake: make(chan struct{}, 1)}
	}
	return r
}

func (r *proxyRun) start() {
	go r.srv.Serve(&proxyListener{run: r})
	for _, sock := range r.socks {
		go sock.serve()
	}
}

// stop ends the run and waits for its admitted connections. Their closers are closed
// first, so a relay or a request in flight ends instead of waiting out an idle timeout.
func (r *proxyRun) stop() {
	if !r.stopped.Swap(true) {
		r.cancel()
		r.srv.Close()
		for _, sock := range r.socks {
			sock.closeListener()
			sock.signal()
		}
		r.s.mu.Lock()
		var closing []io.Closer
		for c := range r.s.proxyFlows {
			closing = append(closing, c)
		}
		r.s.mu.Unlock()
		for _, c := range closing {
			c.Close()
		}
		r.transport.CloseIdleConnections()
	}
	r.handlers.Wait()
}

func (r *proxyRun) wake(closed bool) {
	if closed {
		for _, sock := range r.socks {
			sock.closeListener()
			sock.signal()
		}
		return
	}
	// Not closed, but the hotspot address may have moved: a listener still
	// accepting on the old one would never look again, so close any whose
	// wanted address no longer matches where it listens.
	r.s.mu.Lock()
	v4, v6, ok4, ok6 := r.s.proxyWantLocked()
	r.s.mu.Unlock()
	for i, sock := range r.socks {
		want, ok := v4, ok4
		if i == 1 {
			want, ok = v6, ok6
		}
		// A wanted port of 0 (tests) matches any port on the wanted address.
		if at, listening := sock.listening(); listening && (!ok || at.Addr() != want.Addr() || want.Port() != 0 && at.Port() != want.Port()) {
			sock.closeListener()
		}
		sock.signal()
	}
}

// proxyListener hands the HTTP server the connections handleConn sniffed as HTTP.
type proxyListener struct{ run *proxyRun }

func (l *proxyListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.run.httpConns:
		return c, nil
	case <-l.run.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *proxyListener) Close() error   { return nil }
func (l *proxyListener) Addr() net.Addr { return &net.TCPAddr{} }

// proxySocket is one family's listener, following the hotspot address the way the
// WireGuard bind and the config page do: listen again when the address changes or iOS
// closes the socket, back off while the port is taken, and say so in the stats instead
// of picking another port a device's settings don't name.
type proxySocket struct {
	run  *proxyRun
	v6   bool
	wake chan struct{}

	mu       sync.Mutex
	listener net.Listener
	want     netip.AddrPort
	logged   bool // the failure was logged; quiet until a listen works
}

func (sock *proxySocket) signal() {
	select {
	case sock.wake <- struct{}{}:
	default:
	}
}

func (sock *proxySocket) closeListener() {
	sock.mu.Lock()
	l := sock.listener
	sock.mu.Unlock()
	if l != nil {
		l.Close()
	}
}

func (sock *proxySocket) listening() (netip.AddrPort, bool) {
	sock.mu.Lock()
	defer sock.mu.Unlock()
	if sock.listener == nil {
		return netip.AddrPort{}, false
	}
	if a, ok := sock.listener.Addr().(*net.TCPAddr); ok {
		if addr, ok := netip.AddrFromSlice(a.IP); ok {
			return netip.AddrPortFrom(addr.Unmap(), uint16(a.Port)), true
		}
	}
	return sock.want, true
}

func (sock *proxySocket) serve() {
	r := sock.run
	backoff := time.Second
	for {
		if r.ctx.Err() != nil {
			return
		}
		r.s.mu.Lock()
		v4, v6, ok4, ok6 := r.s.proxyWantLocked()
		r.s.mu.Unlock()
		want, ok := v4, ok4
		if sock.v6 {
			want, ok = v6, ok6
		}
		if !ok {
			sock.mu.Lock()
			sock.want = netip.AddrPort{}
			sock.mu.Unlock()
			select {
			case <-sock.wake:
				continue
			case <-r.ctx.Done():
				return
			}
		}
		network := "tcp4"
		if sock.v6 {
			network = "tcp6"
		}
		listener, err := net.Listen(network, want.String())
		if err != nil {
			sock.mu.Lock()
			sock.want = want
			logged := sock.logged
			sock.logged = true
			sock.mu.Unlock()
			if !logged {
				r.s.logLine("proxy can't listen on %s: %v", want, err)
			}
			select {
			case <-sock.wake:
				backoff = time.Second
			case <-time.After(backoff):
				if backoff < 30*time.Second {
					backoff *= 2
				}
			case <-r.ctx.Done():
				return
			}
			continue
		}
		backoff = time.Second
		sock.mu.Lock()
		sock.listener, sock.want, sock.logged = listener, want, false
		sock.mu.Unlock()
		if r.ctx.Err() != nil {
			// The run stopped while this socket was listening: stop() looked
			// for a listener to close before this one existed, so close it
			// here or port 8118 stays held by a run that is over.
			sock.mu.Lock()
			if sock.listener == listener {
				sock.listener = nil
			}
			sock.mu.Unlock()
			listener.Close()
			return
		}
		for {
			conn, err := listener.Accept()
			if err != nil {
				break
			}
			go r.handleConn(conn)
		}
		sock.mu.Lock()
		if sock.listener == listener {
			sock.listener = nil
		}
		sock.mu.Unlock()
		listener.Close()
		// The socket died or was woken closed: listen again, after a breath so a
		// socket iOS keeps closing can't spin.
		select {
		case <-sock.wake:
		case <-time.After(time.Second):
		case <-r.ctx.Done():
			return
		}
	}
}

// proxyConn is an admitted client connection: the first byte handleConn sniffed, then
// the socket. Close is the revocation path, so it ends the limiter waits with it.
type proxyConn struct {
	net.Conn
	sess  *proxySession
	first []byte
	done  chan struct{}
	once  sync.Once
	ended atomic.Bool
	// served closes when the HTTP server is done with the connection (see
	// ConnState), or at once for SOCKS, which handleConn runs itself.
	served     chan struct{}
	servedOnce sync.Once
}

func (c *proxyConn) markServed() {
	c.servedOnce.Do(func() { close(c.served) })
}

// context ends when the connection does, for a dial or lookup made for it: a
// client that goes away mid-dial shouldn't leave the dial running.
func (c *proxyConn) context(parent context.Context) context.Context {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		select {
		case <-c.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx
}

func (c *proxyConn) Read(b []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(b, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

func (c *proxyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func (c *proxyConn) reset() {
	c.ended.Store(true)
	c.once.Do(func() { close(c.done) })
	resetTCP(c.Conn)
}

type proxyConnKey struct{}
type proxySessionKey struct{}

// handleConn admits one connection, sniffs its first byte (5 is SOCKS5, a capital
// letter starts an HTTP request, anything else is closed), and hands it on. Admission
// is the policy gate: no binding, no service, and the caps are taken before a byte of
// request is read, so a slow or flooding client holds little.
func (r *proxyRun) handleConn(conn net.Conn) {
	s := r.s
	from, ok := addrPortOf(conn.RemoteAddr())
	if !ok || !s.onHotspotSource(from.Addr()) {
		s.proxyRefused(from.Addr())
		conn.Close()
		return
	}
	s.mu.Lock()
	p := s.ensureProxyLocked()
	b, bound := p.clients[from.Addr()]
	sess := &proxySession{from: from.Addr(), owner: b.Address, key: b.Key, until: b.Until}
	admitted := bound && !r.stopped.Load() && s.proxySessionLocked(sess) &&
		p.open < maxProxyConns && p.openByFrom[from.Addr()] < maxProxyPerClient && p.openBy[sess.owner] < maxProxyPerClient
	var pc *proxyConn
	var untrack func()
	if admitted {
		sess.counts = s.trafficOfLocked(sess.owner)
		sess.lim = s.limitersOfLocked(sess.owner)
		p.open++
		p.openByFrom[from.Addr()]++
		p.openBy[sess.owner]++
		r.handlers.Add(1)
		p.lastUse[from.Addr()] = s.now()
		pc = &proxyConn{Conn: conn, sess: sess, done: make(chan struct{}), served: make(chan struct{})}
		untrack = s.trackProxyLocked(proxyFlowMeta{from: sess.from, owner: sess.owner, key: sess.key, until: sess.until},
			netip.Addr{}, pc)
	}
	s.mu.Unlock()
	if !admitted {
		s.proxyRefused(from.Addr())
		conn.Close()
		return
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		// A device that leaves the hotspot never closes its connections.
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(proxyIdle)
	}
	defer func() {
		pc.Close()
		untrack()
		s.mu.Lock()
		p.open--
		release(p.openByFrom, sess.from)
		release(p.openBy, sess.owner)
		s.mu.Unlock()
		r.handlers.Done()
	}()
	s.mu.Lock()
	handshake := p.handshake
	s.mu.Unlock()
	conn.SetDeadline(time.Now().Add(handshake))
	first := make([]byte, 1)
	if _, err := io.ReadFull(conn, first); err != nil {
		return
	}
	pc.first = first
	switch {
	case first[0] == 5:
		pc.markServed()
		r.serveSOCKS(pc)
	case first[0] >= 'A' && first[0] <= 'Z':
		select {
		case r.httpConns <- pc:
			// The HTTP server owns it from here. The admission counts and the
			// tracked closer are released only once the socket is closed and
			// the server is done with it: a revocation closes the socket
			// while a handler may still run, and releasing then would admit
			// past the caps. A keep-alive connection idles out in proxyIdle.
			<-pc.done
			<-pc.served
		case <-r.ctx.Done():
		}
	default:
		// Neither SOCKS5 nor HTTP: nothing Ferry serves starts this way.
	}
}

func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	addr, ok := netip.AddrFromSlice(t.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(t.Port)), true
}

// proxyRefused counts a client turned away, logging at most once a minute: a neighbour
// device probing the port shouldn't fill the log, and the counter is the record.
func (s *Server) proxyRefused(from netip.Addr) {
	s.mu.Lock()
	p := s.ensureProxyLocked()
	p.refused++
	log := s.now().Sub(p.refusedLog) >= time.Minute
	if log {
		p.refusedLog = s.now()
	}
	s.mu.Unlock()
	if log {
		s.logLine("proxy refused %s: not a paired, allowed device", from)
	}
}

// serveHTTP is the HTTP proxy: CONNECT for HTTPS, absolute http:// requests for the
// rest. Origin-form requests (a browser pointed at the proxy as a web server) are
// refused; the config page is the web server, on its own port.
func (r *proxyRun) serveHTTP(w http.ResponseWriter, req *http.Request) {
	pc, _ := req.Context().Value(proxyConnKey{}).(*proxyConn)
	if pc == nil {
		http.Error(w, "Ferry proxy.", http.StatusForbidden)
		return
	}
	sess := pc.sess
	if !r.s.proxySessionValid(sess) {
		w.Header().Set("Connection", "close")
		http.Error(w, "Ferry isn't sharing with this device right now. Check Ferry on the iPhone: the device may be waiting for approval, paused, or over a data cap.", http.StatusForbidden)
		return
	}
	// The sniffing deadline covered the first byte and headers; from here the
	// connection's life is the request's, and keep-alive idles out in the server.
	pc.Conn.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		r.serveConnect(w, req, pc)
		return
	}
	if req.URL == nil || req.URL.Scheme != "http" || req.URL.Host == "" || req.URL.User != nil {
		http.Error(w, "Ferry proxy takes CONNECT and http:// requests. Set it as your HTTP proxy, not as a web address.", http.StatusBadRequest)
		return
	}
	if _, _, err := splitProxyTarget(req.URL.Host, 80); err != nil {
		http.Error(w, "Ferry proxy couldn't read that address.", http.StatusBadRequest)
		return
	}
	ctx := context.WithValue(req.Context(), proxySessionKey{}, sess)
	r.forward.ServeHTTP(w, req.WithContext(ctx))
}

// stripProxyHeaders drops the hop-by-hop headers and anything that names the device to
// the far end. No X-Forwarded-For is added: the far end sees the iPhone, as in the
// tunnel.
func stripProxyHeaders(h http.Header) {
	// ReverseProxy itself drops the other hop-by-hop headers and handles an
	// upgrade; these two are the proxy's own and never go to the far end.
	for _, name := range []string{"Proxy-Authorization", "Proxy-Connection"} {
		h.Del(name)
	}
}

// serveConnect dials the authority and relays both ways, counted and limited like a
// tunnel connection.
func (r *proxyRun) serveConnect(w http.ResponseWriter, req *http.Request, pc *proxyConn) {
	// The authority is the request target; Host is a header a client can set
	// to something else. Dial the target, and refuse a disagreement rather
	// than guess which the client meant.
	authority := req.Host
	if req.URL != nil && req.URL.Host != "" {
		if req.Host != "" && req.Host != req.URL.Host {
			http.Error(w, "Ferry proxy couldn't read that address.", http.StatusBadRequest)
			return
		}
		authority = req.URL.Host
	}
	host, port, err := splitProxyTarget(authority, 0)
	if err != nil {
		http.Error(w, "Ferry proxy couldn't read that address.", http.StatusBadRequest)
		return
	}
	out, err := r.dial(req.Context(), pc.sess, host, port)
	if err != nil {
		http.Error(w, "Ferry couldn't reach that address.", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		out.Close()
		http.Error(w, "Ferry proxy couldn't take that connection.", http.StatusInternalServerError)
		return
	}
	client, buf, err := hijacker.Hijack()
	if err != nil {
		out.Close()
		pc.Close() // hijacked or not, nobody else closes it now
		return
	}
	// client is pc itself through the server; buf may hold bytes the client already
	// sent past its headers, and they go first. Past the hijack the server
	// won't close the connection, so every way out of here closes pc, or
	// handleConn waits on it and its place in the caps is held for good.
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		out.Close()
		pc.Close()
		return
	}
	var src io.Reader = pc
	if buf != nil && buf.Reader != nil && buf.Reader.Buffered() > 0 {
		src = io.MultiReader(buf.Reader, pc)
	}
	r.relay(pc, src, out)
}

// relay moves a CONNECT or SOCKS connection both ways with copyLimited, so counting,
// speed limits and revocation behave as they do in the tunnel. A clean end half-closes;
// a failure drains what is on its way, then resets.
func (r *proxyRun) relay(pc *proxyConn, src io.Reader, out *proxyOutConn) {
	s := r.s
	sess := pc.sess
	done := make(chan struct{})
	var doneOnce sync.Once
	closeDone := func() { doneOnce.Do(func() { close(done) }) }
	go func() {
		select {
		case <-pc.done:
			closeDone()
		case <-out.done:
			closeDone()
		case <-done:
		}
	}()
	var failed atomic.Bool
	fail := func(clientFailed bool) {
		closeDone()
		if failed.Swap(true) || pc.ended.Load() || out.ended.Load() {
			return
		}
		if clientFailed {
			pc.reset()
			s.drain(s.ctx, func() int { return sendQueue(out.Conn) })
			out.reset()
		} else {
			out.reset()
			s.drain(s.ctx, nil)
			pc.reset()
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	farEndRead := make(chan struct{})
	var delivered atomic.Int64
	go func() {
		defer wg.Done()
		if err, writing := s.copyLimited(out.Conn, src, true, sess.counts, sess.lim, done, nil); err != io.EOF {
			if writing {
				s.awaitProgress(farEndRead, &delivered)
			}
			fail(!writing)
		} else if c, ok := out.Conn.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		if err, writing := s.copyLimited(pc, out.Conn, false, sess.counts, sess.lim, done, &delivered); err != io.EOF {
			fail(writing)
		} else if c, ok := pc.Conn.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		close(farEndRead)
	}()
	wg.Wait()
	closeDone()
	out.Close()
	pc.Close()
}

// proxyOutConn is the iPhone-side connection of a proxy request. Its reads and writes
// are the device's bytes: counted once, under its limiters, and ended by revocation
// through the tracked closer. Plain http:// goes through it as the transport's socket;
// CONNECT and SOCKS relay through copyLimited instead, which counts there, so relay
// uses the raw connection inside and never this wrapper's Read or Write.
type proxyOutConn struct {
	net.Conn
	s       *Server
	sess    *proxySession
	done    chan struct{}
	once    sync.Once
	ended   atomic.Bool
	onClose func()
}

// waitLimited waits for n bytes of the device's limit in this direction, in
// burst-sized pieces (WaitN refuses more than the burst at once), ending
// early when done closes.
func waitLimited(ctx context.Context, lim *rate.Limiter, n int) error {
	if lim == nil {
		return nil
	}
	for n > 0 {
		chunk := min(n, max(lim.Burst(), 1))
		if err := lim.WaitN(ctx, chunk); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

func (c *proxyOutConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		// Counted as read, before the limiter wait: bytes that arrived are
		// the device's traffic even if a revocation ends the wait and they
		// never reach it. They still go back with the error, so a caller
		// that can use them does.
		c.s.countOn(c.sess.counts, false, n)
		if werr := waitLimited(c.context(context.Background()), c.sess.lim.limiter(false), n); werr != nil && err == nil {
			err = werr
		}
	}
	return n, err
}

func (c *proxyOutConn) Write(b []byte) (int, error) {
	if err := waitLimited(c.context(context.Background()), c.sess.lim.limiter(true), len(b)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(b)
	c.s.countOn(c.sess.counts, true, n)
	return n, err
}

// context ends when the connection does, for a limiter wait.
func (c *proxyOutConn) context(parent context.Context) context.Context {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		select {
		case <-c.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx
}

func (c *proxyOutConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

func (c *proxyOutConn) reset() {
	c.ended.Store(true)
	c.once.Do(func() {
		close(c.done)
		if c.onClose != nil {
			c.onClose()
		}
	})
	resetTCP(c.Conn)
}

// splitProxyTarget reads host:port (port required when defaultPort is 0), refusing an
// empty host, a zone, brackets left in the host, and a port outside 1 to 65535.
func splitProxyTarget(authority string, defaultPort int) (string, uint16, error) {
	if authority == "" || strings.Contains(authority, "%") || strings.ContainsAny(authority, " \t\r\n/\\@") {
		return "", 0, fmt.Errorf("bad proxy target %q", authority)
	}
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		if defaultPort == 0 {
			return "", 0, err
		}
		// A bare host, or a bare IPv6 literal without brackets in a URL host.
		host = strings.Trim(authority, "[]")
		portText = strconv.Itoa(defaultPort)
	}
	if host == "" || strings.ContainsAny(host, "[]%") {
		return "", 0, fmt.Errorf("bad proxy host %q", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("bad proxy port %q", portText)
	}
	return host, uint16(port), nil
}

// dial resolves host, checks every answer with leaves, and dials an answer directly.
// The dial is held and tracked under the device, so a pause, cap or removal ends it
// and no SYN leaves after one. The session is checked again once connected, before
// anything is exchanged.
func (r *proxyRun) dial(ctx context.Context, sess *proxySession, host string, port uint16) (*proxyOutConn, error) {
	s := r.s
	if !s.proxySessionValid(sess) {
		return nil, errors.New("proxy: this device isn't allowed right now")
	}
	s.mu.Lock()
	p := s.ensureProxyLocked()
	if p.dials >= maxProxyDials || p.dialsBy[sess.owner] >= maxProxyDialsPerClient {
		s.mu.Unlock()
		return nil, errors.New("proxy: too many connections being made")
	}
	p.dials++
	p.dialsBy[sess.owner]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		p.dials--
		release(p.dialsBy, sess.owner)
		s.mu.Unlock()
	}()
	addrs, err := r.lookup(ctx, sess, host, false)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("proxy: no address for %s", host)
	}
	for _, addr := range addrs {
		if !s.leaves(addr) {
			// One local answer poisons the name: dialing another answer would let a
			// rebinding name choose which Ferry checks and which it reaches.
			return nil, fmt.Errorf("proxy: %s resolves inside, refused", host)
		}
	}
	heldCtx, held := newHeld(ctx)
	meta := proxyFlowMeta{from: sess.from, owner: sess.owner, key: sess.key, until: sess.until}
	s.mu.Lock()
	untrackHeld := s.trackProxyLocked(meta, netip.Addr{}, held)
	s.mu.Unlock()
	defer func() {
		held.done()
		untrackHeld()
	}()
	var lastErr error
	for _, addr := range addrs {
		// Checked again at the moment of dialing, not only when the name was
		// resolved: the iPhone's own addresses and the local-networks setting
		// can change between the two, and a SYN to an address that has become
		// local is the thing the check exists to prevent. The held closer
		// and the check after connecting cover the rest of the window.
		if !s.leaves(addr) || !s.proxySessionValid(sess) {
			return nil, errors.New("proxy: this device isn't allowed right now")
		}
		dst := netip.AddrPortFrom(addr, port)
		out, err := s.diagDial(heldCtx, dst, func() (net.Conn, error) {
			return s.dialTCP(heldCtx, dst, nil)
		})
		if err != nil {
			lastErr = err
			if heldCtx.Err() != nil {
				break
			}
			continue
		}
		if !s.leaves(addr) || !s.proxySessionValid(sess) {
			out.Close()
			return nil, errors.New("proxy: this device isn't allowed right now")
		}
		wrapped := &proxyOutConn{Conn: out, s: s, sess: sess, done: make(chan struct{})}
		s.mu.Lock()
		untrack := s.trackProxyLocked(meta, addr, &closer{func() { wrapped.reset() }})
		s.mu.Unlock()
		wrapped.onClose = untrack
		return wrapped, nil
	}
	if lastErr == nil {
		lastErr = errors.New("proxy: couldn't connect")
	}
	return nil, lastErr
}

// lookup resolves host for a device: through Ferry's DNS upstream when one is set (the
// same answers the tunnel gets, counted the same way), otherwise the iPhone's own
// resolver. v4Only is for SOCKS UDP, whose far ends are IPv4. The lookup is held and
// tracked under the device and capped like a tunnel lookup, so a revoked device asks
// nothing more.
func (r *proxyRun) lookup(ctx context.Context, sess *proxySession, host string, v4Only bool) ([]netip.Addr, error) {
	s := r.s
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if v4Only && !addr.Is4() {
			return nil, fmt.Errorf("proxy: %s isn't an IPv4 address", host)
		}
		return []netip.Addr{addr}, nil
	}
	if !validProxyName(host) {
		return nil, fmt.Errorf("proxy: bad name %q", host)
	}
	if !s.proxySessionValid(sess) {
		return nil, errors.New("proxy: this device isn't allowed right now")
	}
	s.mu.Lock()
	p := s.ensureProxyLocked()
	if p.lookups >= maxProxyLookups || s.lookups[sess.owner] >= maxProxyLookupsPerClient {
		s.mu.Unlock()
		return nil, errors.New("proxy: too many lookups")
	}
	p.lookups++
	s.lookups[sess.owner]++
	s.looking.Add(1)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		p.lookups--
		release(s.lookups, sess.owner)
		s.mu.Unlock()
		s.looking.Done()
	}()
	heldCtx, held := newHeld(ctx)
	meta := proxyFlowMeta{from: sess.from, owner: sess.owner, key: sess.key, until: sess.until}
	s.mu.Lock()
	untrack := s.trackProxyLocked(meta, netip.Addr{}, held)
	s.mu.Unlock()
	defer func() {
		held.done()
		untrack()
	}()
	lookupCtx, cancel := context.WithTimeout(heldCtx, lookupTimeout)
	defer cancel()
	var addrs []netip.Addr
	if s.upstream.Load().set() {
		var err error
		addrs, err = s.lookupViaDNS(lookupCtx, sess, host, v4Only)
		if err != nil {
			return nil, err
		}
	} else {
		s.mu.Lock()
		systemLookup := p.systemLookup
		s.mu.Unlock()
		// The iPhone's resolver gives no byte counts. The name and the answers
		// are the device's traffic all the same, so an estimate counts on its
		// counter rather than nothing: a header and the name up, counted
		// whether the lookup answers or not, and a header and an address each
		// down. The estimate waits on the speed limiters like any other
		// bytes, or DNS would be a way around them.
		up := dnsHeaderLen + len(host) + 1
		if err := waitLimited(lookupCtx, sess.lim.limiter(true), up); err != nil {
			return nil, err
		}
		s.countOn(sess.counts, true, up)
		found, err := systemLookup(lookupCtx, host)
		if err != nil {
			return nil, err
		}
		down := dnsHeaderLen + 16*len(found)
		if err := waitLimited(lookupCtx, sess.lim.limiter(false), down); err != nil {
			return nil, err
		}
		s.countOn(sess.counts, false, down)
		// Checked before the family filter, so an inside answer in the other
		// family still refuses the whole name.
		for _, addr := range found {
			if !s.leaves(addr.Unmap()) {
				return nil, fmt.Errorf("proxy: %s resolves inside, refused", host)
			}
		}
		addrs = filterProxyAddrs(found, v4Only)
	}
	// The whole name, here, for every caller: one answer inside refuses the
	// name, whether the caller dials TCP or picks one answer for UDP.
	for _, addr := range addrs {
		if !s.leaves(addr) {
			return nil, fmt.Errorf("proxy: %s resolves inside, refused", host)
		}
	}
	return addrs, nil
}

func validProxyName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c < 0x21 || c > 0x7e || c == '[' || c == ']' || c == '%' {
			return false
		}
	}
	return true
}

func filterProxyAddrs(addrs []netip.Addr, v4Only bool) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || seen[a] || v4Only && !a.Is4() {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// lookupViaDNS asks Ferry's DNS upstream for A and AAAA together (A only for SOCKS
// UDP), IPv4 answers first. Both families are waited for: returning on the
// first answer with a grace for the other would let a name whose other family
// answers inside slip past the whole-name check in lookup. Query and answer
// bytes count on the device, once, under its speed limiters, as a tunnel
// lookup's do.
func (s *Server) lookupViaDNS(ctx context.Context, sess *proxySession, host string, v4Only bool) ([]netip.Addr, error) {
	types := []dnsmessage.Type{dnsmessage.TypeA}
	if !v4Only {
		types = append(types, dnsmessage.TypeAAAA)
	}
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	results := make(chan answer, len(types))
	var wg sync.WaitGroup
	for _, t := range types {
		wg.Add(1)
		go func(t dnsmessage.Type) {
			defer wg.Done()
			query, err := proxyDNSQuery(host, t)
			if err != nil {
				results <- answer{err: err}
				return
			}
			if err := waitLimited(ctx, sess.lim.limiter(true), len(query)); err != nil {
				results <- answer{err: err}
				return
			}
			s.countOn(sess.counts, true, len(query))
			reply := s.resolve(ctx, query, false)
			if reply == nil {
				results <- answer{err: errors.New("proxy: no DNS answer")}
				return
			}
			if err := waitLimited(ctx, sess.lim.limiter(false), len(reply)); err != nil {
				results <- answer{err: err}
				return
			}
			s.countOn(sess.counts, false, len(reply))
			results <- answer{addrs: dnsAnswers(reply, t)}
		}(t)
	}
	// Waited for on every path, so a lookup that ends by its context doesn't
	// leave goroutines resolving past the server's Close waiting on looking.
	defer wg.Wait()
	var v4, v6 []netip.Addr
	var firstErr error
	for range types {
		select {
		case a := <-results:
			if a.err != nil && firstErr == nil {
				firstErr = a.err
			}
			for _, addr := range a.addrs {
				if addr.Is4() {
					v4 = append(v4, addr)
				} else {
					v6 = append(v6, addr)
				}
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	addrs := filterProxyAddrs(append(v4, v6...), v4Only)
	if len(addrs) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return addrs, nil
}

func proxyDNSQuery(host string, t dnsmessage.Type) ([]byte, error) {
	name := host
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: t, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func dnsAnswers(reply []byte, t dnsmessage.Type) []netip.Addr {
	var p dnsmessage.Parser
	if _, err := p.Start(reply); err != nil {
		return nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}
	var addrs []netip.Addr
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return addrs
		}
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				// A truncated record: the parser hasn't moved past it, so
				// asking again would read the same header for ever.
				return addrs
			}
			if t == dnsmessage.TypeA {
				addrs = append(addrs, netip.AddrFrom4(r.A))
			}
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return addrs
			}
			if t == dnsmessage.TypeAAAA {
				addrs = append(addrs, netip.AddrFrom16(r.AAAA))
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return addrs
			}
		}
	}
}

// ProxyStats is the proxy's part of Stats, for the settings and Diagnostics screens.
type ProxyStats struct {
	On           bool               `json:"on"`
	Addresses    []string           `json:"addresses"`
	Open         int                `json:"open"`
	Associations int                `json:"associations"`
	CantListen   bool               `json:"cantListen"`
	Refused      uint64             `json:"refused"`
	Clients      []ProxyClientStats `json:"clients,omitempty"`
}

// ProxyClientStats is one bound hotspot address and how many proxy connections it has
// open, by the device's tunnel address.
type ProxyClientStats struct {
	From    string `json:"from"`
	Address string `json:"address"`
	Open    int    `json:"open"`
}

// proxyStatsLocked reads the proxy's stats. Runs with s.mu held.
func (s *Server) proxyStatsLocked() ProxyStats {
	p := s.ensureProxyLocked()
	st := ProxyStats{On: p.on, Addresses: []string{}, Open: p.open, Associations: p.assocs, Refused: p.refused}
	if p.run != nil {
		v4, v6, ok4, ok6 := s.proxyWantLocked()
		for i, want := range []struct {
			addr netip.AddrPort
			ok   bool
		}{{v4, ok4}, {v6, ok6}} {
			if !want.ok {
				continue
			}
			if at, listening := p.run.socks[i].listening(); listening {
				st.Addresses = append(st.Addresses, at.String())
			} else {
				st.Addresses = append(st.Addresses, want.addr.String())
				st.CantListen = true
			}
		}
	}
	for from, b := range p.clients {
		st.Clients = append(st.Clients, ProxyClientStats{
			From: from.String(), Address: b.Address.String(), Open: p.openByFrom[from],
		})
	}
	sort.Slice(st.Clients, func(i, j int) bool { return st.Clients[i].From < st.Clients[j].From })
	return st
}
