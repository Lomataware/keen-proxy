// Package dnsfront handles redirected LAN DNS requests with local blocking
// and ordered upstream failover. Its routing policy controls whether requests
// may fall back to the router's system resolver.
package dnsfront

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

const (
	blockTTL     = 60
	downDuration = 30 * time.Second // Cooldown before retrying a failed upstream.
)

// Config fixes resolver routing, bootstrap data, and observation callbacks for one server.
type Config struct {
	TLSRoots         *x509.CertPool
	DialContext      func(context.Context, string, string) (net.Conn, error)
	Bootstrap        map[string]string
	RequireBootstrap bool
	DirectFallback   bool
	Route            string
	OnRoute          func(string)
	BlockReason      func(string) string
	OnBlock          func(name, client, source string)
	Observe          func(name string, response *dns.Msg, receivedAt time.Time)
	Listen           string
	IPv4Only         bool // Limit wildcard listeners, not upstream transports.
	Upstreams        []model.Upstream
	Fallback         string // System resolver host:port over UDP.
	Timeout          time.Duration
	// Blocked reports whether a domain should receive a local block response.
	Blocked func(name string) bool
	// DropAAAA returns empty AAAA answers when IPv6 tunneling is unsupported.
	// This DNS policy alone is not a complete IPv6 traffic guard.
	DropAAAA bool
	Log      *slog.Logger
}

// Server owns UDP/TCP listeners, upstream cooldowns, and reusable resolver transports.
type Server struct {
	clientsMu sync.Mutex
	clients   map[string]*http.Client
	lifetime  context.Context
	cancel    context.CancelFunc
	cfg       Config
	ups       []*upstream
	udp       *dns.Server
	tcp       *dns.Server
}

// upstream adds a synchronized retry cooldown to one configured resolver.
type upstream struct {
	model.Upstream
	mu        sync.Mutex
	downUntil time.Time
}

func (u *upstream) available(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return now.After(u.downUntil)
}

func (u *upstream) markDown(now time.Time) {
	u.mu.Lock()
	u.downUntil = now.Add(downDuration)
	u.mu.Unlock()
}

// New prepares resolver state without opening listener sockets.
func New(cfg Config) *Server {
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Blocked == nil {
		cfg.Blocked = func(string) bool { return false }
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, lifetime: ctx, cancel: cancel, clients: map[string]*http.Client{}}
	for _, u := range cfg.Upstreams {
		s.ups = append(s.ups, &upstream{Upstream: u})
	}
	return s
}

// Start returns after both UDP and TCP listeners are open, so firewall DNS
// redirection can be installed safely afterward.
func (s *Server) Start() error {
	h := dns.HandlerFunc(s.serve)
	udpNetwork, tcpNetwork := "udp", "tcp"
	if s.cfg.IPv4Only {
		udpNetwork, tcpNetwork = "udp4", "tcp4"
	}
	udpConn, err := net.ListenPacket(udpNetwork, s.cfg.Listen)
	if err != nil {
		return err
	}
	// Bind TCP to the actual UDP address, including an automatically assigned port.
	tcpLn, err := net.Listen(tcpNetwork, udpConn.LocalAddr().String())
	if err != nil {
		udpConn.Close()
		return err
	}
	udp := &dns.Server{PacketConn: udpConn, Handler: h}
	tcp := &dns.Server{Listener: tcpLn, Handler: h}
	if err := activateDNS(udp); err != nil {
		udpConn.Close()
		tcpLn.Close()
		return err
	}
	if err := activateDNS(tcp); err != nil {
		tcpLn.Close()
		return errors.Join(err, udp.Shutdown())
	}
	s.udp, s.tcp = udp, tcp
	return nil
}

// A bound socket is not enough: Shutdown refuses to close a server until
// ActivateAndServe has entered its serving loop.
func activateDNS(server *dns.Server) error {
	start := make(chan error, 1)
	server.NotifyStartedFunc = func() { start <- nil }
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			select {
			case start <- err:
			default:
			}
		}
	}()
	return <-start
}

// Addr returns the bound address, including an automatically assigned port.
func (s *Server) Addr() string {
	return s.udp.PacketConn.LocalAddr().String()
}

// Close cancels resolver requests and shuts down both listener transports.
func (s *Server) Close() error {
	s.CloseIdle()
	if s.udp == nil {
		return nil
	}
	return errors.Join(s.udp.Shutdown(), s.tcp.Shutdown())
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	ctx := context.WithValue(context.Background(), clientKey{}, w.RemoteAddr().String())
	resp, receivedAt := s.resolve(ctx, req)
	if !receivedAt.IsZero() {
		live := finalizeAnswerTTLs(resp, receivedAt, time.Now())
		if resp.Rcode == dns.RcodeSuccess && !live {
			resp = reply(req, dns.RcodeServerFailure)
		}
	}
	resp.Id = req.Id
	if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
		size := uint16(dns.MinMsgSize)
		if opt := req.IsEdns0(); opt != nil {
			size = opt.UDPSize()
		}
		resp.Truncate(int(size))
	}
	_ = w.WriteMsg(resp)
}

// Resolve applies local blocking and ordered upstream failover under the configured policy.
// Device A answers reach Config.Observe synchronously from the resolving goroutine and
// may be observed concurrently with other replies; the message is borrowed read-only,
// and receivedAt is taken right after the winning exchange, before route journaling.
func (s *Server) Resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	resp, _ := s.resolve(ctx, req)
	return resp
}

// resolve reports the upstream receipt time so the serving path can age TTLs
// after route journaling and observation. Local synthetic responses carry a
// zero receipt and are never treated as upstream time.
func (s *Server) resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, time.Time) {
	if len(req.Question) != 1 {
		return reply(req, dns.RcodeFormatError), time.Time{}
	}
	q := req.Question[0]
	reason := ""
	if s.cfg.BlockReason != nil && s.cfg.BlockReason(q.Name) == "firefox-canary" {
		return reply(req, dns.RcodeNameError), time.Time{}
	}
	if s.cfg.Blocked(q.Name) {
		reason = "manual"
	}
	if reason == "" && s.cfg.BlockReason != nil {
		reason = s.cfg.BlockReason(q.Name)
	}
	if reason != "" {
		if s.cfg.OnBlock != nil {
			client, _ := ctx.Value(clientKey{}).(string)
			s.cfg.OnBlock(q.Name, client, reason)
		}
		return blocked(req, q), time.Time{}
	}
	if s.cfg.DropAAAA && q.Qtype == dns.TypeAAAA {
		return reply(req, dns.RcodeSuccess), time.Time{}
	}

	resp, receivedAt := s.resolveRaw(ctx, req)
	if s.cfg.Observe != nil && q.Qtype == dns.TypeA && resp.Rcode == dns.RcodeSuccess && !resp.Truncated {
		s.cfg.Observe(q.Name, resp, receivedAt)
	}
	return resp, receivedAt
}

// ResolveRaw uses configured upstreams without local synthetic block responses.
// It reports the winning upstream receipt time; a synthetic failure has none.
func (s *Server) ResolveRaw(ctx context.Context, req *dns.Msg) (*dns.Msg, time.Time) {
	return s.resolveRaw(ctx, req)
}

// resolveRaw resolves through the configured upstreams and, on success, reports
// the moment the winning exchange returned. The stamp precedes OnRoute so that
// synchronous route journaling cannot skew it.
func (s *Server) resolveRaw(ctx context.Context, req *dns.Msg) (*dns.Msg, time.Time) {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.lifetime, cancel)
	defer stop()
	ctx = cctx
	if len(req.Question) != 1 {
		return reply(req, dns.RcodeFormatError), time.Time{}
	}
	now := time.Now()
	for _, u := range s.ups {
		if !u.available(now) {
			continue
		}
		resp, err := s.exchange(ctx, u.Upstream, req)
		if err == nil {
			receivedAt := time.Now()
			if s.cfg.OnRoute != nil {
				route := s.cfg.Route
				if route == "" {
					route = "direct"
				}
				s.cfg.OnRoute(route)
			}
			return resp, receivedAt
		}
		if ctx.Err() != nil {
			return reply(req, dns.RcodeServerFailure), time.Time{}
		}
		u.markDown(now)
		s.cfg.Log.Warn("upstream DNS did not respond, temporarily disabled", "upstream", u.Addr(), "kind", u.Kind, "err", err)
	}
	if s.cfg.DirectFallback {
		for _, u := range s.ups {
			resp, err := s.exchangeTransport(ctx, u.Upstream, req, true)
			if err == nil {
				receivedAt := time.Now()
				if s.cfg.OnRoute != nil {
					s.cfg.OnRoute("direct-fallback")
				}
				return resp, receivedAt
			}
		}
	}
	if s.cfg.Fallback != "" {
		resp, err := s.exchange(ctx, model.Upstream{Kind: model.UpstreamUDP, Host: hostOf(s.cfg.Fallback), Port: portOf(s.cfg.Fallback)}, req)
		if err == nil {
			receivedAt := time.Now()
			if s.cfg.OnRoute != nil {
				s.cfg.OnRoute("system-fallback")
			}
			return resp, receivedAt
		}
		s.cfg.Log.Warn("system resolver did not respond", "addr", s.cfg.Fallback, "err", err)
	}
	// All upstreams are in cooldown; let the next request retry them.
	for _, u := range s.ups {
		u.mu.Lock()
		u.downUntil = time.Time{}
		u.mu.Unlock()
	}
	return reply(req, dns.RcodeServerFailure), time.Time{}
}

func (s *Server) exchange(ctx context.Context, u model.Upstream, req *dns.Msg) (*dns.Msg, error) {
	return s.exchangeTransport(ctx, u, req, false)
}

// ExchangeContext applies the initial deadline but does not interrupt an
// established UDP/TCP read on early cancellation. Close that socket explicitly.
func exchangeDNS(ctx context.Context, c *dns.Client, req *dns.Msg, addr string) (*dns.Msg, error) {
	conn, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	resp, _, err := c.ExchangeWithConnContext(ctx, req, conn)
	return resp, err
}

// CloseIdle releases resolver connections and cancels outstanding requests.
func (s *Server) CloseIdle() {
	s.cancel()
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	for _, c := range s.clients {
		c.CloseIdleConnections()
	}
}

// finalizeAnswerTTLs rewrites reply TTLs for the LAN client from the absolute
// upstream receipt, after route journaling and observation have had their time.
// It ages every ordinary record exactly once, including negative responses, and
// leaves zero-TTL records and OPT pseudo-records alone. It returns false when
// the positive A/CNAME path is proven already expired, or when a cyclic answer
// still issues an IPv4 address: such an address must not be sent even with
// TTL 0, because the client could connect immediately to an IP that was never
// routed. Traversal indexes the reply's own alias owners once and bounds the
// walk by that index, so the fallback cache's chain bound cannot turn a live
// answer into a failure.
func finalizeAnswerTTLs(m *dns.Msg, receivedAt, now time.Time) bool {
	live := true
	if len(m.Question) == 1 && m.Question[0].Qtype == dns.TypeA {
		current := normalizeName(m.Question[0].Name)
		var chain uint32
		chainPositive := false
		var cnames map[string]*dns.CNAME
		for _, rr := range m.Answer {
			cn, ok := rr.(*dns.CNAME)
			if !ok {
				continue
			}
			if cnames == nil {
				cnames = make(map[string]*dns.CNAME)
			}
			owner := normalizeName(cn.Hdr.Name)
			if _, ok := cnames[owner]; !ok {
				cnames[owner] = cn
			}
		}
		terminal := cnames == nil
		if cnames != nil {
			// A simple chain consumes at most one index entry per step; one
			// extra step detects the terminal owner. A longer walk is a cycle.
			for range len(cnames) + 1 {
				cn := cnames[current]
				if cn == nil {
					terminal = true
					break
				}
				next := normalizeName(cn.Target)
				if cn.Hdr.Ttl > 0 && (!chainPositive || cn.Hdr.Ttl < chain) {
					chain, chainPositive = cn.Hdr.Ttl, true
				}
				if next == "" {
					terminal = true
					break
				}
				current = next
			}
		}
		if !terminal {
			// A cycle has no terminal owner. Reject only when the answer
			// actually issues an IPv4 address; a non-address answer must still
			// reach the client aged.
			if hasAAnswer(m) {
				live = false
			}
		} else {
			for _, rr := range m.Answer {
				a, ok := rr.(*dns.A)
				if !ok || normalizeName(a.Hdr.Name) != current {
					continue
				}
				// A zero-TTL record keeps its transaction-only meaning, but it
				// must not suppress the expiry of a positive link elsewhere in
				// the path.
				life := a.Hdr.Ttl
				if chainPositive && (life == 0 || chain < life) {
					life = chain
				}
				if life != 0 && !receivedAt.Add(time.Duration(life)*time.Second).After(now) {
					live = false
				}
			}
		}
	}
	// Aging is independent of the positive-path decision: a negative answer
	// still carries the remaining SOA lifetime in the authority section.
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if _, ok := rr.(*dns.OPT); ok {
				continue
			}
			ttl := rr.Header().Ttl
			if ttl == 0 {
				continue
			}
			remain := receivedAt.Add(time.Duration(ttl) * time.Second).Sub(now)
			if remain <= 0 {
				rr.Header().Ttl = 0
				continue
			}
			rr.Header().Ttl = uint32(remain / time.Second)
		}
	}
	return live
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// hasAAnswer reports whether the answer section issues any IPv4 address.
func hasAAnswer(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.A); ok {
			return true
		}
	}
	return false
}

func reply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	m.RecursionAvailable = true
	return m
}

func blocked(req *dns.Msg, q dns.Question) *dns.Msg {
	m := reply(req, dns.RcodeSuccess)
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: blockTTL}
	switch q.Qtype {
	case dns.TypeA:
		hdr.Rrtype = dns.TypeA
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
	case dns.TypeAAAA:
		hdr.Rrtype = dns.TypeAAAA
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
	}
	return m
}

func hostOf(addr string) string {
	h, _, _ := net.SplitHostPort(addr)
	return h
}

func portOf(addr string) uint16 {
	_, p, _ := net.SplitHostPort(addr)
	var n uint16
	fmt.Sscan(p, &n)
	return n
}
