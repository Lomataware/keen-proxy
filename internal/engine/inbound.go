package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/redir"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The interception inbounds below adapt sing-box's redirect and tproxy
// protocols (sing-box, GPLv3, same license as KeenProxy) with one addition:
// their listeners belong to an inboundState the engine can pause and resume.
// sing-box closes listeners only through its instance scope and cannot
// restart them, so a gated core swap could not stop new admissions before the
// final idle check without owning the listeners itself.

type inboundStateKey struct{}
type admissionBarrierKey struct{}

// admissionBarrier counts flows accepted by an instance but not yet registered
// with the connection tracker. A gated swap drains them after pausing
// admission so the final idle check sees every admitted flow.
type admissionBarrier struct {
	pending atomic.Int64
}

func (b *admissionBarrier) admitted() { b.pending.Add(1) }

// registered saturates at zero: flows that never reach the tracker (rejected
// by a rule, or admitted through an unwrapped inbound) must not drive it
// negative, and the drain falls back to its timeout for them.
func (b *admissionBarrier) registered() {
	for {
		n := b.pending.Load()
		if n <= 0 || b.pending.CompareAndSwap(n, n-1) {
			return
		}
	}
}

func (b *admissionBarrier) drained(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for b.pending.Load() > 0 {
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

// inboundState owns one instance's listeners. A held state starts instances
// without admitting traffic; resume opens admission after selections are
// seeded, and pause stops new admissions while established flows keep running.
type inboundState struct {
	mu        sync.Mutex
	held      bool
	listeners []*listener.Listener
}

func (s *inboundState) add(l *listener.Listener) {
	s.mu.Lock()
	s.listeners = append(s.listeners, l)
	s.mu.Unlock()
}

func (s *inboundState) isHeld() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held
}

func (s *inboundState) pause() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = true
	for _, l := range s.listeners {
		l.Close()
	}
}

func (s *inboundState) resume() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = false
	for _, l := range s.listeners {
		if err := l.Start(); err != nil {
			return err
		}
	}
	return nil
}

// drainTracker accounts admitted flows the moment routing registers them.
type drainTracker struct {
	adapter.ConnectionTracker
	barrier *admissionBarrier
}

func (t *drainTracker) RoutedConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	t.barrier.registered()
	return t.ConnectionTracker.RoutedConnection(ctx, conn, m, rule, out)
}

func (t *drainTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	t.barrier.registered()
	return t.ConnectionTracker.RoutedPacketConnection(ctx, conn, m, rule, out)
}

func registerGatedInbounds(registry *inbound.Registry) {
	inbound.Register[option.RedirectInboundOptions](registry, C.TypeRedirect, newGatedRedirect)
	inbound.Register[option.TProxyInboundOptions](registry, C.TypeTProxy, newGatedTProxy)
}

func gatedState(ctx context.Context) (*inboundState, *admissionBarrier) {
	state, _ := ctx.Value(inboundStateKey{}).(*inboundState)
	barrier, _ := ctx.Value(admissionBarrierKey{}).(*admissionBarrier)
	if state == nil {
		state = &inboundState{}
	}
	if barrier == nil {
		barrier = &admissionBarrier{}
	}
	return state, barrier
}

// gatedRedirect intercepts TCP like sing-box's redirect inbound.
type gatedRedirect struct {
	inbound.Adapter
	router   adapter.Router
	logger   log.ContextLogger
	listener *listener.Listener
	state    *inboundState
	barrier  *admissionBarrier
}

func newGatedRedirect(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.RedirectInboundOptions) (adapter.Inbound, error) {
	state, barrier := gatedState(ctx)
	g := &gatedRedirect{
		Adapter: inbound.NewAdapter(C.TypeRedirect, tag),
		router:  router,
		logger:  logger,
		state:   state,
		barrier: barrier,
	}
	g.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: g,
	})
	return g, nil
}

func (g *gatedRedirect) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	g.state.add(g.listener)
	if !g.state.isHeld() {
		if err := g.listener.Start(); err != nil {
			return err
		}
	}
	scope.Add(g.listener.Close)
	return nil
}

func (g *gatedRedirect) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	g.barrier.admitted()
	destination, err := control.GetOriginalDestination(conn)
	if err != nil {
		g.barrier.registered()
		conn.Close()
		g.logger.ErrorContext(ctx, "process connection from ", conn.RemoteAddr(), ": get redirect destination: ", err)
		return
	}
	metadata.Inbound = g.Tag()
	metadata.InboundType = g.Type()
	metadata.Destination = M.SocksaddrFromNetIP(destination)
	metadata.OriginDestination = metadata.Destination
	g.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	g.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

// gatedTProxy intercepts UDP (and optionally TCP) like sing-box's tproxy
// inbound. Pausing closes only the listener: established UDP NAT mappings and
// their write-back sockets keep serving live flows.
type gatedTProxy struct {
	inbound.Adapter
	ctx      context.Context
	router   adapter.Router
	logger   log.ContextLogger
	listener *listener.Listener
	udpNat   *tun.UDPNat
	state    *inboundState
	barrier  *admissionBarrier
}

func newGatedTProxy(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TProxyInboundOptions) (adapter.Inbound, error) {
	state, barrier := gatedState(ctx)
	t := &gatedTProxy{
		Adapter: inbound.NewAdapter(C.TypeTProxy, tag),
		ctx:     ctx,
		router:  router,
		logger:  logger,
		state:   state,
		barrier: barrier,
	}
	udpTimeout := time.Duration(options.UDPTimeout)
	if udpTimeout == 0 {
		udpTimeout = C.UDPTimeout
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	t.udpNat = tun.NewUDPNat(tun.UDPNatOptions{
		Handler:         t,
		Prepare:         t.preparePacketConnection,
		Timeout:         udpTimeout,
		Mapping:         tun.NATMapping(options.UDPMapping),
		Filtering:       tun.NATFiltering(options.UDPFiltering),
		MaxSize:         options.UDPNATMax,
		InterfaceFinder: networkManager.InterfaceFinder(),
	})
	t.listener = listener.New(listener.Options{
		Context:          ctx,
		Logger:           logger,
		Network:          options.Network.Build(),
		Listen:           options.ListenOptions,
		ConnectionHandler: t,
		OOBPacketHandler: t,
		TProxy:           true,
	})
	return t, nil
}

func (t *gatedTProxy) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := t.udpNat.Start(); err != nil {
		return err
	}
	scope.Add(t.udpNat.Close)
	t.state.add(t.listener)
	if !t.state.isHeld() {
		if err := t.listener.Start(); err != nil {
			return err
		}
	}
	scope.Add(t.listener.Close)
	return nil
}

func (t *gatedTProxy) InterfaceUpdated(ctx context.Context) {
	t.udpNat.Purge()
}

func (t *gatedTProxy) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	t.barrier.admitted()
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Destination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *gatedTProxy) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	t.barrier.admitted()
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = source
	metadata.Destination = destination
	metadata.OriginDestination = t.listener.UDPAddr()
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *gatedTProxy) NewPacket(buffer *buf.Buffer, oob []byte, source M.Socksaddr) {
	destination, err := redir.GetOriginalDestinationFromOOB(oob)
	if err != nil {
		t.logger.Warn("process packet from ", source, ": get tproxy destination: ", err)
		return
	}
	t.udpNat.NewPacket([][]byte{buffer.Bytes()}, source, M.SocksaddrFromNetIP(destination), nil)
}

func (t *gatedTProxy) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	ctx := log.ContextWithNewID(t.ctx)
	writer := &tproxyPacketWriter{
		ctx:         ctx,
		listener:    t.listener,
		source:      source.AddrPort(),
		destination: destination,
	}
	return true, ctx, writer, func(it error) {
		writer.close()
	}
}

// tproxyPacketWriter writes replies back through a tproxy-marked socket,
// adapted from sing-box's tproxy inbound.
type tproxyPacketWriter struct {
	ctx         context.Context
	listener    *listener.Listener
	source      netip.AddrPort
	destination M.Socksaddr
	access      sync.Mutex
	conn        *net.UDPConn
	closed      bool
}

func (w *tproxyPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if destination != w.destination {
		conn, err := w.listenPacket(destination)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.WriteToUDPAddrPort(buffer.Bytes(), w.source)
		return err
	}
	conn, err := w.cachedConn()
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDPAddrPort(buffer.Bytes(), w.source)
	return err
}

func (w *tproxyPacketWriter) cachedConn() (*net.UDPConn, error) {
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		return nil, net.ErrClosed
	}
	if w.conn == nil {
		conn, err := w.listenPacket(w.destination)
		if err != nil {
			return nil, err
		}
		w.conn = conn
	}
	return w.conn, nil
}

func (w *tproxyPacketWriter) listenPacket(destination M.Socksaddr) (*net.UDPConn, error) {
	var listenConfig net.ListenConfig
	listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
	listenConfig.Control = control.Append(listenConfig.Control, redir.TProxyWriteBack())
	packetConn, err := w.listener.ListenPacket(listenConfig, w.ctx, "udp", destination.String())
	if err != nil {
		return nil, err
	}
	return packetConn.(*net.UDPConn), nil
}

func (w *tproxyPacketWriter) close() {
	w.access.Lock()
	defer w.access.Unlock()
	w.closed = true
	if w.conn != nil {
		w.conn.Close()
	}
}