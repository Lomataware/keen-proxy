package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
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

// The interception inbounds below adapt sing-box's GPLv3 redirect and tproxy
// protocols. Their listeners can pause new admissions without tearing down
// established flows or UDP NAT state.
type inboundStateKey struct{}

// The engine serializes the listener lifecycle, including scope cleanup.
type inboundState struct {
	held      bool
	barrier   *admissionBarrier
	listeners []*gatedListener
}

func newInboundState(held bool) *inboundState {
	return &inboundState{held: held, barrier: &admissionBarrier{udpHeld: held}}
}

func (s *inboundState) start(l *gatedListener, scope *adapter.Scope) error {
	if !s.held {
		if err := l.start(); err != nil {
			return err
		}
	}
	s.listeners = append(s.listeners, l)
	scope.Add(l.close)
	return nil
}

func (s *inboundState) pause() error {
	s.held = true
	// Existing NAT mappings keep receiving UDP; only Prepare for a new
	// mapping is held. Park TCP accept loops before inspecting pending flows.
	s.barrier.holdUDP(true)
	for _, l := range s.listeners {
		if err := l.accept.pause(); err != nil {
			return err
		}
	}
	return nil
}

// activate starts a replacement's listeners. Resuming the old instance
// instead unparks its accept loops, with no new bind.
func (s *inboundState) activate() error {
	for _, l := range s.listeners {
		if err := l.start(); err != nil {
			return err
		}
	}
	return s.resume()
}

func (s *inboundState) resume() error {
	var err error
	for _, l := range s.listeners {
		if resumeErr := l.accept.unpause(); resumeErr != nil {
			err = errors.Join(err, resumeErr)
		}
	}
	s.held = false
	s.barrier.holdUDP(false)
	return err
}

func registerGatedInbounds(registry *inbound.Registry) {
	inbound.Register[option.RedirectInboundOptions](registry, C.TypeRedirect, newGatedRedirect)
	inbound.Register[option.TProxyInboundOptions](registry, C.TypeTProxy, newGatedTProxy)
}

func gatedState(ctx context.Context) *inboundState {
	state, _ := ctx.Value(inboundStateKey{}).(*inboundState)
	if state == nil {
		return newInboundState(false)
	}
	return state
}

// gatedRedirect intercepts TCP like sing-box's redirect inbound.
type gatedRedirect struct {
	inbound.Adapter
	router   adapter.Router
	logger   log.ContextLogger
	listener gatedListener
	state    *inboundState
}

func newGatedRedirect(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.RedirectInboundOptions) (adapter.Inbound, error) {
	state := gatedState(ctx)
	g := &gatedRedirect{
		Adapter: inbound.NewAdapter(C.TypeRedirect, tag),
		router:  router,
		logger:  logger,
		state:   state,
	}
	g.listener = gatedListener{
		options: listener.Options{
			Context:           ctx,
			Logger:            logger,
			Network:           []string{N.NetworkTCP},
			Listen:            options.ListenOptions,
			ConnectionHandler: g,
		},
		barrier: state.barrier,
	}
	return g, nil
}

func (g *gatedRedirect) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	return g.state.start(&g.listener, scope)
}

func (g *gatedRedirect) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	destination, err := control.GetOriginalDestination(conn)
	if err != nil {
		conn.Close()
		if onClose != nil {
			onClose(err)
		}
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
// inbound. UDP's native NAT mapping and write-back sockets survive a pause.
type gatedTProxy struct {
	inbound.Adapter
	ctx        context.Context
	router     adapter.Router
	logger     log.ContextLogger
	listener   gatedListener
	udpNat     *tun.UDPNat
	udpTimeout time.Duration
	state      *inboundState
}

func newGatedTProxy(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TProxyInboundOptions) (adapter.Inbound, error) {
	state := gatedState(ctx)
	t := &gatedTProxy{
		Adapter: inbound.NewAdapter(C.TypeTProxy, tag),
		ctx:     ctx,
		router:  router,
		logger:  logger,
		state:   state,
	}
	t.udpTimeout = time.Duration(options.UDPTimeout)
	if t.udpTimeout == 0 {
		t.udpTimeout = C.UDPTimeout
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	t.udpNat = tun.NewUDPNat(tun.UDPNatOptions{
		Handler:         t,
		Prepare:         t.preparePacketConnection,
		Timeout:         t.udpTimeout,
		Mapping:         tun.NATMapping(options.UDPMapping),
		Filtering:       tun.NATFiltering(options.UDPFiltering),
		MaxSize:         options.UDPNATMax,
		InterfaceFinder: networkManager.InterfaceFinder(),
	})
	t.listener = gatedListener{
		options: listener.Options{
			Context:           ctx,
			Logger:            logger,
			Network:           options.Network.Build(),
			Listen:            options.ListenOptions,
			ConnectionHandler: t,
			TProxy:            true,
		},
		barrier: state.barrier,
		packet:  t.newPacket,
	}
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
	return t.state.start(&t.listener, scope)
}

func (t *gatedTProxy) InterfaceUpdated(ctx context.Context) {
	t.udpNat.Purge()
}

func (t *gatedTProxy) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Destination = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *gatedTProxy) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	a := admissionFrom(ctx)
	if err := ctx.Err(); err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	if !a.claimUDP() {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	var metadata adapter.InboundContext
	metadata.Inbound = t.Tag()
	metadata.InboundType = t.Type()
	metadata.Source = source
	metadata.Destination = destination
	metadata.OriginDestination = t.listener.udpAddr
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *gatedTProxy) newPacket(socket *listener.Listener, packet, oob []byte, source M.Socksaddr) {
	destination, err := redir.GetOriginalDestinationFromOOB(oob)
	if err != nil {
		t.logger.Warn("process packet from ", source, ": get tproxy destination: ", err)
		return
	}
	t.udpNat.NewPacket([][]byte{packet}, source, M.SocksaddrFromNetIP(destination), socket)
}

func (t *gatedTProxy) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	socket := userData.(*listener.Listener)
	a := t.state.barrier.admitUDP(t.udpTimeout)
	if a == nil {
		return false, nil, nil, nil
	}
	ctx := log.ContextWithNewID(t.ctx)
	writer := &tproxyPacketWriter{
		ctx:         ctx,
		listener:    socket,
		source:      source.AddrPort(),
		destination: destination,
		admission:   a,
	}
	return true, context.WithValue(ctx, admissionKey{}, a), writer, writer.close
}

// tproxyPacketWriter writes replies back through a tproxy-marked socket,
// adapted from sing-box's tproxy inbound.
type tproxyPacketWriter struct {
	ctx         context.Context
	listener    *listener.Listener
	source      netip.AddrPort
	destination M.Socksaddr
	admission   *admission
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

func (w *tproxyPacketWriter) close(error) {
	w.access.Lock()
	if w.closed {
		w.access.Unlock()
		return
	}
	w.closed = true
	if w.conn != nil {
		w.conn.Close()
	}
	w.access.Unlock()
	w.admission.release()
}
