package engine

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Reuse sing-box's socket setup (including interface, namespace and tproxy
// options) but own the read loops so TCP can park on the same socket after
// handing off its last successful Accept.
type gatedListener struct {
	options listener.Options
	barrier *admissionBarrier
	packet  func(*listener.Listener, []byte, []byte, M.Socksaddr)
	tcp     *listener.Listener
	accept  tcpAcceptLoop
	udp     *listener.Listener
	udpAddr M.Socksaddr
	udpDone chan struct{}
}

type deadlineListener interface {
	net.Listener
	SetDeadline(time.Time) error
}

type tcpPause struct {
	parked chan struct{}
	resume chan struct{}
}

type tcpAcceptLoop struct {
	socket deadlineListener
	stop   chan struct{}
	done   chan struct{}
	pauses chan tcpPause
	resume chan struct{} // owned by the engine's lifecycle goroutine
}

func newTCPAcceptLoop(socket deadlineListener) tcpAcceptLoop {
	return tcpAcceptLoop{
		socket: socket,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		pauses: make(chan tcpPause, 1),
	}
}

func (a *tcpAcceptLoop) pause() error {
	if a.socket == nil || a.resume != nil {
		return nil
	}
	// Interrupt a blocked Accept without closing the listening socket. An
	// Accept that wins this race is still counted before the loop parks.
	if err := a.socket.SetDeadline(time.Now()); err != nil {
		if errors.Is(err, net.ErrClosed) {
			<-a.done
			return nil
		}
		return err
	}
	p := tcpPause{parked: make(chan struct{}), resume: make(chan struct{})}
	select {
	case <-a.done:
		return nil
	case a.pauses <- p:
	}
	select {
	case <-p.parked:
		a.resume = p.resume
	case <-a.done:
	}
	return nil
}

func (a *tcpAcceptLoop) unpause() error {
	if a.resume == nil {
		return nil
	}
	if err := a.socket.SetDeadline(time.Time{}); err != nil {
		return err
	}
	close(a.resume)
	a.resume = nil
	return nil
}

func (a *tcpAcceptLoop) park(p tcpPause) bool {
	close(p.parked)
	select {
	case <-a.stop:
		return false
	case <-p.resume:
		return true
	}
}

func (l *gatedListener) start() error {
	if l.tcp == nil && slices.Contains(l.options.Network, N.NetworkTCP) {
		socket := listener.New(l.options)
		tcp, err := socket.ListenTCP()
		if err != nil {
			return err
		}
		// Both ListenConfig.Listen and the pinned TFO implementation return
		// *net.TCPListener for TCP, including via the namespace wrapper.
		tcpSocket, ok := tcp.(*net.TCPListener)
		if !ok {
			return errors.Join(errors.New("interception TCP listener does not support accept deadlines"), socket.Close())
		}
		l.tcp = socket
		l.accept = newTCPAcceptLoop(tcpSocket)
		go l.loopTCP(func(conn net.Conn, a *admission) {
			go l.routeTCP(conn, a)
		})
	}
	if l.udp == nil && slices.Contains(l.options.Network, N.NetworkUDP) {
		socket := listener.New(l.options)
		if _, err := socket.ListenUDP(); err != nil {
			return errors.Join(err, l.stopTCP())
		}
		l.udp = socket
		// UDP stays bound across pauses; packet handlers can use this
		// address without reading mutable listener state during shutdown.
		l.udpAddr = socket.UDPAddr()
		l.udpDone = make(chan struct{})
		go l.loopUDP(socket, l.udpDone)
	}
	return nil
}

func (l *gatedListener) stopTCP() error {
	if l.tcp == nil {
		return nil
	}
	close(l.accept.stop)
	err := l.tcp.Close()
	<-l.accept.done
	l.tcp = nil
	return err
}

func (l *gatedListener) close() error {
	err := l.stopTCP()
	if l.udp != nil {
		err = errors.Join(err, l.udp.Close())
		<-l.udpDone
		l.udp = nil
	}
	return err
}

func (l *gatedListener) loopTCP(handoff func(net.Conn, *admission)) {
	a := &l.accept
	defer close(a.done)
	var retry time.Duration
	for {
		select {
		case <-a.stop:
			return
		case p := <-a.pauses:
			if !a.park(p) {
				return
			}
		default:
		}
		conn, err := a.socket.Accept()
		if err == nil {
			retry = 0
			handoff(conn, l.barrier.admitTCP())
			continue
		}
		select {
		case <-a.stop:
			return
		default:
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// SetDeadline can wake Accept before the pause request arrives.
			select {
			case <-a.stop:
				return
			case p := <-a.pauses:
				if !a.park(p) {
					return
				}
			}
			continue
		}
		if failure, ok := err.(net.Error); ok && failure.Temporary() {
			if retry == 0 {
				retry = 5 * time.Millisecond
			} else {
				retry = min(retry*2, time.Second)
			}
			l.options.Logger.Error(err, ", retrying in ", retry)
			timer := time.NewTimer(retry)
			select {
			case <-a.stop:
				timer.Stop()
				return
			case p := <-a.pauses:
				timer.Stop()
				if !a.park(p) {
					return
				}
			case <-timer.C:
			}
			continue
		}
		a.socket.Close()
		l.options.Logger.Error("tcp listener closed: ", err)
		return
	}
}

func (l *gatedListener) routeTCP(conn net.Conn, a *admission) {
	ctx := context.WithValue(log.ContextWithNewID(l.options.Context), admissionKey{}, a)
	metadata := adapter.InboundContext{
		InboundDetour:     l.options.Listen.Detour,
		Source:            M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap(),
		OriginDestination: M.SocksaddrFromNet(conn.LocalAddr()).Unwrap(),
	}
	l.options.Logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
	l.options.ConnectionHandler.NewConnection(ctx, conn, metadata, a.closed)
}

func (l *gatedListener) loopUDP(socket *listener.Listener, done chan<- struct{}) {
	defer close(done)
	udp := socket.UDPConn()
	buffer := buf.NewPacket()
	defer buffer.Release()
	packet := buffer.FreeBytes()
	var oob [1024]byte
	for {
		n, oobN, _, source, err := udp.ReadMsgUDPAddrPort(packet, oob[:])
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				udp.Close()
				l.options.Logger.Error("udp listener closed: ", err)
			}
			return
		}
		l.packet(socket, packet[:n], oob[:oobN], M.SocksaddrFromNetIP(source).Unwrap())
	}
}
