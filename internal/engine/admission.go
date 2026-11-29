package engine

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

type admissionKey struct{}

// admissionBarrier belongs to one instance. It counts flows between ingress
// and tracker registration (or closure if they do not reach the tracker).
// Wait is valid after TCP accept loops have joined and new UDP flows are held.
type admissionBarrier struct {
	mu      sync.Mutex
	pending int
	udpHeld bool
	empty   chan struct{}
}

func (b *admissionBarrier) holdUDP(hold bool) {
	b.mu.Lock()
	b.udpHeld = hold
	b.mu.Unlock()
}

func (b *admissionBarrier) admitTCP() *admission {
	b.mu.Lock()
	b.pending++
	b.mu.Unlock()
	a := &admission{barrier: b}
	a.state.Store(admissionClaimed)
	return a
}

func (b *admissionBarrier) admitUDP(timeout time.Duration) *admission {
	b.mu.Lock()
	if b.udpHeld {
		b.mu.Unlock()
		return nil
	}
	b.pending++
	b.mu.Unlock()
	a := &admission{barrier: b}
	// sing-tun can discard a just-prepared NAT session before starting its
	// handler, without calling onClose. Retire only unclaimed handoffs at the
	// NAT idle timeout; an expired handoff cannot start routing later.
	a.timer = time.AfterFunc(timeout, a.expire)
	return a
}

func (b *admissionBarrier) release() {
	b.mu.Lock()
	b.pending--
	if b.pending == 0 && b.empty != nil {
		close(b.empty)
		b.empty = nil
	}
	b.mu.Unlock()
}

func (b *admissionBarrier) wait(ctx context.Context, timeout time.Duration) error {
	b.mu.Lock()
	if b.pending == 0 {
		b.mu.Unlock()
		return ctx.Err()
	}
	if b.empty == nil {
		b.empty = make(chan struct{})
	}
	empty := b.empty
	b.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-empty:
		return ctx.Err()
	case <-timer.C:
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrRestartDeferred
	}
}

const (
	admissionAwaitingUDP = iota
	admissionClaimed
	admissionReleased
)

type admission struct {
	barrier *admissionBarrier
	state   atomic.Uint32
	timer   *time.Timer
}

func admissionFrom(ctx context.Context) *admission {
	a, _ := ctx.Value(admissionKey{}).(*admission)
	return a
}

func (a *admission) claimUDP() bool {
	if !a.state.CompareAndSwap(admissionAwaitingUDP, admissionClaimed) {
		return false
	}
	a.timer.Stop()
	return true
}

func (a *admission) expire() {
	if a.state.CompareAndSwap(admissionAwaitingUDP, admissionReleased) {
		a.barrier.release()
	}
}

func (a *admission) release() {
	if a == nil {
		return
	}
	if previous := a.state.Swap(admissionReleased); previous != admissionReleased {
		if previous == admissionAwaitingUDP {
			a.timer.Stop()
		}
		a.barrier.release()
	}
}

func (a *admission) closed(error) { a.release() }

// The idle gate may run as soon as the last admission is released; publish
// to the real tracker first. Context identity excludes unrelated inbounds.
type drainTracker struct {
	adapter.ConnectionTracker
}

func (t *drainTracker) RoutedConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	conn = t.ConnectionTracker.RoutedConnection(ctx, conn, m, rule, out)
	admissionFrom(ctx).release()
	return conn
}

func (t *drainTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) N.PacketConn {
	conn = t.ConnectionTracker.RoutedPacketConnection(ctx, conn, m, rule, out)
	admissionFrom(ctx).release()
	return conn
}
