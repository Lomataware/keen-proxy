// Package engine manages sing-box inside the keenproxy process.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

// ErrRestartDeferred reports that a gated restart was aborted because live
// traffic appeared while the new instance was being prepared. The running
// instance is left untouched.
var ErrRestartDeferred = errors.New("engine restart deferred: live traffic appeared")

// admissionDrainTimeout bounds how long a gated swap waits for flows accepted
// before the pause to register with the tracker. Rejected flows never
// register; the final idle check still runs after the timeout.
const admissionDrainTimeout = 500 * time.Millisecond

type restartGateKey struct{}

// WithRestartGate attaches a gate that ApplyCtx consults before closing the
// old instance. Returning false aborts the restart with ErrRestartDeferred,
// so a refresh never closes flows that started while the new core was being
// built. With a gate, the old core also stops admitting new flows and drains
// in-flight admissions before the final check, closing the race between the
// idle snapshot and the swap.
func WithRestartGate(ctx context.Context, gate func() bool) context.Context {
	return context.WithValue(ctx, restartGateKey{}, gate)
}

func restartGate(ctx context.Context) func() bool {
	gate, _ := ctx.Value(restartGateKey{}).(func() bool)
	return gate
}

// PostStartHook runs after a replacement instance starts but before it admits
// traffic, so runtime selections can be seeded ahead of the first connection.
// The engine mutex is held; switchGroup selects without re-locking it.
type PostStartHook func(switchGroup func(group, tag string) bool)

type postStartHookKey struct{}

// WithPostStartHook attaches a hook invoked before the new instance admits
// traffic. The caller must already hold the daemon lock the hook needs.
func WithPostStartHook(ctx context.Context, hook PostStartHook) context.Context {
	return context.WithValue(ctx, postStartHookKey{}, hook)
}

func postStartHook(ctx context.Context) PostStartHook {
	hook, _ := ctx.Value(postStartHookKey{}).(PostStartHook)
	return hook
}

// Engine owns the embedded sing-box instance and serializes lifecycle operations.
type Engine struct {
	// Tracker receives every routed connection for UI statistics.
	Tracker adapter.ConnectionTracker
	// LogOutput redirects sing-box logs from stderr to a file or /dev/fd/N.
	LogOutput string

	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	box     *box.Box
	current []byte
	inbound *inboundState
	barrier admissionBarrier
}

// Apply starts sing-box or restarts it when configuration changes. It reports
// whether a new instance was started.
func (e *Engine) Apply(config []byte) (bool, error) {
	return e.ApplyCtx(context.Background(), config)
}

// ApplyCtx is Apply with a caller context that may carry a restart gate and a
// post-start hook.
func (e *Engine) ApplyCtx(callCtx context.Context, config []byte) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box != nil && bytes.Equal(e.current, config) {
		return false, nil
	}
	// A replacement instance starts with admission held until selections are
	// seeded; the first instance starts normally.
	state := &inboundState{held: e.box != nil}
	ctx, cancel := context.WithCancel(Context(context.Background()))
	ctx = context.WithValue(ctx, inboundStateKey{}, state)
	ctx = context.WithValue(ctx, admissionBarrierKey{}, &e.barrier)
	opts, err := decodeOptions(ctx, config)
	if err != nil {
		cancel()
		return false, fmt.Errorf("sing-box configuration: %w", err)
	}
	if e.LogOutput != "" {
		if opts.Log == nil {
			opts.Log = &option.LogOptions{}
		}
		opts.Log.Output = e.LogOutput
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return false, fmt.Errorf("create sing-box: %w", err)
	}
	if e.Tracker != nil {
		instance.Router().AppendTracker(&drainTracker{ConnectionTracker: e.Tracker, barrier: &e.barrier})
	}
	if e.box != nil {
		gate := restartGate(callCtx)
		if gate != nil && !gate() {
			instance.Close()
			cancel()
			return false, ErrRestartDeferred
		}
		if gate != nil {
			// Stop new admissions on the old core, let already-accepted flows
			// register with the tracker, then re-check idleness. Established
			// flows keep running through the pause; only new connections wait.
			e.inbound.pause()
			// Accepted connections run their handler in a fresh goroutine; give
			// the scheduler a moment to start them before counting in-flight.
			time.Sleep(2 * time.Millisecond)
			e.barrier.drained(callCtx, admissionDrainTimeout)
			if !gate() {
				if err := e.inbound.resume(); err != nil {
					e.closeLocked()
					instance.Close()
					cancel()
					return false, fmt.Errorf("resume interception listeners: %w", err)
				}
				instance.Close()
				cancel()
				return false, ErrRestartDeferred
			}
		}
	}
	// Close the old instance first because both instances bind the same ports.
	e.closeLocked()
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return false, fmt.Errorf("start sing-box: %w", err)
	}
	e.ctx, e.cancel, e.box, e.current, e.inbound = ctx, cancel, instance, config, state
	if hook := postStartHook(callCtx); hook != nil {
		hook(e.selectLocked)
	}
	if state.isHeld() {
		if err := state.resume(); err != nil {
			e.closeLocked()
			return false, fmt.Errorf("start interception listeners: %w", err)
		}
	}
	return true, nil
}

// Close stops the current instance and cancels its engine context.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeLocked()
}

// closeLocked releases instance resources while the engine mutex is held.
func (e *Engine) closeLocked() error {
	if e.box == nil {
		return nil
	}
	err := e.box.Close()
	e.cancel()
	e.box, e.current, e.inbound = nil, nil, nil
	return err
}

// Outbound returns a running outbound or endpoint by tag, with the engine
// context required to dial through it.
func (e *Engine) Outbound(tag string) (adapter.Outbound, context.Context, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.outboundLocked(tag)
}

func (e *Engine) outboundLocked(tag string) (adapter.Outbound, context.Context, bool) {
	if e.box == nil {
		return nil, nil, false
	}
	o, ok := e.box.Outbound().Outbound(tag)
	return o, e.ctx, ok
}

// Select switches group to outbound tag. Existing selector connections close
// when interrupt_exist_connections is enabled in configuration.
func (e *Engine) Select(group, tag string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.selectLocked(group, tag)
}

// selectLocked switches a selector while the engine mutex is already held.
func (e *Engine) selectLocked(group, tag string) bool {
	o, _, ok := e.outboundLocked(group)
	if !ok {
		return false
	}
	s, ok := o.(interface{ SelectOutbound(string) bool })
	return ok && s.SelectOutbound(tag)
}