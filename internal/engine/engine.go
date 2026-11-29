// Package engine manages sing-box inside the keenproxy process.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

// ErrRestartDeferred reports that a gated restart was aborted because live
// traffic appeared while the new instance was being prepared. The running
// instance is left untouched.
var ErrRestartDeferred = errors.New("engine restart deferred: live traffic appeared")

type restartGateKey struct{}

// WithRestartGate attaches a gate that ApplyCtx consults immediately before
// closing the old instance. Returning false aborts the restart with
// ErrRestartDeferred, so a refresh never closes flows that started while the
// new core was being built.
func WithRestartGate(ctx context.Context, gate func() bool) context.Context {
	return context.WithValue(ctx, restartGateKey{}, gate)
}

func restartGate(ctx context.Context) func() bool {
	gate, _ := ctx.Value(restartGateKey{}).(func() bool)
	return gate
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
}

// Apply starts sing-box or restarts it when configuration changes. It reports
// whether a new instance was started.
func (e *Engine) Apply(config []byte) (bool, error) {
	return e.ApplyCtx(context.Background(), config)
}

// ApplyCtx is Apply with a caller context that may carry a restart gate.
func (e *Engine) ApplyCtx(callCtx context.Context, config []byte) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box != nil && bytes.Equal(e.current, config) {
		return false, nil
	}
	ctx, cancel := context.WithCancel(Context(context.Background()))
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
		instance.Router().AppendTracker(e.Tracker)
	}
	// Re-check the idle gate as late as possible: flows admitted while the
	// new instance was being built must not be closed by this swap.
	if e.box != nil {
		if gate := restartGate(callCtx); gate != nil && !gate() {
			instance.Close()
			cancel()
			return false, ErrRestartDeferred
		}
	}
	// Close the old instance first because both instances bind the same ports.
	e.closeLocked()
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return false, fmt.Errorf("start sing-box: %w", err)
	}
	e.ctx, e.cancel, e.box, e.current = ctx, cancel, instance, config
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
	e.box, e.current = nil, nil
	return err
}

// Outbound returns a running outbound or endpoint by tag, with the engine
// context required to dial through it.
func (e *Engine) Outbound(tag string) (adapter.Outbound, context.Context, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box == nil {
		return nil, nil, false
	}
	o, ok := e.box.Outbound().Outbound(tag)
	return o, e.ctx, ok
}

// Select switches group to outbound tag. Existing selector connections close
// when interrupt_exist_connections is enabled in configuration.
func (e *Engine) Select(group, tag string) bool {
	o, _, ok := e.Outbound(group)
	if !ok {
		return false
	}
	s, ok := o.(interface{ SelectOutbound(string) bool })
	return ok && s.SelectOutbound(tag)
}
