package engine

import (
	"context"
	"errors"
	"testing"
)

func TestRestartGateDefersWhenTrafficAppears(t *testing.T) {
	var core Engine
	t.Cleanup(func() { _ = core.Close() })
	raw := func(tag string) []byte {
		return []byte(`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"` + tag + `"}]}`)
	}
	if _, err := core.Apply(raw("first")); err != nil {
		t.Fatal(err)
	}
	// A busy gate aborts the swap after the new instance was built, keeping
	// the old core and its flows alive.
	gated := WithRestartGate(context.Background(), func() bool { return false })
	if _, err := core.ApplyCtx(gated, raw("second")); !errors.Is(err, ErrRestartDeferred) {
		t.Fatalf("busy gate must defer the restart, got %v", err)
	}
	if _, _, ok := core.Outbound("first"); !ok {
		t.Error("deferred restart closed the old instance")
	}
	if _, _, ok := core.Outbound("second"); ok {
		t.Error("deferred restart started the new instance")
	}
	// An idle gate lets the same swap proceed.
	idle := WithRestartGate(context.Background(), func() bool { return true })
	restarted, err := core.ApplyCtx(idle, raw("second"))
	if err != nil || !restarted {
		t.Fatalf("idle gate must allow the restart: restarted=%v err=%v", restarted, err)
	}
	if _, _, ok := core.Outbound("second"); !ok {
		t.Error("new instance missing after gated restart")
	}
	// Identical bytes never restart, even with a busy gate.
	if restarted, err := core.ApplyCtx(gated, raw("second")); err != nil || restarted {
		t.Fatalf("unchanged config must not restart: restarted=%v err=%v", restarted, err)
	}
}