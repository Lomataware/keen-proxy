package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func redirectConfig(port int, extra string) []byte {
	return []byte(fmt.Sprintf(`{
		"log":{"disabled":true},
		"inbounds":[{"type":"redirect","tag":"tcp-in","listen":"127.0.0.1","listen_port":%d}],
		"outbounds":[{"type":"direct","tag":"direct"}],
		"route":{"final":"direct"}%s
	}`, port, extra))
}

func dialOK(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// The final idle check runs after the old core stops admitting new flows, so
// a connection arriving during the swap cannot be torn down by it: it is
// refused while admission is paused and accepted again once the swap lands.
func TestGatedSwapPausesAdmissionBeforeFinalCheck(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	e := &Engine{}
	if _, err := e.Apply(redirectConfig(port, "")); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !dialOK(addr) {
		t.Fatal("initial inbound is not accepting")
	}
	var dialDuringFinalCheck bool
	gate := func() bool {
		// The pre-check runs before the pause; the final check runs after it.
		dialDuringFinalCheck = dialOK(addr)
		return true
	}
	restarted, err := e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !restarted {
		t.Fatal("changed configuration must restart the core")
	}
	if dialDuringFinalCheck {
		t.Error("admission must be paused while the final idle check runs")
	}
	if !dialOK(addr) {
		t.Error("the replacement instance must admit traffic after the swap")
	}
}

// When the final check finds live traffic, the swap defers and the old core
// resumes admission instead of staying deaf.
func TestGatedSwapDeferralResumesAdmission(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	e := &Engine{}
	if _, err := e.Apply(redirectConfig(port, "")); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	calls := 0
	var dialDuringPause bool
	gate := func() bool {
		calls++
		if calls == 1 {
			return true // idle snapshot passes; the swap proceeds to the pause
		}
		dialDuringPause = dialOK(addr)
		return false // live traffic appeared; defer
	}
	_, err := e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	if !errors.Is(err, ErrRestartDeferred) {
		t.Fatalf("want ErrRestartDeferred, got %v", err)
	}
	if dialDuringPause {
		t.Error("admission must be paused during the drain and final check")
	}
	if !dialOK(addr) {
		t.Error("the old core must resume admission after a deferral")
	}
}

// A post-start hook seeds selections before the replacement core admits its
// first connection.
func TestPostStartHookRunsBeforeAdmission(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	e := &Engine{}
	if _, err := e.Apply(redirectConfig(port, "")); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	hookRan := false
	var dialDuringHook bool
	hook := func(switchGroup func(string, string) bool) {
		hookRan = true
		dialDuringHook = dialOK(addr)
	}
	if _, err := e.ApplyCtx(WithPostStartHook(context.Background(), hook), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`)); err != nil {
		t.Fatal(err)
	}
	if !hookRan {
		t.Fatal("post-start hook did not run")
	}
	if dialDuringHook {
		t.Error("traffic must not be admitted before the post-start hook completes")
	}
	if !dialOK(addr) {
		t.Error("admission must resume after the hook")
	}
}