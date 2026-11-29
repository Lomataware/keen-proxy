package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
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
		"route":{"rules":[{"action":"reject"}],"final":"direct"}%s
	}`, port, extra))
}

// An immediate routing rejection can reset a probe during Dial. Observe socket
// ownership here; the queued-client tests separately verify actual acceptance.
func tcpBound(t *testing.T, addr string) bool {
	t.Helper()
	probe, err := net.Listen("tcp", addr)
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	if err != nil {
		t.Fatalf("probe listener at %s: %v", addr, err)
	}
	probe.Close()
	return false
}

// Parking Accept leaves the socket bound until the replacement takes over.
// The OS can complete handshakes without handing traffic to the old core.
func TestGatedSwapKeepsTCPBoundDuringFinalCheck(t *testing.T) {
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	e := &Engine{}
	if _, err := e.Apply(redirectConfig(port, "")); err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !tcpBound(t, addr) {
		t.Fatal("initial inbound did not bind its port")
	}
	checks := 0
	var boundDuringFinalCheck bool
	gate := func() bool {
		checks++
		if checks == 2 {
			boundDuringFinalCheck = tcpBound(t, addr)
		}
		return true
	}
	restarted, err := e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !restarted {
		t.Fatal("changed configuration must restart the core")
	}
	if checks != 2 || !boundDuringFinalCheck {
		t.Errorf("TCP socket must remain bound through the final idle check, got %d checks", checks)
	}
	if !tcpBound(t, addr) {
		t.Error("replacement inbound did not bind its port")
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
	socket := e.inbound.listeners[0].tcp
	calls := 0
	var queued net.Conn
	var dialErr error
	gate := func() bool {
		calls++
		if calls == 1 {
			return true // idle snapshot passes; the swap proceeds to the pause
		}
		queued, dialErr = net.DialTimeout("tcp", addr, 500*time.Millisecond)
		return false // live traffic appeared; defer
	}
	_, err := e.ApplyCtx(WithRestartGate(context.Background(), gate), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`))
	if queued != nil {
		defer queued.Close()
	}
	if !errors.Is(err, ErrRestartDeferred) {
		t.Fatalf("want ErrRestartDeferred, got %v", err)
	}
	if calls != 2 || dialErr != nil {
		t.Fatalf("client could not queue on the paused TCP socket: %v (%d checks)", dialErr, calls)
	}
	if e.inbound.listeners[0].tcp != socket {
		t.Fatal("deferral replaced the TCP listener instead of resuming it")
	}
	if err := queued.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	if _, err := queued.Read(response[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("queued client did not reach the old core's reject route: %v", err)
	}
}

func TestGatedSwapAbortedDuringPreparationResumesAdmission(t *testing.T) {
	for _, name := range []string{"publication failure", "cancellation"} {
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			e := &Engine{}
			t.Cleanup(func() { e.Close() })
			if _, err := e.Apply(redirectConfig(port, "")); err != nil {
				t.Fatal(err)
			}
			_, oldCore, _ := e.Outbound("direct")
			wantErr := errors.New("publish failed")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "cancellation" {
				wantErr = context.Canceled
			}
			var client net.Conn
			changed := redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`)
			restarted, err := e.ApplyPrepared(WithRestartGate(ctx, func() bool { return true }), changed, func() error {
				// Queue a TCP connection on the same socket while Accept is parked.
				var err error
				client, err = net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					return err
				}
				if name == "cancellation" {
					cancel()
					return nil
				}
				return wantErr
			})
			if client != nil {
				defer client.Close()
			}
			if restarted || !errors.Is(err, wantErr) || errors.Is(err, ErrRestartDeferred) || oldCore.Err() != nil {
				t.Fatalf("aborted preparation replaced the core: restarted=%t error=%v", restarted, err)
			}
			if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var response [1]byte
			if _, err := client.Read(response[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("queued connection did not reach the original core's reject route: %v", err)
			}
		})
	}
}

// A hook must seed selections before either a replacement or a restored core
// (whose predecessor failed and left the engine empty) admits traffic.
func TestPostStartHookRunsBeforeAdmission(t *testing.T) {
	for _, running := range []bool{false, true} {
		name := "empty engine"
		if running {
			name = "replacement"
		}
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			e := &Engine{}
			defer e.Close()
			if running {
				if _, err := e.Apply(redirectConfig(port, "")); err != nil {
					t.Fatal(err)
				}
			}
			hookRan := false
			var boundDuringHook bool
			hook := func(func(string, string) bool) {
				hookRan = true
				boundDuringHook = tcpBound(t, addr)
			}
			if _, err := e.ApplyCtx(WithPostStartHook(context.Background(), hook), redirectConfig(port, `,"dns":{"servers":[{"type":"local","tag":"d"}]}`)); err != nil {
				t.Fatal(err)
			}
			if !hookRan || boundDuringHook {
				t.Fatalf("binding must wait for the hook, ran = %v, bound = %v", hookRan, boundDuringHook)
			}
			if !tcpBound(t, addr) {
				t.Error("replacement inbound did not bind after the hook")
			}
		})
	}
}
