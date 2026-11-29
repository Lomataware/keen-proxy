package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/api"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

func TestStartupStateRequiresAnActiveDaemonOrAPIBindWhenParked(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { occupied.Close() })

	for _, tc := range []struct {
		name       string
		addr       string
		mode       string
		listenFail bool
	}{
		{name: "parked and bound", addr: "127.0.0.1:0", mode: "management-only"},
		{name: "parked but cannot bind", addr: occupied.Addr().String(), mode: "management-only", listenFail: true},
		{name: "active even if API cannot bind", addr: occupied.Addr().String(), mode: "active", listenFail: true},
		{name: "bound without startup outcome", addr: "127.0.0.1:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &model.Config{API: model.API{Listen: tc.addr, TokenFile: filepath.Join(dir, "token")}}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			path := filepath.Join(dir, "startup-state")
			state := make(chan string, 1)
			listening := make(chan context.Context, 1)
			if tc.mode != "" {
				state <- tc.mode
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			called := false
			err := serveAPI(ctx, cfg, api.NewDemo(cfg), nil, log, func(apiCtx context.Context) {
				called = true
				listening <- apiCtx
				if tc.mode == "" {
					cancel()
				}
				publishStartupState(ctx, state, listening, path, log)
				cancel()
			})
			if (err != nil) != tc.listenFail || called == tc.listenFail {
				t.Fatalf("serveAPI: error = %v, listening callback called = %t", err, called)
			}
			if tc.listenFail {
				if tc.mode != "active" {
					cancel()
				}
				publishStartupState(ctx, state, listening, path, log)
			}
			got, err := os.ReadFile(path)
			if tc.mode == "active" || (tc.mode == "management-only" && !tc.listenFail) {
				if want := fmt.Sprintf("%s %d\n", tc.mode, os.Getpid()); err != nil || string(got) != want {
					t.Fatalf("startup state = %q, %v; want %q", got, err, want)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("unexpected startup state = %q, %v", got, err)
			}
		})
	}
}

func TestNewAPITokenIsNotLogged(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg := &model.Config{}
	cfg.API.Listen = occupied.Addr().String()
	cfg.API.TokenFile = filepath.Join(t.TempDir(), "token")
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	// Token creation runs before bind. A held port exercises that branch
	// without starting an HTTP server.
	if err := serveAPI(t.Context(), cfg, api.NewDemo(cfg), nil, log, nil); err == nil {
		t.Fatal("occupied API listener unexpectedly started")
	}
	raw, err := os.ReadFile(cfg.API.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || !strings.Contains(logs.String(), "login token created") {
		t.Fatal("token creation did not complete")
	}
	if strings.Contains(logs.String(), token) {
		t.Fatal("login token was logged")
	}
}

func TestDryRunPropagatesProtectedPrefixes(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	raw := []byte("dns: {upstreams: [\"https://1.1.1.1/dns-query\"]}\n" +
		"networks:\n  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: direct}\n")
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	protected := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.7/32")}
	out, err := dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{ProtectedPrefixes: protected}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Plan.ProtectedPrefixes, protected) {
		t.Fatalf("ProtectedPrefixes = %v, want %v", out.Plan.ProtectedPrefixes, protected)
	}
	rules := out.Plan.Render()
	for _, prefix := range protected {
		if !strings.Contains(rules, "-d "+prefix.String()+" -j RETURN") {
			t.Errorf("dry-run plan lost protected destination %s:\n%s", prefix, rules)
		}
	}
}

func TestDryRunReportsProtectedPrefixReadFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	readErr := errors.New("route feed unavailable")
	_, err := dryRunOutput(configPath, filepath.Join(dir, "arp"), filepath.Join(dir, "rule-sets"), func(model.LAN) (netfilter.Topology, error) {
		return netfilter.Topology{}, readErr
	})
	if !errors.Is(err, readErr) {
		t.Fatalf("dry-run must propagate protected prefix read failures: %v", err)
	}
}
