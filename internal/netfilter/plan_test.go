package netfilter

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func testPlan(mode model.InterceptMode) Plan {
	return Plan{
		Mode: mode, Interfaces: []string{"br0"}, DNSPort: 5354, TCPPort: 7901, UDPPort: 7902, FWMark: 0x2000,
		Sources:  []netip.Prefix{netip.MustParsePrefix("192.168.7.104/32")},
		Excluded: []netip.Addr{netip.MustParseAddr("192.168.7.88")},
		Bypass:   []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
	}
}

func TestRenderTProxy(t *testing.T) {
	want := `*nat
:KEENPROXY_DNS - [0:0]
:KEENPROXY_TCP - [0:0]
-A KEENPROXY_DNS -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_DNS -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5354
-A KEENPROXY_TCP -d 192.168.0.0/16 -j RETURN
-A KEENPROXY_TCP -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_TCP -p tcp -m tcp --dport 53 -j RETURN
-A KEENPROXY_TCP -i br0 -s 192.168.7.104/32 -p tcp -j REDIRECT --to-ports 7901
COMMIT
*mangle
:KEENPROXY_UDP - [0:0]
-A KEENPROXY_UDP -d 192.168.0.0/16 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 53 -j RETURN
-A KEENPROXY_UDP -p udp -m udp --dport 443 -j RETURN
-A KEENPROXY_UDP -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_UDP -i br0 -s 192.168.7.104/32 -p udp -j TPROXY --on-port 7902 --on-ip 127.0.0.1 --tproxy-mark 0x2000/0x2000
COMMIT
*filter
:KEENPROXY_QUIC - [0:0]
:KEENPROXY_DNS_GUARD - [0:0]
-A KEENPROXY_QUIC -s 192.168.7.88/32 -j RETURN
-A KEENPROXY_QUIC -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
COMMIT
`
	if got := testPlan(model.InterceptTProxy).Render(); got != want {
		t.Errorf("Render() =\n%s\nwant\n%s", got, want)
	}
}

func TestRenderProtectedPrefixesReturnBeforeInterception(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.ProtectedPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			rules := p.Render()
			checks := [][2]string{{ChainTCP, "-p tcp -j REDIRECT"}, {ChainQUIC, "-p udp -m udp --dport 443 -j REJECT"}}
			if mode == model.InterceptTProxy {
				checks = append(checks, [2]string{ChainUDP, "-p udp -j TPROXY"})
			}
			for _, check := range checks {
				ret := strings.Index(rules, "-A "+check[0]+" -d 192.0.2.0/24 -j RETURN\n")
				action := strings.Index(rules, "-A "+check[0]+" -i br0 -s 192.168.7.104/32 "+check[1])
				if ret < 0 || action <= ret {
					t.Errorf("%s must return protected destinations before interception:\n%s", check[0], rules)
				}
			}
		})
	}
}

func TestRenderDNSBypassIsScopedToLANPort53(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.BlockEncryptedDNS = true
			baseline := p.Render()
			p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104")}
			dnsReturns := "-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p udp -m udp --dport 53 -j RETURN\n" +
				"-A KEENPROXY_DNS -i br0 -s 192.168.7.104/32 -p tcp -m tcp --dport 53 -j RETURN\n"
			firstDNSRule := "-A KEENPROXY_DNS "
			want := strings.Replace(baseline, firstDNSRule, dnsReturns+firstDNSRule, 1)
			if got := p.Render(); got != want {
				t.Errorf("Render() =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestRenderMultipleIngressInterfaces(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		t.Run(string(mode), func(t *testing.T) {
			p := testPlan(mode)
			p.BlockEncryptedDNS = true
			p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104")}
			single := p.Render()
			p.Interfaces = append(p.Interfaces, "wg-home")

			// Repeat only interface-scoped rule blocks, keeping every shared
			// chain, bypass, exclusion, and port return exactly where it was.
			var want, secondary strings.Builder
			for line := range strings.SplitAfterSeq(single, "\n") {
				if strings.Contains(line, " -i br0 ") {
					want.WriteString(line)
					secondary.WriteString(strings.Replace(line, " -i br0 ", " -i wg-home ", 1))
					continue
				}
				want.WriteString(secondary.String())
				secondary.Reset()
				want.WriteString(line)
			}
			if got := p.Render(); got != want.String() {
				t.Errorf("Render() =\n%s\nwant\n%s", got, want.String())
			}
		})
	}
}

func TestRenderRedirectHasNoMangle(t *testing.T) {
	p := testPlan(model.InterceptRedirect)
	got := p.Render()
	for _, bad := range []string{"*mangle", "TPROXY"} {
		if strings.Contains(got, bad) {
			t.Errorf("redirect mode must not contain %q:\n%s", bad, got)
		}
	}
	for _, j := range p.Jumps() {
		if j.Table == "mangle" {
			t.Errorf("unexpected jump %+v", j)
		}
	}
}

func TestRenderNoSourcesKeepsDNSOnly(t *testing.T) {
	p := testPlan(model.InterceptTProxy)
	p.Sources = nil
	got := p.Render()
	if strings.Contains(got, "REDIRECT --to-ports 7901") || strings.Contains(got, "TPROXY") || strings.Contains(got, "REJECT") {
		t.Errorf("traffic must not be intercepted without participants:\n%s", got)
	}
	if !strings.Contains(got, "--dport 53 -j REDIRECT --to-ports 5354") {
		t.Errorf("DNS must always be intercepted:\n%s", got)
	}
}

func TestInterfaceRuleCountMatchesRender(t *testing.T) {
	mixed := func(mode model.InterceptMode) Plan {
		p := testPlan(mode)
		p.Interfaces = []string{"br0", "wg-home"}
		p.DNSBypassSources = []netip.Addr{netip.MustParseAddr("192.168.7.104"), netip.MustParseAddr("192.168.7.105")}
		p.BlockEncryptedDNS = true
		p.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24"), netip.MustParsePrefix("198.51.100.0/24")}
		p.SourcesIngress = []IngressSource{{IP: netip.MustParseAddr("192.168.7.104"), Interface: "br0"}}
		p.ExcludedIngress = []IngressSource{{IP: netip.MustParseAddr("192.168.7.88"), Interface: "br0"}}
		return p
	}
	for _, tc := range []struct {
		name  string
		mode  model.InterceptMode
		build func(model.InterceptMode) Plan
		want  int
	}{
		{"mixed tproxy", model.InterceptTProxy, mixed, 38},
		{"mixed redirect", model.InterceptRedirect, mixed, 32},
		{"exclusions without sources", model.InterceptTProxy, func(mode model.InterceptMode) Plan {
			p := mixed(mode)
			p.Sources, p.SourcesIngress = nil, nil
			return p
		}, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.build(tc.mode)
			if got := p.InterfaceRuleCount(); got != tc.want {
				t.Errorf("InterfaceRuleCount() = %d, want %d", got, tc.want)
			}
			if got := strings.Count(p.Render(), "-i "); got != tc.want {
				t.Errorf("Render has %d interface-scoped rules, want %d", got, tc.want)
			}
		})
	}
}
