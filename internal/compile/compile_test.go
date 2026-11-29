package compile

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// Keys are valid base64 encodings of 32 zero bytes; no real keys are needed.
const testYAML = `
lan: {interface: br0, wan: eth3}
dns: {upstreams: ["https://1.1.1.1/dns-query"]}
intercept: {mode: tproxy}
connections:
  - id: fi
    type: wireguard
    wireguard:
      private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      address: ["10.13.13.2/32"]
      mtu: 1408
      peer:
        endpoint: 203.0.113.10:42820
        public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        keepalive: 25
groups:
  - {name: Foreign, target: fi, entries: ["youtube.com", "149.154.160.0/20"]}
  - {name: Ads, target: block, entries: ["ads.example.com"]}
  - {name: Bank, target: direct, entries: ["bank.ru"]}
networks:
  - {name: Home, cidr: 192.168.7.0/24, mode: split, target: fi}
clients:
  - {name: Phone, mac: "02:00:00:00:00:10", mode: full, target: fi}
  - {name: Mac, mac: "aa:bb:cc:dd:ee:01", ip: 192.168.7.88, mode: "off"}
  - {name: Offline, mac: "aa:bb:cc:dd:ee:02", mode: full, target: fi}
`

func compileWith(t *testing.T, phone string) Output {
	t.Helper()
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy", Neighbors: devices.Neighbors{
		Unique: map[string]devices.ARPBinding{"02:00:00:00:00:10": {IP: netip.MustParseAddr(phone)}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func compileTest(t *testing.T) Output { return compileWith(t, "192.168.7.104") }

func TestLocalPresetIsNotARoutingRule(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	const name = "local-preset-only.example"
	cfg.LocalPresets = []model.LocalPreset{{ID: "local-list", Name: "Local", Entries: []string{name}}}
	in := Input{Config: cfg, RuleSetDir: "/var/keenproxy"}
	local, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(local.SingBox), name) {
		t.Fatal("an uninstalled local preset changed routing")
	}
	cfg.Groups = append(cfg.Groups, model.Group{Name: "Local", Target: model.TargetBlock, Entries: cfg.LocalPresets[0].Entries})
	applied, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(applied.SingBox), name) {
		t.Fatal("copying the preset into a group did not produce a routing rule")
	}
}

// sing-box must accept the schema, tag references, and WireGuard keys.
func TestSingBoxAcceptsConfig(t *testing.T) {
	out := compileTest(t)
	dir := t.TempDir()
	for name, raw := range out.RuleSets {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config := []byte(strings.ReplaceAll(string(out.SingBox), "/var/keenproxy/", dir+"/"))
	ctx := engine.Context(context.Background())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, config)
	if err != nil {
		t.Fatalf("sing-box could not parse configuration: %v\n%s", err, out.SingBox)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("sing-box rejected configuration: %v\n%s", err, out.SingBox)
	}
	instance.Close()
}

func TestRuleOrder(t *testing.T) {
	var cfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(compileTest(t).SingBox, &cfg); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range cfg.Route.Rules {
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), `"dns-`) {
			continue
		}
		dst := r["outbound"]
		if dst == nil {
			dst = r["action"]
		}
		sets := joinField(r["rule_set"])
		if sub, ok := r["rules"].([]any); ok { // logical AND
			var parts []string
			for _, x := range sub {
				parts = append(parts, joinField(x.(map[string]any)["rule_set"]))
			}
			sets = strings.Join(parts, "&")
		}
		got = append(got, joinField(r["source_ip_cidr"])+" "+sets+" → "+dst.(string))
	}
	want := []string{
		"  → sniff",
		"  → direct",                  // ip_is_private
		" group-1 → reject",           // blocking applies to every source
		" clients-off → direct",       // Mac is excluded from routing
		" clients-full-fi → fi",       // phone: full tunnel before network rules
		" clients-split&group-0 → fi", // clients using split routing
		" clients-split&group-2 → direct",
		" clients-split → direct",
		"192.168.7.0/24 group-0 → fi", // network: matching routing group
		"192.168.7.0/24 group-2 → direct",
		"192.168.7.0/24  → direct",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rule order:\n%s\nexpected:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if cfg.Route.Final != "direct" {
		t.Errorf("final = %q", cfg.Route.Final)
	}
}

func TestPlanFromModel(t *testing.T) {
	p := compileTest(t).Plan
	src := []string{}
	for _, s := range p.Sources {
		src = append(src, s.String())
	}
	if strings.Join(src, ",") != "192.168.7.104/32,192.168.7.0/24" {
		t.Errorf("Sources = %v", src)
	}
	if len(p.Excluded) != 1 || p.Excluded[0].String() != "192.168.7.88" {
		t.Errorf("Excluded = %v", p.Excluded)
	}
	if p.DNSPort != 5354 || !slices.Equal(p.Interfaces, []string{"br0"}) {
		t.Errorf("plan: %+v", p)
	}
	found := false
	for _, b := range p.Bypass {
		if b.String() == "203.0.113.10/32" {
			found = true
		}
	}
	if !found {
		t.Error("WireGuard server address must be in Bypass")
	}
}

func TestCompileMultipleIngressInterfaces(t *testing.T) {
	yaml := strings.Replace(testYAML, "interface: br0", "interface: br0, additional_interfaces: [wg-home, br1]", 1)
	cfg, err := model.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := out.Plan.Interfaces, []string{"br0", "wg-home", "br1"}; !slices.Equal(got, want) {
		t.Errorf("Interfaces = %v, want %v", got, want)
	}
}

func TestCompileEligibleIngressScopesLearnedPolicies(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.20 0x1 0x2 02:00:00:00:00:02 * br1
`
	cfg := &model.Config{
		LAN:     model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Clients: []model.Client{{MAC: "02:00:00:00:00:02", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors, IngressInterfaces: []string{"br0"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"br0"}; !slices.Equal(out.Plan.Interfaces, want) {
		t.Fatalf("Interfaces = %v, want %v", out.Plan.Interfaces, want)
	}
	if len(out.Plan.SourcesIngress) != 0 {
		t.Fatalf("learned policy on an ineligible ingress must not install: %+v", out.Plan.SourcesIngress)
	}
	rules := out.Plan.Render()
	if strings.Contains(rules, "-i br1 ") {
		t.Fatalf("ineligible ingress received rules:\n%s", rules)
	}
	if !strings.Contains(rules, "-A "+netfilter.ChainDNS+" -i br0 -p udp") {
		t.Fatalf("eligible ingress lost DNS interception:\n%s", rules)
	}
}

func TestCompileNoEligibleIngressInstallsNothing(t *testing.T) {
	cfg := &model.Config{
		LAN:      model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Networks: []model.Network{{Name: "LAN", CIDR: "192.0.2.0/24", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	out, err := Compile(Input{Config: cfg, IngressInterfaces: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Plan.Interfaces) != 0 || out.Plan.SourceCount() == 0 {
		t.Fatalf("plan must keep source policy but no ingress: %+v", out.Plan)
	}
	rules := out.Plan.Render()
	for _, forbidden := range []string{"-i ", "KEENPROXY_DNS -i", "REDIRECT --to-ports 7901", "TPROXY"} {
		if strings.Contains(rules, forbidden) {
			t.Fatalf("empty eligible ingress rendered %q:\n%s", forbidden, rules)
		}
	}
}

func TestCompileRejectsResolvedIngressRuleOverflow(t *testing.T) {
	const mac = "02:00:00:00:00:99"
	neighbors := func(n int) devices.Neighbors {
		bindings := make([]devices.ARPBinding, n)
		for i := range bindings {
			bindings[i] = devices.ARPBinding{
				IP:        netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}),
				Interface: "br1",
			}
		}
		return devices.Neighbors{Multiple: map[string][]devices.ARPBinding{mac: bindings}}
	}
	cfg := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Networks:  []model.Network{{Name: "Home", CIDR: "10.0.0.0/8", Mode: model.ModeSplit, Target: model.TargetDirect}},
		Clients:   []model.Client{{Name: "Off", MAC: mac, Mode: model.ModeOff}},
	}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("configuration must pass the preliminary budget: %v", err)
	}

	// Multiple IPv4 addresses for one MAC on one interface stay within budget.
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors(5400)})
	if err != nil {
		t.Fatalf("plan within the budget must compile: %v", err)
	}
	if got := len(out.Plan.ExcludedIngress); got != 5400 {
		t.Fatalf("resolved exclusions were truncated: %d", got)
	}

	// The same configuration can expand past the budget after address resolution.
	if _, err := Compile(Input{Config: cfg, Neighbors: neighbors(5500)}); err == nil || !strings.Contains(err.Error(), "firewall rule budget") {
		t.Fatalf("resolved plan over the budget must be rejected: %v", err)
	}
}

func TestCompileProtectedPrefixes(t *testing.T) {
	cfg, err := model.Parse([]byte(testYAML))
	if err != nil {
		t.Fatal(err)
	}
	protected := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.80/32")}
	out, err := Compile(Input{Config: cfg, ProtectedPrefixes: protected})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Plan.ProtectedPrefixes, protected) || slices.Contains(out.Plan.Sources, protected[0]) {
		t.Fatalf("protected destinations must be independent of source policies: %+v", out.Plan)
	}
}

func TestCompileAmbiguousNeighbors(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	home := netip.MustParsePrefix("192.0.2.0/24")
	guest := netip.MustParsePrefix("198.51.100.0/24")
	homeIP := netip.MustParseAddr("192.0.2.10")
	guestIP := netip.MustParseAddr("198.51.100.20")
	offIP := netip.MustParseAddr("203.0.113.30")
	outsideIP := netip.MustParseAddr("10.0.0.40")
	staticIP := netip.MustParseAddr("192.0.2.50")
	neighbors := devices.Neighbors{Multiple: map[string][]devices.ARPBinding{mac: {
		{IP: outsideIP, Interface: "br0"},
		{IP: homeIP, Interface: "br0"},
		{IP: guestIP, Interface: "br1"},
		{IP: offIP, Interface: "br1"},
	}}}
	subnets := []netip.Prefix{home, guest}
	for _, tc := range []struct {
		name    string
		mode    model.Mode
		ip      string
		exclude []netip.Addr
		scoped  []netfilter.IngressSource
		sources []netip.Prefix
	}{
		{name: "off with overlapping subnets", mode: model.ModeOff, scoped: []netfilter.IngressSource{
			{IP: homeIP, Interface: "br0"}, {IP: guestIP, Interface: "br1"},
		}, sources: subnets},
		{name: "split", mode: model.ModeSplit, sources: subnets},
		{name: "full", mode: model.ModeFull, sources: subnets},
		{name: "inherit", mode: model.ModeInherit, sources: subnets},
		{name: "static off", mode: model.ModeOff, ip: staticIP.String(), exclude: []netip.Addr{staticIP}, sources: subnets},
		{name: "static split", mode: model.ModeSplit, ip: staticIP.String(), sources: []netip.Prefix{netip.PrefixFrom(staticIP, 32), home, guest}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &model.Config{
				LAN: model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
				Networks: []model.Network{
					{CIDR: netip.PrefixFrom(homeIP, 32).String(), Mode: model.ModeOff},
					{CIDR: home.String(), Mode: model.ModeSplit},
					{CIDR: guest.String(), Mode: model.ModeSplit},
					{CIDR: "203.0.113.0/24", Mode: model.ModeOff},
				},
				Clients: []model.Client{{MAC: strings.ToUpper(mac), IP: tc.ip, Mode: tc.mode}},
			}
			cfg.Defaults()
			out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(out.Plan.Excluded, tc.exclude) || !slices.Equal(out.Plan.ExcludedIngress, tc.scoped) ||
				!slices.Equal(out.Plan.Sources, tc.sources) {
				t.Fatalf("Excluded=%v, ExcludedIngress=%v, Sources=%v; want %v, %v, %v",
					out.Plan.Excluded, out.Plan.ExcludedIngress, out.Plan.Sources, tc.exclude, tc.scoped, tc.sources)
			}
			rules := string(out.RuleSets[classOff+".json"])
			for _, ip := range []netip.Addr{outsideIP, homeIP, guestIP, offIP, staticIP} {
				if got := strings.Contains(rules, ip.String()+"/32"); got != slices.Contains(tc.exclude, ip) {
					t.Errorf("off rule-set has unexpected membership for %v: %s", ip, rules)
				}
			}
		})
	}
}

func TestCompileAmbiguousOffKeepsOtherIngress(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.11 0x1 0x2 02:00:00:00:00:01 * br1
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	const shared = "192.0.2.10"
	cfg := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Clients: []model.Client{
			{MAC: "02:00:00:00:00:01", Mode: model.ModeOff},
			{MAC: "02:00:00:00:00:02", Mode: model.ModeSplit, IP: shared},
		},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	if err != nil {
		t.Fatal(err)
	}
	want := []netfilter.IngressSource{{IP: netip.MustParseAddr(shared), Interface: "br0"}}
	if len(out.Plan.Excluded) != 0 || !slices.Equal(out.Plan.ExcludedIngress, want) {
		t.Fatalf("want only %v excluded: %+v", want, out.Plan)
	}
	cidr := shared + "/32"
	if strings.Contains(string(out.RuleSets[classOff+".json"]), cidr) || !strings.Contains(string(out.RuleSets[classSplit+".json"]), cidr) {
		t.Fatal("scoped exclusion must not override the positive client class")
	}
	rules := out.Plan.Render()
	for _, chain := range []string{netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC} {
		prefix := "-A " + chain
		home := prefix + " -i br0 -s " + cidr
		guest := prefix + " -i br1 -s " + cidr
		bypass := strings.Index(rules, home+" -j RETURN")
		if bypass < 0 || strings.Index(rules, home+" -p ") <= bypass ||
			!strings.Contains(rules, guest+" -p ") || strings.Contains(rules, guest+" -j RETURN") ||
			strings.Contains(rules, prefix+" -s "+cidr+" -j RETURN") {
			t.Errorf("%s: only br0 must bypass interception of %s:\n%s", chain, shared, rules)
		}
	}
	if strings.Contains(rules, "-A "+netfilter.ChainDNS+" -i br0 -s "+cidr) {
		t.Errorf("scoped exclusion must not affect DNS interception:\n%s", rules)
	}
}

func TestCompileConflictingLearnedIPv4DoesNotCreatePositiveOverride(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:02 * br1
`
	cfg := &model.Config{
		LAN:     model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1"}},
		Clients: []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	if err != nil {
		t.Fatal(err)
	}
	if out.Plan.SourceCount() != 0 || strings.Contains(string(out.RuleSets[classSplit+".json"]), "192.0.2.10") {
		t.Fatalf("conflicting address received a positive override: %+v", out.Plan)
	}
}

func TestCompileLearnedPositiveUsesObservedIngress(t *testing.T) {
	const arp = `IP address HW type Flags HW address Mask Device
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br0
192.0.2.10 0x1 0x2 02:00:00:00:00:01 * br1
`
	const cidr = "192.0.2.10/32"
	ip := netip.MustParseAddr("192.0.2.10")
	cfg := &model.Config{
		LAN:       model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1", "wg-home"}},
		Intercept: model.Intercept{Mode: model.InterceptTProxy},
		Clients:   []model.Client{{MAC: "02:00:00:00:00:01", Mode: model.ModeSplit}},
	}
	cfg.Defaults()
	neighbors := devices.ParseARP(strings.NewReader(arp), cfg.LAN.IngressInterfaces(), true)
	out, err := Compile(Input{Config: cfg, Neighbors: neighbors})
	if err != nil {
		t.Fatal(err)
	}
	want := []netfilter.IngressSource{{IP: ip, Interface: "br0"}, {IP: ip, Interface: "br1"}}
	if len(out.Plan.Sources) != 0 || !slices.Equal(out.Plan.SourcesIngress, want) {
		t.Fatalf("want learned sources only on %v: %+v", want, out.Plan)
	}
	if !strings.Contains(string(out.RuleSets[classSplit+".json"]), cidr) {
		t.Fatal("scoped firewall sources lost the client policy in the engine")
	}
	rules := out.Plan.Render()
	for _, chain := range []string{netfilter.ChainTCP, netfilter.ChainUDP, netfilter.ChainQUIC} {
		prefix := "-A " + chain + " -i "
		hasSource := func(iface string) bool {
			return strings.Contains(rules, prefix+iface+" -s "+cidr+" ")
		}
		if !hasSource("br0") || !hasSource("br1") || hasSource("wg-home") {
			t.Errorf("%s: learned IPv4 must not intercept on the ARP-less ingress:\n%s", chain, rules)
		}
	}
}

func TestWireGuardFirewallBypassUsesOnlyIPv4(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, host, bypass string
	}{
		{"ipv6", "[2001:db8::10]:42820", "2001:db8::10", ""},
		{"ipv4", "203.0.113.10:42820", "203.0.113.10", "203.0.113.10/32"},
		{"mapped", "[::ffff:203.0.113.10]:42820", "::ffff:203.0.113.10", "203.0.113.10/32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := strings.Replace(testYAML, "endpoint: 203.0.113.10:42820", `endpoint: "`+tc.endpoint+`"`, 1)
			cfg, err := model.Parse([]byte(yaml))
			if err != nil {
				t.Fatal(err)
			}
			out, err := Compile(Input{Config: cfg, RuleSetDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			if got := out.ServerHosts["fi"]; got != tc.host {
				t.Errorf("ServerHosts[fi] = %q, want %q", got, tc.host)
			}
			var sb struct {
				Endpoints []struct {
					Peers []struct {
						Address string `json:"address"`
					} `json:"peers"`
				} `json:"endpoints"`
			}
			if err := json.Unmarshal(out.SingBox, &sb); err != nil {
				t.Fatal(err)
			}
			if len(sb.Endpoints) != 1 || len(sb.Endpoints[0].Peers) != 1 || sb.Endpoints[0].Peers[0].Address != tc.host {
				t.Errorf("sing-box lost WireGuard peer %q: %+v", tc.host, sb.Endpoints)
			}
			for _, prefix := range out.Plan.Bypass {
				if !prefix.Addr().Is4() {
					t.Errorf("non-IPv4 prefix in IPv4 firewall bypass: %s", prefix)
				}
			}
			rules := out.Plan.Render()
			if !strings.Contains(rules, "-A KEENPROXY_TCP -i br0 -s 192.168.7.0/24 -p tcp -j REDIRECT") {
				t.Fatal("fixture must render interception for the IPv4 network")
			}
			if tc.bypass != "" && !strings.Contains(rules, "-A KEENPROXY_TCP -d "+tc.bypass+" -j RETURN\n") {
				t.Errorf("IPv4 firewall missing peer bypass for %s", tc.bypass)
			}
		})
	}
}

func TestPlanFromModelDNSBypassSources(t *testing.T) {
	cfg, err := model.Parse([]byte("dns: {bypass_sources: [192.168.31.53, 192.168.31.54, 192.168.31.53]}"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(Input{Config: cfg, RuleSetDir: "/var/keenproxy"})
	if err != nil {
		t.Fatal(err)
	}
	got := out.Plan.DNSBypassSources
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.168.31.53") || got[1] != netip.MustParseAddr("192.168.31.54") {
		t.Fatalf("DNSBypassSources = %v", got)
	}
	if out.Plan.SourceCount() != 0 || len(out.Plan.Excluded) != 0 {
		t.Fatal("DNS bypass must not change participation or device exclusion")
	}
}

func joinField(v any) string {
	list, _ := v.([]any)
	var parts []string
	for _, x := range list {
		parts = append(parts, x.(string))
	}
	return strings.Join(parts, ",")
}

// Client address changes update rule-set files without changing sing-box configuration.
func TestAddressChangeKeepsConfig(t *testing.T) {
	a, b := compileWith(t, "192.168.7.104"), compileWith(t, "192.168.7.120")
	if string(a.SingBox) != string(b.SingBox) {
		t.Error("sing-box configuration must not depend on device address")
	}
	full := string(b.RuleSets["clients-full-fi.json"])
	if !strings.Contains(full, "192.168.7.120/32") || strings.Contains(full, "192.168.7.104") {
		t.Errorf("clients-full-fi.json:\n%s", full)
	}
	if split := string(b.RuleSets["clients-split.json"]); !strings.Contains(split, noSource) {
		t.Errorf("empty class must contain a placeholder:\n%s", split)
	}
}
