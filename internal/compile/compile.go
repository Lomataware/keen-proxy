// Package compile deterministically converts configuration into sing-box JSON
// and a firewall plan without runtime side effects.
package compile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/devices"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const (
	tagTCPIn  = "tcp-in"
	tagUDPIn  = "udp-in"
	tagDirect = "direct"
)

// ErrIngressRuleBudget means resolved addresses make a plan too large to install.
var ErrIngressRuleBudget = errors.New("exceeds the multi-interface firewall rule budget")

// Input combines validated configuration with runtime address information.
type Input struct {
	Config *model.Config
	// ProtectedPrefixes is the runtime snapshot of on-link and local IPv4 destinations.
	ProtectedPrefixes []netip.Prefix
	// IngressInterfaces narrows interface-scoped rules to runtime-eligible
	// interfaces. Nil keeps every configured ingress for compile-only callers.
	IngressInterfaces []string
	// Neighbors is the ARP snapshot for clients without static IPs.
	Neighbors devices.Neighbors
	// RuleSetDir holds local rule-set files referenced by the generated configuration.
	RuleSetDir string
}

// Output contains the engine configuration and runtime artifacts to apply.
type Output struct {
	// SingBox depends on configuration, not current client addresses, so address
	// changes do not require an engine restart.
	SingBox []byte
	// RuleSets maps filenames to local rule-set contents. sing-box watches these
	// files for changes, including updates to client class addresses.
	RuleSets map[string][]byte
	// Countries lists ISO codes whose geoip-<code>.json files the daemon must
	// populate with country prefixes in RuleSetDir.
	Countries []string
	// Categories lists labels whose geocat-<label>.json files the daemon must
	// populate from category databases.
	Categories []string
	// ServerHosts maps connection IDs to server addresses or hostnames.
	ServerHosts map[string]string
	// Failover describes chains the daemon probes and switches through selectors.
	Failover []FailoverChain
	// Subscriptions describes subscription selectors the daemon manages.
	Subscriptions []SubscriptionChain
	Plan          netfilter.Plan
}

// Client classes depend only on configured connections; address updates change
// file contents without changing the class set.
const (
	classOff   = "clients-off"
	classSplit = "clients-split"
	classFull  = "clients-full-" // + connection ID
)

// noSource keeps empty classes from matching every source.
const noSource = "255.255.255.255/32"

// policy assigns routing behavior to one client or network prefix.
type policy struct {
	source netip.Prefix
	mode   model.Mode
	target string
}

// Compile builds runtime artifacts from a configuration that has passed Validate.
func Compile(in Input) (Output, error) {
	c := in.Config
	conns, err := connections(c)
	if err != nil {
		return Output{}, err
	}
	bypass := netfilter.DefaultBypass()
	for _, a := range conns.servers {
		bypass = append(bypass, netip.PrefixFrom(a, 32))
	}
	var dnsBypass []netip.Addr
	if len(c.DNS.BypassSources) > 0 {
		dnsBypass = make([]netip.Addr, 0, len(c.DNS.BypassSources))
		seen := make(map[netip.Addr]struct{}, len(c.DNS.BypassSources))
		for _, source := range c.DNS.BypassSources {
			addr, _ := netip.ParseAddr(source) // validated by model
			if _, exists := seen[addr]; exists {
				continue
			}
			seen[addr] = struct{}{}
			dnsBypass = append(dnsBypass, addr)
		}
	}
	interfaces := c.LAN.IngressInterfaces()
	if in.IngressInterfaces != nil {
		interfaces = in.IngressInterfaces
	}
	plan := netfilter.Plan{
		BlockEncryptedDNS: c.DNS.BlockEncrypted,
		DNSBypassSources:  dnsBypass,
		Mode:              c.Intercept.Mode,
		Interfaces:        interfaces,
		DNSPort:           mustPort(c.DNS.Listen),
		TCPPort:           c.Intercept.TCPPort,
		UDPPort:           c.Intercept.UDPPort,
		FWMark:            c.Intercept.FWMark,
		Bypass:            bypass,
		ProtectedPrefixes: in.ProtectedPrefixes,
	}
	clients, networks := policies(in, &plan)
	if err := checkIngressRuleBudget(c, &plan); err != nil {
		return Output{}, err
	}

	chains, tags := failover(c)
	subChains, subTags := subscriptions(c)
	for id, tag := range subTags {
		tags[id] = tag
	}
	sb, err := json.MarshalIndent(singBox(c, in.RuleSetDir, networks, conns, chains, subChains, tags), "", "  ")
	if err != nil {
		return Output{}, err
	}
	_, _, _, geo := groupRuleSets(c.Groups, in.RuleSetDir)
	sets, err := clientRuleSets(c, clients)
	if err != nil {
		return Output{}, err
	}
	for name, raw := range DNSRuleSets(c, nil) {
		sets[name] = raw
	}
	return Output{
		SingBox:       sb,
		RuleSets:      sets,
		Countries:     geo.countries,
		Categories:    geo.categories,
		ServerHosts:   conns.hosts,
		Failover:      chains,
		Subscriptions: subChains,
		Plan:          plan,
	}, nil
}

// checkIngressRuleBudget rejects a resolved multi-interface plan that exceeds
// the configuration-time firewall budget. Address resolution can add one
// exclusion per observed address/interface pair, so the preliminary estimate
// alone cannot bound the installed rule set; never truncate those exclusions.
func checkIngressRuleBudget(c *model.Config, plan *netfilter.Plan) error {
	if len(c.LAN.AdditionalInterfaces) == 0 {
		return nil
	}
	if n := plan.InterfaceRuleCount(); n > model.MaxFirewallRules {
		return fmt.Errorf("lan.additional_interfaces: resolved firewall plan expands to %d interface-scoped rules, limit %d: %w; reduce interfaces, client addresses, source policies or DNS bypass addresses", n, model.MaxFirewallRules, ErrIngressRuleBudget)
	}
	return nil
}

// policies resolves client inheritance, populates firewall sources and
// exclusions, and returns the client and network rules for the engine.
func policies(in Input, plan *netfilter.Plan) (clients, networks []policy) {
	c := in.Config
	for _, n := range c.Networks {
		p, _ := netip.ParsePrefix(n.CIDR)
		networks = append(networks, policy{p.Masked(), n.Mode, n.Target})
	}
	multiLAN := len(c.LAN.AdditionalInterfaces) != 0
	allowedIngress := make(map[string]bool, len(plan.Interfaces))
	for _, name := range plan.Interfaces {
		allowedIngress[name] = true
	}
	var owners map[netip.Addr]string
	if multiLAN && len(c.Clients) != 0 {
		owners = devices.IPv4Owners(in.Neighbors)
	}
	for _, cl := range c.Clients {
		var ip netip.Addr
		var bindings []devices.ARPBinding
		if cl.IP != "" {
			var err error
			ip, err = netip.ParseAddr(cl.IP)
			if err != nil {
				continue
			}
		} else {
			mac, err := net.ParseMAC(cl.MAC)
			if err != nil {
				continue
			}
			key := mac.String()
			binding, ok := in.Neighbors.Unique[key]
			if multiLAN {
				bindings = in.Neighbors.Multiple[key]
				if len(bindings) == 0 && ok {
					bindings = []devices.ARPBinding{binding}
				}
				if cl.Mode == model.ModeOff {
					// Another ingress can host a different client at the same IPv4.
					// Do not add these addresses to the global Off class.
					for _, b := range bindings {
						if allowedIngress[b.Interface] {
							plan.ExcludedIngress = append(plan.ExcludedIngress, netfilter.IngressSource(b))
						}
					}
					continue
				}
			}
			// The engine keys positive client policies by source IP. Do not
			// install one when different MACs are known at that address.
			if !ok || (multiLAN && owners[binding.IP] != key) {
				continue
			}
			ip = binding.IP
		}
		var network *policy
		for i := range networks {
			if networks[i].source.Contains(ip) {
				network = &networks[i]
				break
			}
		}
		mode, target := cl.Mode, cl.Target
		if mode == model.ModeInherit {
			if network == nil {
				continue
			}
			mode = network.mode
		}
		if target == "" && network != nil {
			target = network.target
		}
		pol := policy{netip.PrefixFrom(ip, ip.BitLen()), mode, target}
		if mode == model.ModeOff {
			if network != nil && network.mode != model.ModeOff {
				plan.Excluded = append(plan.Excluded, ip)
				clients = append(clients, pol)
			}
			continue
		}
		clients = append(clients, pol)
		if mode != model.ModeSplit && mode != model.ModeFull {
			continue
		}
		if len(bindings) == 0 {
			plan.Sources = append(plan.Sources, pol.source)
		} else {
			// Positive client matches may originate only on observed ingress.
			// An independently matching subnet rule still uses the shared
			// engine, which cannot disambiguate reused IPv4 addresses.
			for _, b := range bindings {
				if allowedIngress[b.Interface] {
					plan.SourcesIngress = append(plan.SourcesIngress, netfilter.IngressSource(b))
				}
			}
		}
	}
	for _, p := range networks {
		if p.mode == model.ModeSplit || p.mode == model.ModeFull {
			plan.Sources = append(plan.Sources, p.source)
		}
	}
	// The kernel matches the union of participating sources. Learned
	// positives are suppressed on duplicate addresses, so only global
	// sources can overlap a learned Off client.
	plan.ExcludedIngress = slices.DeleteFunc(plan.ExcludedIngress, func(source netfilter.IngressSource) bool {
		return !allowedIngress[source.Interface] ||
			!slices.ContainsFunc(plan.Sources, func(p netip.Prefix) bool { return p.Contains(source.IP) })
	})
	return clients, networks
}

// obj is a JSON-shaped engine configuration node.
type obj = map[string]any

// FailoverChain describes a sing-box selector and its ordered fallback members.
type FailoverChain struct {
	ID    string   // connection referenced by groups and clients
	Tag   string   // selector tag
	Chain []string // enabled IDs in priority order; may end in direct, or contain only block
}

// FailoverTagPrefix plus a connection ID names its fallback selector.
const FailoverTagPrefix = "failover-"

// failover maps route targets to selectors while preserving connection IDs on
// actual outbounds so statistics and journals identify the selected connection.
func failover(c *model.Config) ([]FailoverChain, map[string]string) {
	var chains []FailoverChain
	tags := map[string]string{}
	for _, cn := range c.Connections {
		if cn.Fallback == "" && !cn.Disabled && !c.FeedDisabled(cn.Subscription) {
			continue
		}
		fc := FailoverChain{ID: cn.ID, Tag: FailoverTagPrefix + cn.ID, Chain: c.ActiveChain(cn.ID)}
		chains = append(chains, fc)
		tags[cn.ID] = fc.Tag
	}
	return chains, tags
}

// SubscriptionChain describes a subscription selector and its member exits.
// Unlike fallback chains, subscription switches keep existing connections so
// long-lived sessions survive a server change. The compiled default is always
// the first member; the daemon applies manual selection at runtime so changing
// it never restarts the engine.
type SubscriptionChain struct {
	ID       string   // subscription ID referenced by groups and clients
	Tag      string   // selector tag
	Mode     string   // auto (best latency) or manual
	Selected string   // manual member selection
	Members  []string // enabled member IDs; block when the subscription has no exit
}

// DefaultMember is the member a subscription starts with before probing.
func (sc SubscriptionChain) DefaultMember() string {
	if sc.Mode == model.SubscriptionManual {
		if slices.Contains(sc.Members, sc.Selected) {
			return sc.Selected
		}
		return model.TargetBlock
	}
	if len(sc.Members) == 0 {
		return model.TargetBlock
	}
	return sc.Members[0]
}

// SubscriptionTagPrefix plus a subscription ID names its selector.
const SubscriptionTagPrefix = "subscription-"

// subscriptions maps subscription targets to selectors over their enabled
// members. A disabled or empty subscription blocks instead of leaking direct.
func subscriptions(c *model.Config) ([]SubscriptionChain, map[string]string) {
	var chains []SubscriptionChain
	tags := map[string]string{}
	for _, s := range c.Subscriptions {
		sc := SubscriptionChain{ID: s.ID, Tag: SubscriptionTagPrefix + s.ID, Mode: s.Mode, Selected: s.Selected}
		if !s.Disabled && !s.SelectionRequired {
			sc.Members = c.ActiveSubscriptionMembers(s.ID)
			if s.Mode == model.SubscriptionManual && !slices.Contains(sc.Members, s.Selected) {
				// A missing or disabled manual selection must never use another exit.
				sc.Members = nil
			}
		}
		if len(sc.Members) == 0 {
			sc.Members = []string{model.TargetBlock}
		}
		chains = append(chains, sc)
		tags[s.ID] = sc.Tag
	}
	return chains, tags
}

// singBox orders global blocks, client policies, and network policies after sniffing.
func singBox(c *model.Config, ruleSetDir string, networks []policy, conns connOut, chains []FailoverChain, subChains []SubscriptionChain, tags map[string]string) obj {
	inbounds := []obj{{"type": "redirect", "tag": tagTCPIn, "listen": "0.0.0.0", "listen_port": c.Intercept.TCPPort}}
	sniffIn := []string{tagTCPIn}
	if c.Intercept.Mode == model.InterceptTProxy {
		inbounds = append(inbounds, obj{"type": "tproxy", "tag": tagUDPIn, "listen": "0.0.0.0", "listen_port": c.Intercept.UDPPort, "network": "udp"})
		sniffIn = append(sniffIn, tagUDPIn)
	}

	ruleSets, blockSets, groupSets, _ := groupRuleSets(c.Groups, ruleSetDir)
	rules := []obj{
		{"inbound": sniffIn, "action": "sniff"},
		{"ip_is_private": true, "outbound": tagDirect},
	}
	for _, b := range blockSets {
		r := b.match()
		r["action"] = "reject"
		rules = append(rules, r)
	}
	clientSets, clientRules := clientRouting(c, ruleSetDir, groupSets, tags)
	ruleSets = append(clientSets, ruleSets...)
	rules = append(rules, clientRules...)
	rules = append(rules, sourceRules(networks, groupSets, tags)...)

	route := obj{"rules": rules, "final": tagDirect}
	if len(ruleSets) > 0 {
		route["rule_set"] = ruleSets
	}
	// Raw dependencies keep their configured tag without starting its disabled transport.
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Disabled || c.FeedDisabled(cn.Subscription) {
			conns.outbounds = append(conns.outbounds, obj{
				"type": "selector", "tag": cn.ID, "outbounds": []string{tags[cn.ID]},
			})
		}
	}
	cfg := obj{
		"log":       obj{"level": "warn", "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": append(append([]obj{{"type": "direct", "tag": tagDirect}}, conns.outbounds...), selectors(chains, subChains)...),
		"route":     route,
	}
	if len(conns.endpoints) > 0 {
		cfg["endpoints"] = conns.endpoints
	}
	for _, endpoint := range conns.endpoints {
		if endpoint["type"] == "wireguard" {
			// A Linux receive loop reserves one 64 KiB slot per datagram.
			// Keep router memory bounded across rebuilds while retaining batched reads.
			cfg["lx"] = obj{"wg": obj{"buffers": obj{"read_datagram_count": 32}}}
			break
		}
	}
	return cfg
}

// selectors emits one selector per chain. Fallback switching closes existing
// connections so applications reconnect through the newly selected outbound;
// subscription switching keeps them so calls and streams survive server changes.
func selectors(chains []FailoverChain, subChains []SubscriptionChain) []obj {
	var out []obj
	blockAdded := false
	addBlock := func() {
		if !blockAdded {
			out = append(out, obj{"type": "block", "tag": model.TargetBlock})
			blockAdded = true
		}
	}
	for _, fc := range chains {
		if fc.Chain[0] == model.TargetBlock {
			addBlock()
		}
		out = append(out, obj{
			"type": "selector", "tag": fc.Tag, "outbounds": fc.Chain, "default": fc.Chain[0],
			"interrupt_exist_connections": true,
		})
	}
	for _, sc := range subChains {
		if sc.Members[0] == model.TargetBlock {
			addBlock()
		}
		out = append(out, obj{
			"type": "selector", "tag": sc.Tag, "outbounds": sc.Members, "default": sc.Members[0],
			"interrupt_exist_connections": false,
		})
	}
	return out
}

// groupSet associates shared match sets with a target and optional country exclusion.
type groupSet struct {
	tags   []string // one set per country for country groups
	target string
	// invert matches addresses outside the union of country sets.
	invert bool
	dns    bool
}

// match combines group sets with OR and optionally inverts their entire union.
func (g groupSet) match() obj {
	m := obj{"rule_set": g.tags}
	if g.invert {
		m["invert"] = true
	}
	if g.dns {
		return obj{"type": "logical", "mode": "and", "rules": []obj{m, {"domain_regex": []string{".+"}, "invert": true}}}
	}
	return m
}

// Rule-set tag prefixes of the local sets the daemon fills from IP databases.
const (
	CountryTagPrefix  = "geoip-"
	CategoryTagPrefix = "geocat-"
)

// geoCodes lists the country codes and category labels whose local rule-set
// files the daemon must populate.
type geoCodes struct{ countries, categories []string }

// groupRuleSets shares inline entry sets across sources and references local
// geoip-<code> and geocat-<label> sets for IP-database groups. Explicit domain
// and address groups precede those groups regardless of configuration order.
func groupRuleSets(groups []model.Group, dir string) (sets []obj, block, routed []groupSet, geo geoCodes) {
	var countryBlock, countryRouted []groupSet
	seen := map[string]bool{}
	for i, g := range groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			gs := groupSet{target: g.Target, invert: g.Except}
			add := func(prefix, code string, list *[]string) {
				tag := prefix + strings.ToLower(code)
				gs.tags = append(gs.tags, tag)
				if !seen[tag] {
					seen[tag] = true
					*list = append(*list, code)
					sets = append(sets, obj{"type": "local", "tag": tag, "format": "source", "path": filepath.Join(dir, tag+".json")})
				}
			}
			for cc := range g.ActiveCountries() {
				add(CountryTagPrefix, cc, &geo.countries)
			}
			for cat := range g.ActiveCategories() {
				add(CategoryTagPrefix, cat, &geo.categories)
			}
			if len(gs.tags) == 0 {
				continue
			}
			if g.Target == model.TargetBlock {
				countryBlock = append(countryBlock, gs)
			} else {
				countryRouted = append(countryRouted, gs)
			}
			continue
		}
		var domains, cidrs []string
		for raw := range g.ActiveEntries() {
			e, err := model.ParseEntry(raw)
			if err != nil {
				continue
			}
			if e.Kind == model.EntryDomain {
				domains = append(domains, e.Domain)
			} else {
				cidrs = append(cidrs, e.Prefix.String())
			}
		}
		if len(domains) == 0 && len(cidrs) == 0 {
			continue
		}
		rule := obj{}
		if len(domains) > 0 {
			rule["domain_suffix"] = domains
		}
		if len(cidrs) > 0 {
			rule["ip_cidr"] = cidrs
		}
		tag := "group-" + strconv.Itoa(i)
		sets = append(sets, obj{"type": "inline", "tag": tag, "rules": []obj{rule}})
		gs := groupSet{tags: []string{tag}, target: g.Target}
		if g.Target == model.TargetBlock {
			block = append(block, gs)
		} else {
			routed = append(routed, gs)
		}
	}

	var dnsBlock, dnsRouted []groupSet
	declaredDNS := map[string]bool{}
	for _, g := range groups {
		if g.Disabled {
			continue
		}
		if g.IsGeo() {
			continue
		}
		tag := DomainTag(g)
		if !declaredDNS[tag] {
			sets = append(sets, obj{"type": "local", "tag": tag, "format": "source", "path": filepath.Join(dir, tag+".json")})
			declaredDNS[tag] = true
		}
		gs := groupSet{tags: []string{tag}, target: g.Target, dns: true}
		if g.Target == model.TargetBlock {
			dnsBlock = append(dnsBlock, gs)
		} else {
			dnsRouted = append(dnsRouted, gs)
		}
	}
	sort.Strings(geo.countries)
	sort.Strings(geo.categories)
	return sets, append(append(block, countryBlock...), dnsBlock...), append(append(routed, dnsRouted...), countryRouted...), geo
}

// sourceRules preserves policy order while merging adjacent policies with
// identical routing behavior.
func sourceRules(pols []policy, groups []groupSet, tags map[string]string) []obj {
	outbound := func(target string) string { return outboundTag(target, tags) }
	var rules []obj
	for i := 0; i < len(pols); {
		j := i + 1
		for j < len(pols) && pols[j].mode == pols[i].mode && (pols[i].mode == model.ModeSplit || pols[j].target == pols[i].target) {
			j++
		}
		var src []string
		for _, p := range pols[i:j] {
			src = append(src, p.source.String())
		}
		sort.Strings(src)
		switch pols[i].mode {
		case model.ModeOff:
			rules = append(rules, obj{"source_ip_cidr": src, "outbound": tagDirect})
		case model.ModeFull:
			rules = append(rules, obj{"source_ip_cidr": src, "outbound": outbound(pols[i].target)})
		case model.ModeSplit:
			for _, g := range groups {
				if g.invert || g.dns {
					// A top-level invert would also negate the source condition.
					rules = append(rules, obj{
						"type": "logical", "mode": "and",
						"rules":    []obj{{"source_ip_cidr": src}, g.match()},
						"outbound": outbound(g.target),
					})
					continue
				}
				rules = append(rules, obj{"source_ip_cidr": src, "rule_set": g.tags, "outbound": outbound(g.target)})
			}
			rules = append(rules, obj{"source_ip_cidr": src, "outbound": tagDirect})
		}
		i = j
	}
	return rules
}

// clientClass maps a resolved client policy to its shared address set.
func clientClass(p policy) string {
	switch {
	case p.mode == model.ModeSplit:
		return classSplit
	case p.mode == model.ModeFull && p.target != "" && p.target != model.TargetDirect:
		return classFull + p.target
	default: // off and full-direct policies both bypass the tunnel
		return classOff
	}
}

// clientClasses lists stable class names even when no clients currently occupy
// them. Subscription members are skipped: policy cannot target a member ID,
// so a per-member class would only accumulate unused rule-set files across
// credential rotations.
func clientClasses(c *model.Config) []string {
	classes := []string{classOff}
	for _, cn := range c.Connections {
		if cn.Subscription != "" {
			continue
		}
		classes = append(classes, classFull+cn.ID)
	}
	for _, s := range c.Subscriptions {
		classes = append(classes, classFull+s.ID)
	}
	return append(classes, classSplit)
}

// clientRouting orders client class rules before network rules: disabled
// clients, full-tunnel classes by connection, then split routing.
func clientRouting(c *model.Config, dir string, groups []groupSet, tags map[string]string) (sets, rules []obj) {
	outbound := func(target string) string { return outboundTag(target, tags) }
	for _, class := range clientClasses(c) {
		sets = append(sets, obj{"type": "local", "tag": class, "format": "source", "path": filepath.Join(dir, class+".json")})
		switch {
		case class == classOff:
			rules = append(rules, obj{"rule_set": []string{class}, "outbound": tagDirect})
		case strings.HasPrefix(class, classFull):
			rules = append(rules, obj{"rule_set": []string{class}, "outbound": outbound(strings.TrimPrefix(class, classFull))})
		case class == classSplit:
			for _, g := range groups {
				// Multiple rule_set values are ORed; use a logical rule for AND.
				rules = append(rules, obj{
					"type": "logical", "mode": "and",
					"rules":    []obj{{"rule_set": []string{class}}, g.match()},
					"outbound": outbound(g.target),
				})
			}
			rules = append(rules, obj{"rule_set": []string{class}, "outbound": tagDirect})
		}
	}
	return sets, rules
}

// clientRuleSets fills stable classes with current addresses and nonmatching empty placeholders.
func clientRuleSets(c *model.Config, clients []policy) (map[string][]byte, error) {
	byClass := map[string][]string{}
	for _, p := range clients {
		cl := clientClass(p)
		byClass[cl] = append(byClass[cl], p.source.String())
	}
	out := map[string][]byte{}
	for _, class := range clientClasses(c) {
		src := byClass[class]
		if len(src) == 0 {
			src = []string{noSource}
		}
		sort.Strings(src)
		raw, err := json.MarshalIndent(obj{"version": 3, "rules": []obj{{"source_ip_cidr": src}}}, "", "  ")
		if err != nil {
			return nil, err
		}
		out[class+".json"] = raw
	}
	return out, nil
}

// outboundTag resolves a target to direct, a fallback selector, or a connection.
func outboundTag(target string, tags map[string]string) string {
	if target == "" || target == model.TargetDirect {
		return tagDirect
	}
	if t, ok := tags[target]; ok {
		return t
	}
	return target
}

// mustPort relies on prior model validation and panics on an invalid listen address.
func mustPort(addr string) uint16 {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		panic(fmt.Sprintf("address %q was not checked by Validate: %v", addr, err))
	}
	return ap.Port()
}

// CountryRuleSet builds geoip-<code>.json with a nonmatching placeholder when
// no prefixes are available; an empty condition would match all traffic.
func CountryRuleSet(prefixes []netip.Prefix) []byte {
	cidrs := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		cidrs = append(cidrs, p.String())
	}
	if len(cidrs) == 0 {
		cidrs = []string{noSource}
	}
	raw, _ := json.Marshal(obj{"version": 3, "rules": []obj{{"ip_cidr": cidrs}}})
	return raw
}
