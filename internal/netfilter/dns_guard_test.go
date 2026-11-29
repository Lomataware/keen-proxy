package netfilter

import (
	"strings"
	"testing"
)

func TestDNSGuard(t *testing.T) {
	p := Plan{Interfaces: []string{"br0", "wg-home"}, BlockEncryptedDNS: true}
	raw := p.Render()
	if got := strings.Count(raw, "-A "+ChainDNSGuard+" "); got != 8 {
		t.Fatalf("got %d encrypted DNS guard rules, want 8:\n%s", got, raw)
	}
	for _, iface := range p.Interfaces {
		for _, proto := range []string{"tcp", "udp"} {
			prefix := "-A " + ChainDNSGuard + " -i " + iface + " -p " + proto
			for _, match := range []string{"--dport 853", "-m conntrack --ctdir ORIGINAL --ctorigdstport 853"} {
				if !strings.Contains(raw, prefix+" "+match+" -j REJECT\n") {
					t.Errorf("missing %s %s rule:\n%s", prefix, match, raw)
				}
			}
		}
	}
	p.BlockEncryptedDNS = false
	if strings.Contains(p.Render(), "--dport 853") {
		t.Fatal("guard enabled by default")
	}
}
