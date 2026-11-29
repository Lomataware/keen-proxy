package netfilter

import (
	"net/netip"
)

// Topology is the runtime snapshot shared by protected destinations and
// eligible ingress interfaces. Callers must use one snapshot per decision so
// firewall rules cannot mix route and interface views from different moments.
type Topology struct {
	ProtectedPrefixes []netip.Prefix
	Ingress           IngressSelection
}

// IngressSelection reports which configured client-facing interfaces can
// receive interface-scoped interception rules. Configured interfaces that are
// missing, unnumbered, or known provider links stay in the configuration but
// are omitted from Interfaces until they become eligible.
type IngressSelection struct {
	Interfaces []string
	Skipped    []IngressSkip
}

// IngressSkip explains why one configured interface is not intercepted.
type IngressSkip struct {
	Interface string
	Reason    string
}

// Reason returns the recorded reason for name, or an empty string.
func (i IngressSelection) Reason(name string) string {
	for _, skipped := range i.Skipped {
		if skipped.Interface == name {
			return skipped.Reason
		}
	}
	return ""
}
