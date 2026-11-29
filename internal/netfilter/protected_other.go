//go:build !linux

package netfilter

import (
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// ReadTopology has no kernel snapshot on non-Linux development builds.
// Configured ingress interfaces stay eligible so dry-run and tests match the
// legacy single-platform behavior.
func ReadTopology(lan model.LAN) (Topology, error) {
	return Topology{Ingress: IngressSelection{Interfaces: lan.IngressInterfaces()}}, nil
}
