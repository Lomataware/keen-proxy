//go:build !linux

package netfilter

import (
	"net/netip"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// ReadProtectedPrefixes has no kernel snapshot on non-Linux development builds.
func ReadProtectedPrefixes(model.LAN) ([]netip.Prefix, error) { return nil, nil }
