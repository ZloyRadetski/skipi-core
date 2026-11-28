// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package netbind

import "strings"

// RIBDefault is one default route read from the macOS routing table.
type RIBDefault struct {
	Iface   string
	Gateway bool // the next hop is an IP address, not an on-link `link#N`
	V6      bool
	// Scoped is the I flag: a per-interface copy that only sockets bound to that interface use.
	// While the tunnel owns the unscoped default, the physical link keeps its scoped one.
	Scoped bool
}

// PickRIBDefault chooses the interface for Core's sockets from default routes. IPv4 wins over IPv6
// (IPv6 is the fallback for an IPv6-only uplink); within a family an unscoped route wins over a
// scoped one. Routes without a gateway and the tunnel's (utun*, lo*, exclude) are skipped.
func PickRIBDefault(routes []RIBDefault, exclude string) (string, bool) {
	for _, v6 := range []bool{false, true} {
		for _, scoped := range []bool{false, true} {
			for _, r := range routes {
				if r.V6 != v6 || r.Scoped != scoped || !r.Gateway || r.Iface == "" || r.Iface == exclude ||
					strings.HasPrefix(r.Iface, "utun") || strings.HasPrefix(r.Iface, "lo") {
					continue
				}
				return r.Iface, true
			}
		}
	}
	return "", false
}
