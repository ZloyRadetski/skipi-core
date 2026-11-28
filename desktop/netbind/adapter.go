// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package netbind

import (
	"math/bits"
	"strings"
)

// Adapter is the part of a network adapter that decides whether it carries the default route.
type Adapter struct {
	Index      uint32
	Name       string
	Up         bool
	HasGateway bool
	// HasGatewayV6 and MetricV6 are the IPv6 counterparts, used only when no adapter has an IPv4 gateway.
	HasGatewayV6 bool
	Loopback     bool
	// Metric ranks the adapters; lower wins. On Windows it is the default route's metric plus the
	// interface metric, as the system adds them.
	Metric   uint32
	MetricV6 uint32
}

// DefaultAdapter returns the index of the up, non-loopback adapter with an IPv4 gateway and the
// lowest metric (or, when none has one, the same for IPv6), ties going to the lower index. The tunnel named by exclude is never chosen
// (compared ignoring case, as Windows adapter names are), so the result stays the physical link
// while the tunnel's own routes are installed.
func DefaultAdapter(adapters []Adapter, exclude string) (uint32, bool) {
	if index, ok := defaultAdapterFamily(adapters, exclude, false); ok {
		return index, true
	}
	// An IPv6-only uplink has no IPv4 gateway anywhere.
	return defaultAdapterFamily(adapters, exclude, true)
}

func defaultAdapterFamily(adapters []Adapter, exclude string, v6 bool) (uint32, bool) {
	var best *Adapter
	var bestMetric uint32
	for i := range adapters {
		candidate := &adapters[i]
		hasGateway, metric := candidate.HasGateway, candidate.Metric
		if v6 {
			hasGateway, metric = candidate.HasGatewayV6, candidate.MetricV6
		}
		if !candidate.Up || !hasGateway || candidate.Loopback {
			continue
		}
		if exclude != "" && strings.EqualFold(candidate.Name, exclude) {
			continue
		}
		if best == nil || metric < bestMetric || (metric == bestMetric && candidate.Index < best.Index) {
			best, bestMetric = candidate, metric
		}
	}
	if best == nil {
		return 0, false
	}
	return best.Index, true
}

// UnicastIfValueV4 is the IP_UNICAST_IF option value for an interface index: Winsock wants the
// index of an IPv4 socket in network byte order (IPV6_UNICAST_IF takes it as is).
func UnicastIfValueV4(index uint32) uint32 { return bits.ReverseBytes32(index) }
