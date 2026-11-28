// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package conf

// RegisterOutboundConfig adds an outbound protocol to the JSON config loader, so a package outside xray-core
// (SKIPI Core's internal/naive) can make `"protocol": "<name>"` parse without a change to xray's own tables.
// Call it from an init function; a name that is already taken is an error.
func RegisterOutboundConfig(name string, creator ConfigCreator) error {
	return outboundConfigLoader.cache.RegisterCreator(name, creator)
}
