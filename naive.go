// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package skipicore

// The NaiveProxy outbound registers itself with Xray when its package is linked, so both gomobile (this package)
// and the desktop library (which imports it) carry it.
import (
	"github.com/ZloyRadetski/skipi-core/internal/naive"
	"github.com/ZloyRadetski/skipi-core/internal/probe"
)

func init() {
	// A probe of a subscription may start an engine per naive server: they go when the probe ends, not a minute later.
	probe.AfterProbe = naive.CloseIdleEngines
}

// closeNaiveConnections is naive.CloseAllConnections; tests replace it.
var closeNaiveConnections = naive.CloseAllConnections
