// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package skipicore

// The NaiveProxy outbound registers itself with Xray when its package is linked, so both gomobile (this package)
// and the desktop library (which imports it) carry it.
import "github.com/ZloyRadetski/skipi-core/internal/naive"

// closeNaiveConnections is naive.CloseAllConnections; tests replace it.
var closeNaiveConnections = naive.CloseAllConnections
