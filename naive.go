// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package skipicore

// The NaiveProxy outbound registers itself with Xray when its package is linked, so both gomobile (this package)
// and the desktop library (which imports it) carry it.
import _ "github.com/ZloyRadetski/skipi-core/internal/naive"
