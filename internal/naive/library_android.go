// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build android

package naive

// loadLibrary has nothing to do: on Android cronet is linked into libgojni.so.
func loadLibrary() error { return nil }
