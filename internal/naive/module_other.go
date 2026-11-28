// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build !windows && !(linux && !android) && !darwin

package naive

// moduleDir is not available here: Android links cronet statically and has no libcronet to find, and the other
// systems are not desktop targets.
func moduleDir() (string, error) { return "", errNoModulePath }
