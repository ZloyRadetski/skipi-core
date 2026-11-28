// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build android && arm64

package naive

// The static cronet library of this ABI. Each ABI is a module of its own, so a build pulls in only its binaries.
import _ "github.com/sagernet/cronet-go/lib/android_arm64"
