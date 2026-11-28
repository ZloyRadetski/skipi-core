// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build linux && !android

package naive

import "testing"

const sampleMaps = `55d0c8a00000-55d0c8a21000 r--p 00000000 08:01 1310725 /usr/bin/host
7f3a1c000000-7f3a1c021000 rw-p 00000000 00:00 0
7f3a1d200000-7f3a1d4f0000 r-xp 00001000 08:01 2490381 /opt/skipi app/libskipicore.so
7f3a1d4f0000-7f3a1d500000 r--p 002f1000 08:01 2490381 /opt/skipi app/libskipicore.so
7f3a1e000000-7f3a1e010000 r-xp 00000000 08:01 99 /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)
7ffd5a1f2000-7ffd5a213000 rw-p 00000000 00:00 0 [stack]
`

func TestPathOfMappingContaining(t *testing.T) {
	for _, tc := range []struct {
		addr uintptr
		want string
		ok   bool
	}{
		{0x7f3a1d200000, "/opt/skipi app/libskipicore.so", true},
		{0x7f3a1d4effff, "/opt/skipi app/libskipicore.so", true},
		{0x7f3a1d4f0000, "/opt/skipi app/libskipicore.so", true},
		{0x7f3a1d500000, "", false},                                   // the end of a range is outside it
		{0x7f3a1c000010, "", false},                                   // an anonymous mapping has no file
		{0x7ffd5a1f2000, "", false},                                   // [stack] is not a file
		{0x7f3a1e000100, "/usr/lib/x86_64-linux-gnu/libc.so.6", true}, // a "(deleted)" suffix is not part of the path
		{0x1000, "", false},
	} {
		got, ok := pathOfMappingContaining(sampleMaps, tc.addr)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%#x: %q, %v; want %q, %v", tc.addr, got, ok, tc.want, tc.ok)
		}
	}
}
