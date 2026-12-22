// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package skipicore

import "testing"

// Saved profiles and older apps still send the server lists Xray 26.12 refuses.
func TestASessionStillLoadsAnOldConfig(t *testing.T) {
	if _, err := loadXrayConfig(`{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`); err != nil {
		t.Fatal(err)
	}
}
