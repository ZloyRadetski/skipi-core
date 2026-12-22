// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package probe

import "testing"

func TestAProbeStillLoadsAnOldConfig(t *testing.T) {
	inst, err := startOutboundTestInstance(`{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	closeProbeInstance(inst)
}
