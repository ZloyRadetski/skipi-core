// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package nics

import (
	"testing"
	"time"
)

// networksetup runs under the port-name lock, which the multilink status (and switching link merging off) waits
// behind: a networksetup that hangs must be given up after a short while.
func TestListPortsGivesUpOnAHungNetworksetup(t *testing.T) {
	originalCommand, originalTimeout := networksetupCommand, networksetupTimeout
	networksetupCommand = []string{"/bin/sleep", "30"}
	networksetupTimeout = 200 * time.Millisecond
	t.Cleanup(func() { networksetupCommand, networksetupTimeout = originalCommand, originalTimeout })

	done := make(chan map[string]string, 1)
	go func() { done <- listPorts() }()
	select {
	case names := <-done:
		if len(names) != 0 {
			t.Fatalf("names from a command that never answered: %v", names)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listPorts still waits for a hung networksetup")
	}
}
