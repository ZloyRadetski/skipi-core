// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package skipicore

import (
	"sync"
	"testing"
)

// IsAmneziaWgRunning is polled by the desktop UI while a runner may be stopping on another goroutine: the running
// flag is read without the runner's lock (a stop can hold that lock for a while), so it must be safe to read so.
func TestAwgRunningStateIsReadSafelyDuringAStop(t *testing.T) {
	runner := &AmneziaWgRunner{}
	runner.setRunningForTest(true)
	awgGlobalMu.Lock()
	activeAwgRunner = runner
	awgGlobalMu.Unlock()
	t.Cleanup(func() {
		awgGlobalMu.Lock()
		activeAwgRunner = nil
		awgGlobalMu.Unlock()
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = runner.Stop()
	}()
	for i := 0; i < 1000; i++ {
		_ = IsAmneziaWgRunning()
	}
	wg.Wait()
	if IsAmneziaWgRunning() {
		t.Fatal("a stopped runner is still reported running")
	}
}
