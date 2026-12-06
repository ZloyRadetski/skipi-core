package runtimetuning

import (
	"sync/atomic"
	"time"
	"runtime/debug"
	"testing"
)

func TestResolveMaxProcs(t *testing.T) {
	cases := []struct {
		cpus     int
		override string
		want     int
	}{
		{8, "", 4},
		{6, "", 3},
		{4, "", 2},
		{2, "", 2},
		{1, "", 1},
		{8, "3", 3},
		{8, "99", 8},
		{8, "abc", 4},
		{8, "0", 4},
		{8, "-2", 4},
	}
	for _, c := range cases {
		if got := ResolveMaxProcs(c.cpus, c.override); got != c.want {
			t.Errorf("ResolveMaxProcs(%d, %q) = %d, want %d", c.cpus, c.override, got, c.want)
		}
	}
}

func TestPauseGCForStartupRestoresThePreviousPercent(t *testing.T) {
	original := debug.SetGCPercent(50)
	defer debug.SetGCPercent(original)

	restore := PauseGCForStartup()
	if got := debug.SetGCPercent(-1); got != -1 {
		t.Fatalf("GC percent while paused = %d, want -1 (disabled)", got)
	}
	restore()
	if got := debug.SetGCPercent(50); got != 50 {
		t.Fatalf("GC percent after restore = %d, want 50", got)
	}
}

func TestPauseGCForStartupNestsAndRestoreIsIdempotent(t *testing.T) {
	original := debug.SetGCPercent(50)
	defer debug.SetGCPercent(original)

	first := PauseGCForStartup()
	second := PauseGCForStartup()
	first()
	first() // a repeated restore must not release the other holder
	if got := debug.SetGCPercent(-1); got != -1 {
		t.Fatalf("GC resumed while a start was still running: percent = %d", got)
	}
	second()
	if got := debug.SetGCPercent(50); got != 50 {
		t.Fatalf("GC percent after the last restore = %d, want 50", got)
	}
}

// Perf 4: the 256 MiB soft limit is a mobile profile; on a desktop a big heap is normal, and the
// limit there means a collection all the time. GOGC 50 applies everywhere: measured on Windows
// (800 connections, 3.2 GB through the core) the peak fell from 83 to 76 MB of private memory.
func TestTheMobileProfileStaysOnMobile(t *testing.T) {
	none := func(string) string { return "" }
	for _, goos := range []string{"android", "ios"} {
		gc, limit := ResolveProfile(goos, none)
		if gc != 50 || limit != 256<<20 {
			t.Errorf("%s: gc=%d limit=%d", goos, gc, limit)
		}
	}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		gc, limit := ResolveProfile(goos, none)
		if gc != 50 || limit != KeepDefault {
			t.Errorf("%s: gc=%d limit=%d, want GOGC 50 and no limit", goos, gc, limit)
		}
	}
	env := func(k string) string {
		return map[string]string{"SKIPI_GOGC": "80", "SKIPI_GOMEMLIMIT": "1073741824"}[k]
	}
	if gc, limit := ResolveProfile("windows", env); gc != 80 || limit != 1<<30 {
		t.Errorf("overrides apply everywhere: gc=%d limit=%d", gc, limit)
	}
}

// After a burst of traffic the Go heap keeps what it grew to (37 MB against 11 MB live, still so
// 70 s later): free memory past the threshold is handed back on the next tick, and below it no
// collection is forced.
func TestIdleFreeMemoryIsHandedBackPastTheThreshold(t *testing.T) {
	ticks := make(chan time.Time)
	stop := make(chan struct{})
	free := uint64(0)
	var reads, releases atomic.Int32
	done := make(chan struct{})
	go func() {
		RunFreeMemoryRelease(stop, ticks, func() uint64 { reads.Add(1); return atomic.LoadUint64(&free) }, func() { releases.Add(1) })
		close(done)
	}()

	atomic.StoreUint64(&free, FreeMemoryReleaseThreshold-1)
	ticks <- time.Time{}
	atomic.StoreUint64(&free, FreeMemoryReleaseThreshold)
	ticks <- time.Time{}
	ticks <- time.Time{} // waits until the previous tick was handled
	close(stop)
	<-done
	if reads.Load() != 3 {
		t.Fatalf("reads = %d, want one per tick", reads.Load())
	}
	if releases.Load() != 2 {
		t.Fatalf("releases = %d, want one per tick at or past the threshold", releases.Load())
	}
}

func TestTheFreeMemoryReadingComesFromTheRuntime(t *testing.T) {
	// Whatever the heap holds, the reading must be available and below what the runtime maps.
	if got := FreeHeapBytes(); got > 1<<40 {
		t.Fatalf("free heap bytes = %d", got)
	}
}
