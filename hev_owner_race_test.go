// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package skipicore

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type observedStopHev struct {
	*fakeHev
	returned chan struct{}
}

func (h *observedStopHev) Stop() error { defer close(h.returned); return h.fakeHev.Stop() }

func TestTimedOutHevStopRejectsNewStartUntilItReturns(t *testing.T) {
	hev := &observedStopHev{fakeHev: &fakeHev{log: &callLog{}, stopEntered: make(chan struct{}, 1), stopRelease: make(chan struct{})}, returned: make(chan struct{})}
	hev.running.Store(true)
	previous := hevTun
	hevTun = hev
	oldOwner := NewCoreController(nil)
	claimHev(oldOwner, 1)
	defer func() { close(hev.stopRelease); <-hev.returned; hevTun = previous; releaseHevOwner() }()
	if err := stopHevIfOwned(oldOwner, 1, 20*time.Millisecond); !errors.Is(err, ErrStopTimedOut) {
		t.Fatalf("stop = %v, want timeout", err)
	}
	newOwner := NewCoreController(nil)
	newOwner.state, newOwner.gen = stateStarting, 1
	h := newOwner.beginSessionHev(1, &sessionPlanHev{ConfigYAML: "test", TunFd: 42})
	select {
	case <-h.done:
	case <-time.After(time.Second):
		t.Fatal("new start waited for the stuck HEV stop")
	}
	awaited := make(chan error, 1)
	go func() { awaited <- h.await() }()
	select {
	case err := <-awaited:
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "busy") {
			t.Fatalf("start = %v, want busy error while old stop runs", err)
		}
	case <-time.After(time.Second):
		t.Fatal("new start cleanup waited for the stuck HEV stop")
	}
	if hev.log.count("hev.start") != 0 {
		t.Fatal("new HEV started before the old stop returned")
	}
}

func TestForceStopOldStartLeavesNewHevOwnerRunning(t *testing.T) {
	hev := &fakeHev{log: &callLog{}}
	hev.running.Store(true)
	previous := hevTun
	hevTun = hev
	t.Cleanup(func() { hevTun = previous; releaseHevOwner() })
	c, next := NewCoreController(nil), NewCoreController(nil)
	c.SetStateListener(&recordingListener{})
	c.state, c.gen = stateStarting, 1
	claimHev(c, 1)
	beforeDeliver := func(state int) {
		if state == SessionIdle {
			claimHev(next, 1)
		}
	}
	testHookBeforeDeliver.Store(&beforeDeliver)
	defer testHookBeforeDeliver.Store(nil)
	_ = c.ForceStop()
	c.reapAbandonedStart(1)
	if !hev.Running() {
		t.Fatal("force stop of old start stopped the new owner's HEV")
	}
}

func TestSupersededStartCannotClaimNewOwnersHev(t *testing.T) {
	hev := &fakeHev{log: &callLog{}}
	hev.running.Store(true)
	previous := hevTun
	hevTun = hev
	t.Cleanup(func() { hevTun = previous; releaseHevOwner() })
	c := NewCoreController(nil)
	c.state, c.gen = stateStarting, 2
	claimHev(c, 2)
	h := c.beginSessionHev(1, &sessionPlanHev{ConfigYAML: "test", TunFd: 42})
	<-h.done
	if !errors.Is(h.err, errStartAborted) {
		t.Fatalf("old start = %v, want aborted", h.err)
	}
	hevOwner.Lock()
	owner, gen := hevOwner.c, hevOwner.gen
	hevOwner.Unlock()
	if owner != c || gen != 2 {
		t.Fatal("old start displaced the new HEV owner")
	}
}

// A stop that lands while hev's Start is still in flight cannot reach that hev yet. It must not forget the
// owner (a newer session would claim HEV TUN and the old hev would stay up): the start stops hev once Start
// returns, and nobody else claims HEV TUN until then.
func TestStopDuringHevStartIsOwedAndBlocksNewClaims(t *testing.T) {
	hev := &fakeHev{log: &callLog{}, startGate: make(chan struct{})}
	previous := hevTun
	hevTun = hev
	t.Cleanup(func() { hevTun = previous; releaseHevOwner() })
	c := NewCoreController(nil)
	c.state, c.gen = stateStarting, 1
	h := c.beginSessionHev(1, &sessionPlanHev{ConfigYAML: "test", TunFd: 42})
	for hev.log.count("hev.start") == 0 {
		time.Sleep(time.Millisecond)
	}

	if err := stopHevBounded(c, 1, time.Second, nil); err != nil {
		t.Fatalf("stop during start = %v", err)
	}
	if claimHev(NewCoreController(nil), 1) {
		t.Fatal("another session claimed HEV TUN while the old Start was in flight")
	}

	close(hev.startGate)
	<-h.done
	if hev.Running() {
		t.Fatal("the hev that came up after the stop was left running")
	}
	if !claimHev(NewCoreController(nil), 1) {
		t.Fatal("HEV TUN stayed claimed after the owed stop")
	}
}

// AmneziaWG failing to start while hev is still coming up: the session reports Idle only once that hev is
// down, so a host that reconnects on Idle finds HEV TUN free.
func TestAwgStartFailureStopsTheEarlyHevBeforeIdle(t *testing.T) {
	hev := &fakeHev{startGate: make(chan struct{})}
	installOrderedFakes(t, hev)
	startAmneziaWgFn = func(string, int) error {
		for hev.log.count("hev.start") == 0 { // fail once hev's Start is under way
			time.Sleep(time.Millisecond)
		}
		return errors.New("awg refused")
	}
	c := NewCoreController(nil)
	l := &recordingListener{}
	c.SetStateListener(l)

	startErr := make(chan error, 1)
	go func() { startErr <- c.StartSession(hevPlan(t, reserveLocalPort(t), true), 0) }()
	deadline := time.Now().Add(3 * time.Second)
	for hev.log.count("hev.start") == 0 {
		select {
		case err := <-startErr:
			t.Fatalf("StartSession returned (%v) before hev's Start began", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("hev start never began")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-startErr:
		t.Fatalf("StartSession returned (%v) while hev's Start was in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	if c.State() == SessionIdle {
		t.Fatal("the session went idle while its hev was still coming up")
	}
	close(hev.startGate)
	select {
	case err := <-startErr:
		if err == nil || !strings.Contains(err.Error(), "awg refused") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StartSession did not return after hev's Start did")
	}
	if hev.Running() || c.State() != SessionIdle {
		t.Fatalf("hev running = %v, state = %d", hev.Running(), c.State())
	}
}
