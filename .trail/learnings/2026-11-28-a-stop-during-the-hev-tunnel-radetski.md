---
title: "A stop during the hev tunnel's start is owed and carried out when the start returns; tests must wait for that late stop"
author: Radetski
date: 2026-11-28
branch: feat/naive
id: l-517c364f
scope: repo
status: active
src: agent
touches:
  - controller.go
  - controller_test.go
  - desktop/bridge/bridge.go
  - desktop/bridge/bridge_test.go
  - desktop/egress/dialer.go
  - desktop/multilink/identity_test.go
  - desktop/multilink/phone_test.go
  - desktop/multilink/sched.go
  - desktop/multilink/sched_starve_test.go
  - desktop/multilink/sched_test.go
---

## Decided
A stop that arrives while the hev tunnel's Start is still running does not stop hev or forget its owner. It marks the stop as owed, and the start stops hev as soon as Start returns. Until then no other session can claim the tunnel and gets a busy error. Before this, the stop was a no-op that cleared the owner, so a quick reconnect could leave the old hev running.

## Watch out
Session tests that end while a late hev stop still runs in the background leak the stop gate into the next test. The next test then fails with "HEV TUN is busy stopping the previous session" and AbandonedInstances = 1. This only shows in a full package run (order and timing), not when the test runs alone. A test whose hev comes up after an abort must wait until the stop gate is free before it returns.

In the code: session_hev.go hevOwner.starting / stopAfterStart, claimHevFor, endHevStart; hev_session_test.go waitHevStopGateFree used by TestForceStopWhileHevStartIsHeldEndsTheStartAndLeavesNothingRunning.
