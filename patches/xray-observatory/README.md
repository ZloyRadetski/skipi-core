# Balancer probes that cost less battery and do not race

Xray's observatory (the prober behind a leastPing balancer) requests a URL through every member each round. SKIPI runs
a round every 15 seconds over up to 16 members, which upstream does in a way that is expensive on a phone.

- `modify/app/observatory/observer.go.patch`
  - **Probing rests while the balancer is idle.** A balancer reads the results (`GetObservation`) for each connection it
    routes. The next round starts only if they were read since the last one. The first round always runs, and under
    traffic the interval is unchanged. After a pause the first connection uses the last known results and starts a
    round.
  - **The results are read under the lock.** Upstream returns the live list, which the running round rewrites: a data
    race between routing and probing. `GetObservation` now returns a copy.
- `_add/app/observatory/skipi_probe_test.go`: tests for both (the second with `-race`), and that a probe leaves no connection open, which
  upstream takes care of itself since v26.12.

The metrics page and the observatory API also call `GetObservation`: polling them keeps the probing going.

The burst observatory, the prober behind a leastLoad balancer with settings, gets the same rest:

- `modify/app/observatory/burst/*.patch`
  - **Probing rests while the balancer is idle**, by the same rule: the next round starts only if the results were read
    since the last one. The first round always runs.
  - **The results do not age during the rest.** They expire after two periods, and a member without results counts as
    dead: after a pause the first connection would go to the fallback although every server works.
  - **The first connection after a rest starts a check at once**; a round alone spreads its probes over the period.
- `_add/app/observatory/burst/skipi_probe_test.go`: tests for the three.

## Updating xray-core

If a patch no longer applies, redo its changes in `app/observatory/observer.go` or `app/observatory/burst/`. If upstream made one of them,
drop it here. Test: `GOFLAGS=-modfile=$(go run ./tools/xrayoverlay) go test -race github.com/xtls/xray-core/app/observatory/...`
