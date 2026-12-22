# Architecture

SKIPI Core is a thin facade over Xray-core and AmneziaWG. The same Go module is shipped two ways:

- Android: `gomobile bind` of the **root package** (`.`), Java package `app.skipi.core.skipicore`.
- Desktop: a c-shared library built from `cmd/skipicore-desktop`, which exports C functions through
  `desktop/bridge` and imports the root package.

## Layout

```
skipicore.go          package doc and the wrapper version
controller.go         CoreController: lifecycle state machine (StartLoop, StopLoop, ForceStop, ...)
controller_stats.go   CoreController traffic-stat methods
session.go            session API: StartSession plan, State, StateListener, AmneziaWG readiness wait
callbacks.go          interfaces the host implements: CoreCallbackHandler, ProcessFinder, SocketProtector
env.go                InitCoreEnv, CoreVersion, CheckVersionX, ReconcileBrowserDialer, env helpers
probes.go             MeasureOutboundDelay/Download, CancelOutboundDownload, FastSelectBestOutbound
certs.go              FetchTlsCertSha256, FetchQuicCertSha256
memory.go             MemoryStats, ReadMemoryStats, ForceFreeMemory
connection_log.go     ConnectionLogEntry and the controller's connection-log methods
amneziawg.go          AmneziaWG exported API and the process-wide runner
amneziawg_settings.go methods of AmneziaWgSettings (validation, IPC config)
amneziawg_runner.go   AmneziaWgRunner (netstack tunnel + SOCKS listener)
amneziawg_socks.go    the runner's SOCKS5 handlers
process_finder_*.go   RegisterProcessFinder: Android implementation / no-op elsewhere (build tags)
naive.go              blank import of internal/naive, so the NaiveProxy outbound is linked into both binaries

internal/hevtun       HEV TUN (hev-socks5-tunnel): cgo on Android and Linux (build/hev static libs), supervised process on Windows, osascript-elevated supervisor on macOS, stub elsewhere
internal/lifecycle    bounded stop (RunBounded), abandoned counter, shared stop operation
internal/xraylog      console log writer registered with Xray
internal/connlog      connection log implementation
internal/trafficstats traffic-counter snapshot and encodings
internal/probe        delay / download / fast-select implementations
internal/certfetch    TLS and QUIC certificate fingerprints
internal/memstats     runtime/metrics reading
internal/amneziawg    value parsing/validation, endpoint resolution, SOCKS5 wire helpers, outbound rewrite
internal/runtimetuning GC percent and soft memory limit (mobile only), GOMAXPROCS, startup GC pause
internal/assets       Xray asset reader (filesystem on desktop, APK fallback on Android/iOS)
internal/naive        NaiveProxy client as a native Xray outbound (cronet): conf, handler, engine pool, dialer, library lookup

desktop/              bridge (C exports), netbind, nmtun, notify, tunhost, include (C header)
cmd/skipicore-desktop c-shared entry point
third_party/          hev-socks5-tunnel submodule + patches; scripts/ builds it and the AAR
patches/              patch sets applied to xray-core at build time (xray-geodata, xray-naive, xray-observatory), see below
tools/xrayoverlay     applies every set under patches/ and prints the go.mod variant to build with
testdata/             public_api.golden, the pinned exported API
```

## The gomobile rule

`gomobile bind` only generates bindings for what is **defined in the bound package**. Therefore:

- Every exported function, method and type lives in the root package. Never use a type alias to an
  `internal/` type and never mention an `internal/` type in an exported signature.
- Types that carry methods (`CoreController`, `AmneziaWgSettings`, `AmneziaWgRunner`) stay in the
  root, because Go methods must be declared next to their type. Their bodies may delegate to
  `internal/`; only machinery that does not need the bound types moves there.
- Plain data types (`MemoryStats`, `ConnectionLogEntry`) stay defined in the root; the internal
  implementation has a twin with identical fields, and a `var _ = Type(internal.Twin{})`
  conversion fails to compile if the two drift apart.
- Exported API is JSON strings and primitives wherever possible: new fields belong in the JSON, not
  in a new bound type.

`api_test.go` enforces this. `TestPublicAPIMatchesGolden` renders every exported declaration of the
root package (all build tags) and compares it with `testdata/public_api.golden`.
`TestPublicAPIDoesNotExposeInternalTypes` fails when an exported signature references `internal/`.

## Adding an exported function

1. Implement it in the matching `internal/<pkg>` (or add a package).
2. Add a thin exported wrapper in the matching root file (or a new root file named after the concern).
3. Review the API change and run `go test -run TestPublicAPIMatchesGolden -update .`; commit the
   updated `testdata/public_api.golden` together with the change. Never regenerate it for a
   refactor that is meant to leave the API alone.
4. If the desktop app needs it, add a C export in `desktop/bridge` and declare it in
   `desktop/include/skipicore_desktop.h`.
5. Keep Android's reflection users in mind: `Skipicore.newCoreController`, `initCoreEnv`,
   `coreVersion`, `measureOutboundDelay`, `readMemoryStats`, `forceFreeMemory`,
   `setAmneziaWgSocketProtector`, and the `CoreController`, `CoreCallbackHandler` and
   `SocketProtector` types must keep their names and signatures.

## Tunnel session

`StartSession(planJSON, tunFd)` makes the controller the whole tunnel session, so hosts only call
start and stop. The plan is `{"xrayConfig": "<json>", "amneziaWg": {"config": "<json>", "socksPort": N}
(optional), "connectionLog": bool, "hev": {"configYaml": "<yaml>", "tunFd": N, "runDirectory": "<dir>",
"macInterface": {"name": "utun9", "mtu": 1500, "addresses": ["198.18.0.1/15", "fc00::1/64"],
"routes": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"], "dns": [...]}} (optional)}`; unknown
fields are ignored. `tunFd` must be positive where hev runs in process (Android, Linux) and is
ignored on Windows and macOS; `executable` is used on Windows and macOS. On macOS `executable`,
`runDirectory` (marker files and the generated hev config, created 0700) and `macInterface` are
required and validated before anything starts: a non-blank name, an IPv4 address, `mtu` > 0 and
only valid IPv4/IPv6 CIDR routes (`dns` is accepted but not configured yet).

1. With `amneziaWg`: start it, then poll a TCP dial to `127.0.0.1:socksPort` until it accepts
   (`awgReadyTimeout`, 8 s). `AmneziaWgRunner.Start` binds the listener before it returns, so the
   first dial normally succeeds; the poll keeps the contract independent of that. Not ready in time:
   AmneziaWG is stopped (bounded) and the error names the port and the timeout.
2. Apply `connectionLog`, then the ordinary `StartLoop` path. An Xray failure stops AmneziaWG.
   With `hev`, HEV TUN is started first, in its own goroutine (`hevStart`), beside AmneziaWG and the loading of the Xray config: bringing hev up (a console process and a Wintun adapter on Windows, the administrator prompt on macOS) does not depend on Xray, and it was the slow part of a tunnel start. The session joins it once Xray is up and waits for its readiness (`hevReadyTimeout`, 5 s; on macOS the supervisor's own 30 s budget when longer). hev only meets traffic when the host installs the routes, after the session returns. A failed or aborted start cancels it (a late answer to the macOS prompt stops the hev that then comes up).
   Not ready or failed: HEV TUN, Xray and AmneziaWG are stopped in reverse.
   Stop order is HEV TUN, Xray, AmneziaWG, each bounded; a hung HEV TUN stop counts as abandoned.
   `QueryTunnelStats` returns hev's packet and byte counters as JSON (desktop:
   `SkipiCoreDesktopQueryTunnelStats`; zeros on Windows).

### HEV TUN per platform

HEV TUN is the TUN implementation everywhere; what differs is how Core runs it
(`internal/hevtun`, selected by build tags, behind the `hevTun` seam):

| Platform | How | TUN | Readiness | Stats |
|---|---|---|---|---|
| Android | static libs linked in process (cgo, `scripts/build-hev-android.sh`) | descriptor from the VpnService (`tunFd`) | ready callback (patch) | hev counters |
| Linux amd64 | static libs linked in process (cgo, `scripts/build-hev-linux.sh`, `build/hev/linux-amd64`) | descriptor Core's desktop TUN opened (`tunFd`) | ready callback (patch) | hev counters |
| Windows | supervised child process: `<executable> <temp config>`, run from the executable's directory (wintun.dll sits there); output goes to Core's log | hev creates the Wintun adapter itself, `tunFd` ignored | no callback across processes: Start waits a 150 ms grace and an earlier exit is a failure (first 4 KB of output in the error); WaitReady only reports whether the process is alive | zeros (counters live in another process) |
| macOS | supervised privileged process (osascript administrator prompt), run by Core: a root `sh` supervisor starts the hev executable Core carries, installs the routes and removes them again on a stop request, hev exit or Core exit (`macsupervisor.go`, `macflow.go`, `hevtun_darwin.go`) | hev creates the utun interface itself, `tunFd` ignored; Core installs address, MTU and routes from `macInterface` | markers in the root-owned `/var/run/skipi-hev.<uid>`, each carrying the session token: `tun-ready` (supervisor pid), `tun-error` (reason), `tun-exit` (cleaned up), up to 30 s after the prompt is answered; `Running` is this session's ready marker naming a live process and no pending `tun-stop` | zeros (counters live in the root process) |

macOS privilege boundary: root writes only into its state directory, which it rebuilds under
`/var/run` for every session (`set -C`, fixed `PATH`, no `chown`). The user's `runDirectory` holds
only `tun-stop`, Core's stop request, which root tests and never touches. Root copies the shipped
hev into the state directory and runs the copy only when its SHA-256 matches the hash Core took at
Start; the config travels base64 inside the script and is written there 0600, and the copy, the
config and the ready marker are removed at the end. A Stop while the administrator prompt is up
ends osascript and leaves `tun-stop`, so a supervisor that still got started leaves before it
configures anything.

hev config policy (every target): `SanitizeConfig` lets through only the known keys of `tunnel`,
`socks5`, `mapdns` and `misc` as single values and refuses everything else, among them
`post-up-script`, `pre-down-script` and `pid-file`. `misc.log-file` is kept where hev runs in
process and dropped in the process modes (Windows, macOS), where hev has more rights than the app.

The process-mode runtime is part of the Core library. `scripts/stage-hev-payload.sh` puts it into
`internal/hevpayload/payload/` before the release build, where `go:embed` carries it: on macOS hev
built from the submodule (`scripts/build-hev-mac.sh`, hev's default build, no in-process patch), on
Windows the official hev 2.20.0 archive (pinned by SHA-256, `scripts/package-hev-windows.sh`: the
executable and `wintun.dll`; since 2.20.0 it is a native build with no MSYS DLLs). The host application ships and downloads no hev, the plan has no
`executable` (an old host that still sends one is ignored), and the hev version and checksums live in
this repository. A build without the payload reports `hevpayload.ErrNotBundled`.

macOS writes the carried hev into the run directory and gives the supervisor the SHA-256 of the
*embedded* bytes: root copies the file and runs the copy only when it has that hash, so replacing the
written file gains nothing. Windows installs the whole runtime (hev and Wintun) into the `hev`
directory next to the Core DLL (the install directory, writable only by administrators, where Core
runs elevated for the adapter) before every start and rewrites any file that differs from what Core
carries. It keeps hev in a kill-on-close job object so it ends with Core even after a crash, and
writes the config into a new temp file whose protected DACL admits only SYSTEM, Administrators
and the owner. Stop terminates the process and waits up to 5 s; a process still alive stays known
so a later Stop or ForceStop can end it. The config is deleted when the process is gone.
Builds without cgo (and other OSes) get the stub that returns "HEV TUN is not built into this Core
on <GOOS>". `scripts/build-hev-linux.sh` builds a patched copy of the submodule with `make static`
(`-fPIC`) and never touches `build/hev/android`; the Android script clears all of `build/hev`.
3. The session owns the runner: `StopLoop`, `StopLoopWithTimeout` and `ForceStop` stop it too (a
   timed-out stop counts as abandoned). A plain `StartLoop` never makes `StopLoop` touch AmneziaWG.
4. `ForceStop` during the AmneziaWG phase bumps the same generation counter as for `StartLoop`, so
   the readiness wait ends within one poll and the start returns an error.

`State()` returns `SessionIdle/Starting/Running/Stopping` and only takes the short lifecycle lock.
`SetStateListener` registers a `StateListener` that is called synchronously on every transition
(failure message or stop error as `detail`), after `c.mu` is released; a panic in it is recovered.
Desktop exposes `SkipiCoreDesktopStartSession`, `SkipiCoreDesktopSessionState` (-1: unknown handle)
and `SkipiCoreDesktopQueryTunnelStats`.

## System proxy

On the desktop the operating system's proxy settings belong to Core too (`desktop/sysproxy`). The host
asks through one C function, `SkipiCoreDesktopSystemProxy(operation, jsonArguments)` (see
`desktopbridge.Runtime.SystemProxy`), and words the result; it keeps no lease and runs no `netsh`,
`reg`, `gsettings` or `networksetup` of its own.

- **One lease protocol** (`Manager`): an exclusive lock file, a lease file written *before* the system is
  touched (phase `prepared`) and marked `active` after, rollback on a failed apply, restore on release,
  and recovery of a lease a crashed run left behind. A restore that fails keeps the lease, so it can be
  retried.
- **One backend per platform** (`Backend`): Windows writes the three WinINet values in HKCU in process
  and tells WinInet (`InternetSetOption`), with a registry marker so a stale lease never overwrites values
  somebody else set; Linux drives `gsettings` and `kwriteconfig` (GNOME and KDE at once); macOS drives
  `networksetup` for every enabled service. Their logic carries no build tags and is tested against
  fakes on every platform; only the registry and WinInet calls are Windows files.
- **Old leases are read.** The files keep the names the Kotlin host used (`system-proxy-lease.json`,
  `linux-…`, `mac-…`), and `decodeLease` accepts its format, so a session of an older app that ended
  without releasing is restored by Core instead of blocking the proxy.

## Patched xray-core

xray-core is neither forked nor vendored. `go run ./tools/xrayoverlay` copies the pinned module to
`build/xray-overlay/xray-core`, applies **every patch set under `patches/`** and prints a `go.mod` variant
(`GOFLAGS="-modfile=$(...)"`; `scripts/build-android.sh` adds the replace to go.mod itself while it runs). Two sets
exist, and two sets may not touch the same xray file:

| Set | What | Needed to build |
|---|---|---|
| `xray-geodata` | geo loading: entry table, packed IP sets (start 2.5x faster, 3x less memory) | no, an optimisation |
| `xray-naive` | `conf.RegisterOutboundConfig`, the one hook the NaiveProxy outbound registers with | **yes**: `internal/naive` does not compile without it |

So every build and test of the Core (CI included) goes through the overlay. The stamp that caches it covers the xray
version, the patch files and go.mod/go.sum, so a new dependency regenerates it. After an xray-core update run
`scripts/check-xray-patches.sh` (each set's README says what to redo).

## NaiveProxy outbound

`"protocol": "naive"` with settings `{address, port, user, pass, quic, serverName, headers, insecureConcurrency}`
(`conf.go` validates; `config.proto` is the stored form, `scripts/gen-naive-proto.sh` regenerates `config.pb.go` with
a protoc in `build/protoc`). The implementation sits on cronet (github.com/sagernet/cronet-go, Chromium's network
stack, pinned to one commit in go.mod; the libcronet binary must come from the same commit).

- **Handler** (`outbound.go`): TCP only, one cronet CONNECT stream per Xray connection, copied both ways with
  `buf.Copy` and `task.Run` like Xray's HTTP outbound. The stream has no half-close, so after the client finished
  uploading the response gets the policy's `DownlinkOnly` time. UDP fails with "naive: UDP is not supported".
  `Close` drops the handler's lease.
- **Pool** (`pool.go`): an engine is a running cronet client (a native thread pool, tens of MB). Engines are shared
  by a key, the fingerprint of the Config and the outbound's socket options (so different `dialerProxy`, mark, ...
  never share). A handler takes a lease when created; the engine starts lazily on the first stream, at most 4 at a
  time (a latency probe of a whole subscription asks for dozens, and a probe that gave up before its engine began
  does not get one); it stays while a lease is held or a stream is open and closes 60 s after neither is true. A
  restarting core therefore finds its engine still there. Each stream attaches its instance's DNS and dialer to the
  engine, so an engine that outlives its instance never uses a closed one.
- **Dialer** (`dialer.go`): cronet gives the server as a name and never asks its resolver for it, so the dialer
  resolves it through Xray's DNS (domainStrategy honoured, addresses tried in turn) and dials with
  `internet.DialSystem` and the outbound's sockopt, which is how the desktop egress controller and link binding
  apply. A TCP socket comes back as a bare `*net.TCPConn` and cronet dups its descriptor (no relay). UDP for QUIC:
  DialSystem returns a `PacketConnWrapper` around an unconnected dual-stack socket, which is connected by hand
  (`udpconnect_*.go`) and returned as a type cronet can reach the `*net.UDPConn` through. With a `dialerProxy` the
  handler's own `internet.Dialer` is used with the unresolved name; that connection is a pipe and cronet relays it
  through a socket pair (costs CPU, the only way through a chain). sendThrough works through
  `SetOutboundGateway`.
- **Traffic counters**: Xray counts `outbound>>>TAG>>>traffic>>>uplink|downlink` on the connections the outbound
  handler dials (`Handler.Dial`), which never sees the naive socket (cronet owns it). So `Process` wraps the stream in
  `stat.CounterConnection` with those counters (payload bytes: uplink = written to the stream, downlink = read),
  resolved once per handler and only when the stats feature exists and the system policy asks for them. With a
  `dialerProxy` `Handler.Dial` already counts the wire bytes to the next hop, so the stream is not counted again.
- **Resolver** (`resolver.go`): answers A and AAAA of the names the engine resolves itself through Xray's DNS.
  DNS-over-HTTPS is off in the engine (checked against a NetLog in the integration test).
- **Receive window**: the library default on desktop; 8 MiB on Android for HTTP/2 (the library's default is 128 MiB)
  unless `receive_window` is set.
- **Build split**: files that touch cronet carry `android || with_purego` (`engine_cronet.go`); anything else gets
  `engine_stub.go`, so the outbound still parses and loads but its streams fail with "naive: not available in this
  build". Android links cronet statically, one `lib_android_<arch>.go` per ABI (NDK r28 or newer; never import
  `cronet-go/all`). Desktop loads libcronet at run time (`-tags with_purego`).
- **Library lookup** (`library.go`, `module_*.go`): `SKIPI_CRONET_LIBRARY` if set, else `libcronet.dll|so|dylib`
  next to the Core library (macOS also `../Frameworks`), never PATH or the working directory. The Core library's
  folder is found from the address of our own code: `GetModuleHandleEx(FROM_ADDRESS)` on Windows, `/proc/self/maps`
  on Linux, `dladdr` through purego on macOS. The path is absolute and given to `cronet.LoadLibrary` before the first
  client; a missing file is an ordinary error from `Process` naming the expected path.

## Test seams

`createCoreInstance`, `startCoreInstance`, `awgStop`, `startAmneziaWgFn`, `awgReadyTimeout`, `hevTun`, `hevReadyTimeout`,
`defaultStopTimeout` and `forceStopTimeout`
(controller.go, amneziawg.go) are package-level variables so `stop_timeout_test.go` can simulate a
hanging Xray or AmneziaWG close. `internal/naive` has `factory` (what makes a cronet client; tests run the pool and
handlers on a fake), `defaultPool`, the pool's `start`/`afterFunc` (a fake clock for the idle close) and
`trustedRoots` (the integration test trusts its own CA). The end-to-end test needs `-tags with_purego` and
`SKIPI_NAIVE_IT=1`, `SKIPI_CRONET_LIBRARY`, `SKIPI_NAIVE_SINGBOX`; everything else in `internal/naive` runs on any
host, with or without the tag. Tests that touch unexported root state live in the root package;
tests of an implementation live next to it in `internal/`.
