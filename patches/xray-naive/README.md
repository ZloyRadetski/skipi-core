# Registration hook for outbounds defined outside xray-core

SKIPI Core implements the NaiveProxy client as a native Xray outbound in `internal/naive`. Xray's JSON loader
(`infra/conf`) keeps its table of outbound protocols in an unexported variable, so a package of ours cannot add
`"protocol": "naive"` to it. This patch set is the whole bridge, one new file and no change to an existing xray
file:

- `_add/infra/conf/skipi_outbounds.go`: `RegisterOutboundConfig(name, creator)`, which adds a creator to
  `outboundConfigLoader`. `internal/naive` calls it from `init`.

The set is applied like `xray-geodata` (`go run ./tools/xrayoverlay` applies every set under `patches/`), so
every build and test of the Core needs the overlay's `-modfile`. Without it `internal/naive` does not compile:
`conf.RegisterOutboundConfig` does not exist in the upstream module.

## Updating xray-core

The file touches `outboundConfigLoader` (infra/conf/xray.go) and `JSONConfigLoader.cache`, `ConfigCreator`
and `ConfigCreatorCache.RegisterCreator` (infra/conf/loader.go). If upstream renames or moves one of them, the
build fails to compile: adjust the file. `scripts/check-xray-patches.sh` builds and tests `internal/naive`
against the patched module.
