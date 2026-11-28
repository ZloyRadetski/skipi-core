#!/usr/bin/env bash
# Regenerates internal/naive/config.pb.go. Needs protoc (downloaded into build/protoc, which is gitignored:
# https://github.com/protocolbuffers/protobuf/releases, v31.1) and the protoc-gen-go that matches the
# google.golang.org/protobuf version in go.mod (installed into the same folder below).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BIN="$ROOT/build/protoc/bin"
if [ ! -x "$BIN/protoc" ] && [ ! -x "$BIN/protoc.exe" ]; then
  echo "protoc not found in $BIN: unpack a protoc release into build/protoc" >&2
  exit 1
fi
VERSION="$(go list -m -f '{{.Version}}' google.golang.org/protobuf)"
GOBIN="$BIN" go install "google.golang.org/protobuf/cmd/protoc-gen-go@$VERSION"
PATH="$BIN:$PATH" protoc --go_out=. --go_opt=paths=source_relative internal/naive/config.proto
echo "generated internal/naive/config.pb.go with protoc-gen-go $VERSION"
