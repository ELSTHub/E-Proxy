#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-1.0.0}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"

echo "==> Building web console"
cd "$ROOT/web"
if [ ! -d node_modules ]; then
  npm install
fi
npm run build
cd "$ROOT"

mkdir -p "$OUT_DIR"

build() {
  local goarch="$1"
  local out="$OUT_DIR/eproxy-linux-$goarch"
  echo "==> Building $out"
  CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$out" ./cmd/eproxy
}

build amd64
build arm64

echo "==> Done"
ls -lh "$OUT_DIR"
