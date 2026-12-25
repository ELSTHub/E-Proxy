#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

SERVICE_NAME="eproxy"
BIN_PATH="/usr/local/bin/eproxy"
CONFIG_DIR="/etc/eproxy"
CONFIG_FILE="$CONFIG_DIR/eproxy.yaml"
DATA_DIR="/var/lib/eproxy"
SERVICE_USER="eproxy"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ "${1:-}" = "--uninstall" ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root" >&2
    exit 1
  fi
  systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
  rm -f "$SERVICE_FILE"
  systemctl daemon-reload
  rm -f "$BIN_PATH"
  echo "Uninstalled ${SERVICE_NAME}. Kept ${CONFIG_DIR} and ${DATA_DIR}."
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root" >&2
  exit 1
fi

BIN_SRC="${BIN_SRC:-$ROOT/dist/eproxy-linux-${GOARCH}}"
if [ ! -f "$BIN_SRC" ]; then
  echo "Binary not found: $BIN_SRC" >&2
  echo "Build it first with: ./scripts/build.sh (or set BIN_SRC=/path/to/eproxy)" >&2
  exit 1
fi

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -m 0755 "$CONFIG_DIR"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"

if [ ! -f "$CONFIG_FILE" ]; then
  cat > "$CONFIG_FILE" <<'EOF'
# E-Proxy configuration file
# Managed from the web console. CLI flags and environment variables override these values.
http_addr: ":3128"
socks_addr: ":1080"
admin_addr: ":8080"
db_driver: "sqlite"
db_dsn: "/var/lib/eproxy/eproxy.db"
admin_allow: "127.0.0.1/32,::1/128"
trust_proxy: false
EOF
  chmod 0600 "$CONFIG_FILE"
  chown root:root "$CONFIG_FILE"
  echo "==> Created default config: $CONFIG_FILE"
fi

install -m 0755 "$BIN_SRC" "$BIN_PATH"
install -m 0644 "$ROOT/deploy/eproxy.service" "$SERVICE_FILE"

systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"

echo "==> ${SERVICE_NAME} installed and started"
systemctl --no-pager --full status "$SERVICE_NAME" || true
