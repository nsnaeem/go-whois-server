#!/usr/bin/env bash
# Manual deploy of go-whois-server to a VPS prepared with setup-server.sh.
# Does the same as .github/workflows/deploy.yml, plus a health check and
# automatic rollback to the previous binary if the new one fails.
#
#   DEPLOY_HOST=203.0.113.10 DEPLOY_USER=deploy ./deploy/deploy.sh
#
# Optional:
#   DEPLOY_PORT=22                  SSH port
#   DEPLOY_KEY=~/.ssh/id_ed25519    SSH private key (default: ssh's normal choice)
#   HEALTH_URL=http://127.0.0.1:8080/healthz   checked FROM the server
#   SSH_OPTS="-J bastion"           extra ssh/scp options (word-split)
#   SKIP_TESTS=1                    skip go test (not recommended)
set -euo pipefail

: "${DEPLOY_HOST:?set DEPLOY_HOST}"
: "${DEPLOY_USER:?set DEPLOY_USER}"
DEPLOY_PORT="${DEPLOY_PORT:-22}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/healthz}"
APP_DIR=/opt/whois-server
SERVICE=whois-server

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

ssh_opts=(-p "$DEPLOY_PORT" -o BatchMode=yes)
scp_opts=(-P "$DEPLOY_PORT" -o BatchMode=yes)
if [[ -n "${DEPLOY_KEY:-}" ]]; then
	ssh_opts+=(-i "$DEPLOY_KEY")
	scp_opts+=(-i "$DEPLOY_KEY")
fi
if [[ -n "${SSH_OPTS:-}" ]]; then
	read -r -a extra <<<"$SSH_OPTS"
	ssh_opts+=("${extra[@]}")
	scp_opts+=("${extra[@]}")
fi
target="$DEPLOY_USER@$DEPLOY_HOST"

cd "$REPO_DIR"
if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then
	echo "warning: working tree has uncommitted changes; deploying them anyway" >&2
fi
version="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

if [[ "${SKIP_TESTS:-}" != 1 ]]; then
	echo "==> go test ./..."
	go test ./...
fi

echo "==> building linux/amd64 binary ($version)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
	go build -trimpath -ldflags="-s -w" -o "$BUILD_DIR/whois-server" .

echo "==> uploading to $target"
ssh "${ssh_opts[@]}" "$target" "mkdir -p $APP_DIR/deploy_tmp"
scp "${scp_opts[@]}" "$BUILD_DIR/whois-server" "$target:$APP_DIR/deploy_tmp/whois-server"

echo "==> swapping binary and restarting $SERVICE"
# Uses only the sudo commands granted by setup-server.sh.
remote_env="$(printf 'APP_DIR=%q SERVICE=%q HEALTH_URL=%q' "$APP_DIR" "$SERVICE" "$HEALTH_URL")"
ssh "${ssh_opts[@]}" "$target" "$remote_env bash -s" <<'REMOTE'
set -euo pipefail
cd "$APP_DIR"

healthy() {
	sudo systemctl is-active --quiet "$SERVICE" || return 1
	command -v curl >/dev/null || return 0 # no curl: process check only
	for _ in 1 2 3 4 5; do
		curl -fsS -m 3 "$HEALTH_URL" >/dev/null 2>&1 && return 0
		sleep 1
	done
	return 1
}

chmod +x deploy_tmp/whois-server
had_prev=0
if [[ -f whois-server ]]; then
	cp -f whois-server whois-server.prev
	had_prev=1
fi
mv -f deploy_tmp/whois-server whois-server # same filesystem: atomic rename
rm -rf deploy_tmp
sudo chown whois:whois "$APP_DIR/whois-server"
sudo systemctl restart "$SERVICE"
sleep 2

if healthy; then
	echo "OK: $SERVICE is running and healthy"
	exit 0
fi

echo "FAILED: new binary is not healthy. Recent logs:" >&2
sudo journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
if [[ $had_prev == 1 ]]; then
	echo "rolling back to previous binary" >&2
	mv -f whois-server.prev whois-server
	sudo chown whois:whois "$APP_DIR/whois-server"
	sudo systemctl restart "$SERVICE"
	sleep 2
	if healthy; then
		echo "rollback OK: previous version is running" >&2
	else
		echo "rollback ALSO unhealthy; check the server" >&2
	fi
fi
exit 1
REMOTE

echo "==> deployed $version to $DEPLOY_HOST"
