#!/usr/bin/env bash
# One-time VPS setup for go-whois-server. Run as root ON THE SERVER:
#
#   sudo DEPLOY_USER=deploy bash deploy/setup-server.sh
#
# DEPLOY_USER is the existing SSH account that GitHub Actions (or
# deploy.sh) logs in as. It must already exist and have your SSH key.
#
# What it does (safe to re-run; it never overwrites an existing .env):
#   1. creates the locked-down system user "whois" that runs the service
#   2. creates /opt/whois-server, owned by DEPLOY_USER, group whois
#   3. writes a starter /opt/whois-server/.env if none exists
#   4. installs and enables deploy/whois-server.service
#   5. lets DEPLOY_USER run ONLY the exact sudo commands deploys need
set -euo pipefail

APP_DIR=/opt/whois-server
SERVICE=whois-server
RUN_USER=whois
SUDOERS_FILE=/etc/sudoers.d/whois-server-deploy
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="$SCRIPT_DIR/whois-server.service"

die() { echo "error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"
[[ -n "${DEPLOY_USER:-}" ]] || die "set DEPLOY_USER to the SSH account used for deploys"
id "$DEPLOY_USER" >/dev/null 2>&1 || die "user '$DEPLOY_USER' does not exist"
[[ "$DEPLOY_USER" != "root" ]] || die "use a non-root DEPLOY_USER"
[[ -f "$UNIT_SRC" ]] || die "missing $UNIT_SRC"
command -v systemctl >/dev/null || die "systemd is required"

SYSTEMCTL="$(command -v systemctl)"
JOURNALCTL="$(command -v journalctl)"
CHOWN="$(command -v chown)"
NOLOGIN="$(command -v nologin || echo /sbin/nologin)"

# 1. Service user: no login shell, no home directory.
if ! id "$RUN_USER" >/dev/null 2>&1; then
	useradd --system --no-create-home --shell "$NOLOGIN" "$RUN_USER"
	echo "created system user $RUN_USER"
fi

# 2. App directory. DEPLOY_USER owns it so deploys can upload and rename
#    without sudo; group whois can read/enter it, others get nothing.
install -d -o "$DEPLOY_USER" -g "$RUN_USER" -m 750 "$APP_DIR"

# 3. Starter config. The service reads it via EnvironmentFile, and the
#    binary also loads .env from its working directory.
if [[ ! -e "$APP_DIR/.env" ]]; then
	install -o "$DEPLOY_USER" -g "$RUN_USER" -m 640 /dev/null "$APP_DIR/.env"
	cat >"$APP_DIR/.env" <<'EOF'
# go-whois-server configuration. See README.md for every option.
# Bind to localhost if the PHP frontend runs on this same server;
# otherwise use :8080 and firewall it to the frontend's IP.
WHOIS_ADDR=127.0.0.1:8080
WHOIS_TIMEOUT=10s
WHOIS_CACHE_TTL=24h
WHOIS_CACHE_MAX_ENTRIES=10000
WHOIS_RELOAD_MIN_INTERVAL=30m
# Comma-separated IPs/CIDRs allowed to call /whois and /cache/reload.
WHOIS_ALLOW=127.0.0.1
EOF
	echo "wrote starter $APP_DIR/.env (review it)"
else
	echo "kept existing $APP_DIR/.env"
fi

# 4. systemd unit.
install -o root -g root -m 644 "$UNIT_SRC" "/etc/systemd/system/$SERVICE.service"
"$SYSTEMCTL" daemon-reload
"$SYSTEMCTL" enable "$SERVICE" >/dev/null
echo "installed and enabled $SERVICE.service"

# 5. Narrow sudo rights: exactly the commands deploy.yml / deploy.sh run.
#    ':' must be escaped in sudoers command arguments.
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
cat >"$tmp" <<EOF
# Managed by go-whois-server deploy/setup-server.sh
$DEPLOY_USER ALL=(root) NOPASSWD: $SYSTEMCTL restart $SERVICE
$DEPLOY_USER ALL=(root) NOPASSWD: $SYSTEMCTL is-active --quiet $SERVICE
$DEPLOY_USER ALL=(root) NOPASSWD: $JOURNALCTL -u $SERVICE -n 20 --no-pager
$DEPLOY_USER ALL=(root) NOPASSWD: $CHOWN $RUN_USER\:$RUN_USER $APP_DIR/whois-server
EOF
visudo -cf "$tmp" >/dev/null || die "generated sudoers rule failed validation; nothing installed"
install -o root -g root -m 440 "$tmp" "$SUDOERS_FILE"
echo "installed $SUDOERS_FILE"

if [[ -x "$APP_DIR/whois-server" ]]; then
	"$SYSTEMCTL" restart "$SERVICE"
	echo "restarted $SERVICE"
else
	echo
	echo "Setup done. No binary yet: deploy with GitHub Actions (push to main)"
	echo "or run deploy/deploy.sh from your machine. The service starts on first deploy."
fi
