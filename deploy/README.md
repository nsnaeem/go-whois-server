# Deploying go-whois-server

The server runs as a systemd service on a Linux VPS. There are two ways to
deploy, and both put the binary in the same place:

- **Automatic:** every push to `main` runs `.github/workflows/deploy.yml`. It
  tests, builds, uploads and restarts the service.
- **Manual:** `deploy/deploy.sh` does the same from your own machine, plus a
  health check and automatic rollback.

Before the first deploy, prepare the server once with `deploy/setup-server.sh`.

| File | Runs on | Purpose |
|---|---|---|
| `whois-server.service` | server | systemd unit (runs as user `whois`, reads `/opt/whois-server/.env`) |
| `setup-server.sh` | server, as root, once | creates the user, directory, config, unit and sudo rule |
| `deploy.sh` | your machine | test, build, upload, restart, health check, rollback |

## Layout on the server

```
/opt/whois-server/            owner: <deploy user>, group: whois, mode 750
├── whois-server              the binary (owner whois)
├── whois-server.prev         previous binary, kept by deploy.sh for rollback
└── .env                      configuration (mode 640, readable by whois)
```

The service runs as the system user `whois`, which has no login shell and no
home directory, under the hardening options in `whois-server.service`.
Deploys log in as a separate SSH user (called the *deploy user* below). That
user owns the directory, so it can upload files without root. Its sudo rights
are limited to the four commands deploys need.

## 1. One-time server setup

Requirements: a Linux server with systemd, and an existing non-root SSH user
that has your deploy key in `~/.ssh/authorized_keys`. The binary is static
(`CGO_ENABLED=0`), so nothing else needs to be installed. `curl` is optional
and used for the health check.

Copy the `deploy/` folder to the server, then run as root:

```bash
sudo DEPLOY_USER=deploy bash deploy/setup-server.sh
```

The script:

1. creates the system user `whois`
2. creates `/opt/whois-server` (owner the deploy user, group `whois`, mode 750)
3. writes a starter `/opt/whois-server/.env`, unless one already exists
4. installs `whois-server.service` and enables it at boot
5. installs `/etc/sudoers.d/whois-server-deploy`, checked with `visudo`
   before it is installed, which lets the deploy user run only:
   ```
   systemctl restart whois-server
   systemctl is-active --quiet whois-server
   journalctl -u whois-server -n 20 --no-pager
   chown whois:whois /opt/whois-server/whois-server
   ```

You can run it again at any time: it never overwrites an existing `.env`, and
it re-installs the unit and sudo rule, so re-run it after changing
`whois-server.service`.

### Configure `.env`

Edit `/opt/whois-server/.env` (the options are listed in the main
[README](../README.md#configuration)). For a PHP frontend:

- **PHP frontend on the same server:** keep `WHOIS_ADDR=127.0.0.1:8080` and
  `WHOIS_ALLOW=127.0.0.1`. Port 8080 is then not reachable from outside.
- **PHP frontend on another server:** set `WHOIS_ADDR=:8080` and
  `WHOIS_ALLOW=<frontend IP>`, and also restrict port 8080 in the firewall,
  for example:
  ```bash
  # firewalld (AlmaLinux/RHEL)
  firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=<frontend IP> port port=8080 protocol=tcp accept'
  firewall-cmd --reload
  # ufw (Debian/Ubuntu)
  ufw allow from <frontend IP> to any port 8080 proto tcp
  ```
- **Behind nginx or another reverse proxy:** set `WHOIS_TRUSTED_PROXIES` to
  the proxy's address so the allow-list sees the real client IP.

Config changes take effect after `sudo systemctl restart whois-server`.

A port below 1024 (for example `:80`) would need extra privileges. Use 8080,
and put nginx in front if you need port 80/443.

## 2a. Automatic deploys (GitHub Actions)

Add these repository secrets under **Settings → Secrets and variables →
Actions**:

| Secret | Value |
|---|---|
| `VPS_HOST` | server hostname or IP |
| `VPS_USERNAME` | the deploy user (same as `DEPLOY_USER` above) |
| `VPS_SSH_KEY` | private key whose public half is in that user's `authorized_keys` |
| `VPS_PORT` | SSH port (optional, default 22) |

After that, every push to `main` deploys. You can also start a deploy by hand
from **Actions → Build and Deploy to VPS → Run workflow**. If the service does
not come up, the job fails and prints the last 20 journal lines. Unlike
`deploy.sh`, the workflow does **not** roll back automatically; see
[Rollback](#rollback).

Use a dedicated key for CI (`ssh-keygen -t ed25519 -f whois-deploy -N ''`),
not your personal key.

## 2b. Manual deploys (`deploy.sh`)

From a checkout with Go installed:

```bash
DEPLOY_HOST=203.0.113.10 DEPLOY_USER=deploy ./deploy/deploy.sh
```

Optional settings:

| Variable | Default | Meaning |
|---|---|---|
| `DEPLOY_PORT` | `22` | SSH port |
| `DEPLOY_KEY` | ssh default | private key file |
| `SSH_OPTS` | empty | extra ssh/scp options, e.g. `"-J bastion"` |
| `HEALTH_URL` | `http://127.0.0.1:8080/healthz` | checked **on the server**; change it if `WHOIS_ADDR` uses another port |
| `SKIP_TESTS` | unset | `1` skips `go test` (not recommended) |

The script:
1. runs `go test ./...` and builds the linux/amd64 binary exactly as CI does
2. uploads the binary and keeps the current one as `whois-server.prev`
3. swaps the new binary in with an atomic rename, then restarts the service
4. checks `systemctl is-active` and `HEALTH_URL`
5. if that check fails, prints the journal, puts the previous binary back,
   restarts, and exits with status 1

It warns, but continues, if your working tree has uncommitted changes.

## Rollback

`deploy.sh` rolls back automatically. To roll back by hand, for example after
a bad CI deploy:

```bash
# on the server, as the deploy user, if whois-server.prev exists (left by deploy.sh)
cd /opt/whois-server
mv -f whois-server.prev whois-server
sudo chown whois:whois /opt/whois-server/whois-server
sudo systemctl restart whois-server
```

The CI workflow doesn't keep a previous binary. If it deployed a bad build,
revert the commit and push (CI then deploys the reverted code), or run
`git checkout <good commit> && ./deploy/deploy.sh` from your machine.

## Day-to-day commands

```bash
systemctl status whois-server              # state, PID, recent log lines
journalctl -u whois-server -f              # follow logs
curl -s 127.0.0.1:8080/healthz             # {"status":"ok"}
sudo systemctl restart whois-server        # after editing .env
```

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `sudo: a password is required` in the CI log | sudo rule missing or for a different user: re-run `setup-server.sh` with the right `DEPLOY_USER` |
| `Permission denied` on upload / `mv` | `/opt/whois-server` isn't owned by the deploy user: re-run `setup-server.sh` |
| service restarts in a loop | check `journalctl -u whois-server`; usually an invalid value in `.env` (e.g. a bad `WHOIS_ALLOW` entry stops it at startup on purpose) |
| `bind: permission denied` | `WHOIS_ADDR` uses a port below 1024 |
| health check fails but service is active | `HEALTH_URL` doesn't match `WHOIS_ADDR` |
| `403 forbidden` from the frontend | the frontend's IP is missing from `WHOIS_ALLOW` (or set `WHOIS_TRUSTED_PROXIES` behind a proxy) |
