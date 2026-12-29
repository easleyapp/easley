# Install Easley on Ubuntu

Install Easley on the Ubuntu server that runs Docker and Dokku. For an existing
server, follow [Upgrade an existing installation](#upgrade-an-existing-installation).
Replace the example domain and email addresses with your own.

## 1. Prepare the dependencies

Start with Ubuntu Server 24.04 or 26.04 LTS on x86-64 (amd64), with at least
4 cores or vCPUs, 8 GiB RAM and 100 GB SSD storage. You need sudo access.

Install these dependencies:

| Dependency | Requirement |
|---|---|
| [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) and [Dokku](https://dokku.com/docs/getting-started/installation/) | Dokku 0.38.33 or later, with its standard plugins and the `docker-local` scheduler. |
| Python and build tools | CPython 3.15.2, [uv](https://docs.astral.sh/uv/getting-started/installation/) or pip, security-patched Git 2.43 or later, and Make. |
| [Standalone Tailwind CLI](https://github.com/tailwindlabs/tailwindcss/releases/tag/v4.3.3) | Tailwind v4, installed as `tailwindcss` on `PATH`. |
| Private administration network and host firewall | Allow SSH only on your private administration network over IPv4 and IPv6. |
| DNS and TLS reverse proxy | The example uses [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/). To use your own proxy and VPN, follow [Install behind an existing VPN](#install-behind-an-existing-vpn). |
| SMTP | Credentials and a verified sender for sign-in, email verification and password recovery. Use SMTP with TLS even if public signup is disabled. |

Configure Docker to use the `iptables` firewall backend with `iptables` and
`ip6tables`. Enable IPv6 and assign Docker a private subnet that does not overlap
your other networks, even on an IPv4-only public connection.

Point `example.com` and `*.example.com` at your TLS reverse proxy. Forward both
to `http://127.0.0.1:8080` with the original `Host` header. The trusted proxy
must replace any incoming `CF-Connecting-IP` with the client IP it sees. Keep
the control listener, Docker and app ports off public interfaces. If you use
Cloudflare Tunnel, enable HTTPS redirects and keep edge caching, Cloudflare
Access, browser challenges and response rewriting off for these routes.

From a root shell on the server, select Dokku's scheduler and check Docker's
firewall chains:

```bash
dokku scheduler:set --global selected docker-local
iptables -w -S DOCKER-USER
ip6tables -w -S DOCKER-USER
```

If either chain is missing, fix Docker's configuration so Docker creates it.
See [Network policy](GUIDE.md#network-policy).

### Install behind an existing VPN

1. Choose a registered domain for `SITE_DOMAIN` and an HTTPS control URL for
   `BASE_URL`. In the DNS resolver used by your VPN clients, point the control
   hostname and the wildcard under `SITE_DOMAIN` to the server's private IP.
2. Run a TLS reverse proxy on the same server. Use certificates trusted by your
   clients for the control and wildcard app hostnames. Listen for HTTPS on the
   private IP and forward requests to `127.0.0.1:8080`, preserving the original
   `Host` header. Keep `BEHIND_PROXY=true` and leave the Easley listener on
   loopback.
3. Configure the proxy to discard any incoming `CF-Connecting-IP` header and
   set it to the client IP it sees on the VPN connection. Easley uses this
   header for rate limits on proxied requests. Without it, VPN clients share
   the loopback proxy's rate limit.
4. Allow HTTPS and SSH only from your VPN over IPv4 and IPv6. Check the
   installation from a VPN client.

API and MCP clients need network access to the private Easley hostnames.
For custom app hostnames, see [Optional custom app domains](#optional-custom-app-domains).

## 2. Clone and install Easley

In the server's root shell, replace `YOUR_EASLEY_REPO_URL` with your clone URL
and run:

```sh
git clone YOUR_EASLEY_REPO_URL /opt/easley
cd /opt/easley
uv sync --locked --no-dev
make css
```

For pip, run this from the checkout instead:

```sh
python3.15 -m venv .venv
make css
.venv/bin/python -m pip install .
```

Pip resolves dependencies from `pyproject.toml`; uv uses `uv.lock`.

Link the installed command to the path used by the systemd units:

```sh
ln -sT /opt/easley/.venv/bin/easley /usr/local/bin/easley
```

## 3. Configure Easley

From `/opt/easley`, copy `.env.example` to `/etc/easley/easley.env` with
root-only permissions:

```sh
install -d -m 0700 /etc/easley /var/lib/easley
install -m 0600 .env.example /etc/easley/easley.env
nano /etc/easley/easley.env
```

Set the following values. Use your own domain, administrator email, and SMTP
settings.

```env
EASLEY_ENV=prod
BASE_URL=https://example.com
SITE_DOMAIN=example.com
SITE_PORT=
BEHIND_PROXY=true
DB_PATH=/var/lib/easley/easley.db
SOURCES_DIR=/var/lib/easley/sources
DATA_DIR=/var/lib/easley/data
SUBMISSIONS_DIR=/var/lib/easley/submissions
ADMIN_EMAILS=admin@example.com
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=your-smtp-username
SMTP_PASS=your-smtp-password
SMTP_FROM=noreply@example.com
SMTP_TLS=starttls
```

Keep `SITE_PORT` and `DEV_TOKEN` empty. If your SMTP server uses implicit TLS
on port 465, set `SMTP_PORT=465` and `SMTP_TLS=implicit`. Easley reads this file
through `-env`; environment variables take precedence. See
[`.env.example`](.env.example) for optional settings, including public signup and
workspace limits.

If you run a modified deployment, see [Source code link](GUIDE.md#source-code-link)
for how to offer the corresponding source.

## 4. Start Easley

In the server's root shell, set the password for the email in `ADMIN_EMAILS`.
Then apply the network policy and start Easley.

```sh
/usr/local/bin/easley admin set-password --email admin@example.com \
  --env /etc/easley/easley.env
/usr/local/bin/easley network-init &&
  /usr/local/bin/easley serve -env /etc/easley/easley.env
```

Leave the server running in the foreground while you check the installation.
If `network-init` fails, see [Network policy](GUIDE.md#network-policy).

## 5. Check the installation

Open <https://example.com/admin/login> in your browser, using your own hostname.
Sign in with the administrator email and password you set. The admin page
should open with a **Create workspace** action.

If the page does not open, visit `/healthz` on the same hostname. A healthy
server returns `ok`. If it does not, check DNS, the reverse proxy and the server
log. With systemd, read the log with `journalctl -u easley.service`.

## After setup

See [Production operations](GUIDE.md#production-operations) for backups,
monitoring, and runtime secrets.

### Run Easley at boot

Stop the foreground server with Ctrl+C. Install the network-policy unit:

```sh
install -m 0644 /opt/easley/scripts/systemd/easley-network-init.service \
  /etc/systemd/system/
```

Create `/etc/systemd/system/easley.service` with these settings. The service
runs as root to invoke Docker and Dokku.

```ini
[Unit]
Description=Easley hosting server
After=network-online.target docker.service dokku.service easley-network-init.service
Wants=network-online.target
Requires=docker.service easley-network-init.service

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/var/lib/easley
UMask=0077
ExecStartPre=/usr/local/bin/easley network-init -check
ExecStart=/usr/local/bin/easley serve -env /etc/easley/easley.env
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
```

Load and start both units:

```sh
systemctl daemon-reload
systemctl enable --now easley-network-init.service easley.service
```

Open `/admin/login` again to check the service. If the network-policy unit
fails, check `journalctl -u easley-network-init.service` before starting Easley.
See [Network policy](GUIDE.md#network-policy) for Docker restart behavior.

### Optional custom app domains

Set up Cloudflare for SaaS once for your installation. Each customer connects one
hostname from their app and adds the DNS records at their provider.

1. Enable [Cloudflare for SaaS](https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/start/getting-started/)
   on your Easley zone.
2. Create a proxied hostname such as `domains.example.com` that reaches your
   tunnel. Set it as the SaaS fallback origin and use it as the customer CNAME
   target. Check that Cloudflare shows the fallback as active.
3. Route customer hostnames to the Easley listener, keeping the existing control
   and app routes and preserving the original `Host` header. If you use a final
   catch-all, point it to `http://127.0.0.1:8080`. Easley returns 404 for unknown
   hosts.

   For a remotely managed tunnel, use Cloudflare's
   [Tunnel configuration API](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/configurations/methods/update/):
   fetch and save the current configuration with
   `GET /accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations`. Use a
   temporary token scoped to that account with
   **Account → Cloudflare Tunnel → Edit**.

   `PUT` at the same path replaces the configuration. Read it again before
   updating. If the final rule is a catch-all, send the full `config` object
   with only that rule's `service` changed. Keep the preceding routes in order
   and leave global and catch-all `httpHostHeader` unset. Read back the change,
   then revoke the temporary token.
4. Create an API token restricted to your Easley zone with **SSL and Certificates
   Write** permission.
5. In your server's root shell, open `/etc/easley/easley.env` and enter the zone
   ID, restricted token and routing target. Replace these placeholders with your
   values.

   ```env
   CLOUDFLARE_ZONE_ID=<your-32-character-zone-id>
   CLOUDFLARE_API_TOKEN=<your-zone-scoped-token>
   CUSTOM_DOMAIN_TARGET=domains.example.com
   WORKSPACE_DOMAIN_LIMIT=6
   CUSTOM_DOMAIN_LIMIT=100
   ```

   Set the zone ID, token and target together. Both limits count pending and
   connected hostnames. Lowering a limit preserves existing registrations.
6. Enable HTTPS redirects. Turn off edge caching, Cloudflare Access, browser
   challenges and response rewriting for custom app hostnames.
7. Restart Easley. Connect a test domain from an app and open it over HTTPS.
   See [Custom app domains](GUIDE.md#custom-app-domains) for the customer steps.

For a root domain on Cloudflare, add a DNS-only CNAME at `@` pointing to the
configured target. Cloudflare flattens the CNAME. Other providers need CNAME
flattening or ALIAS support at the root.

Hostname activation and certificate issuance finish separately. A domain already
on Cloudflare cannot use
[hostname TXT pre-validation](https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/domain-support/hostname-validation/pre-validation/),
so it may need a DNS change before activation.

If HTTPS is active but the routing check fails, check DNS, the fallback origin
and the catch-all. Confirm that the customer's original `Host` reaches Easley.

### Optional backups and monitoring

In your server's root shell, install the daily backup timer and host check:

```bash
install -d -m 0700 /var/backups/easley
install -m 0644 /opt/easley/scripts/systemd/easley-backup.service \
  /opt/easley/scripts/systemd/easley-backup.timer /etc/systemd/system/
install -d -m 0755 /usr/local/libexec/easley
install -m 0755 /opt/easley/scripts/host-check.sh /usr/local/libexec/easley/host-check.sh
systemctl daemon-reload
systemctl enable --now easley-backup.timer
systemctl start easley-backup.service
```

See [Monitoring](GUIDE.md#monitoring) to check the timer and the latest backup.
See [Backup and restore](GUIDE.md#backup-and-restore) for what the backup contains.

Run the host check with access to Docker and both firewall tables. Its
network-policy check has a 30-second timeout. Set `EASLEY_NETWORK_CHECK_TIMEOUT`
to change it, or set `EASLEY_BIN` and `EASLEY_TIMEOUT_BIN` if you installed the
commands elsewhere. If the policy check fails, run `easley network-init -check`
for details.

#### Optional local backup rotation

Use [`scripts/rotate-local-backups.py`](scripts/rotate-local-backups.py) to keep
one restore-tested snapshot and the two newest unpinned backups. The script
rotates recognized Easley snapshots only.

After verifying a restore, install the script and preview which snapshots it
would remove. Replace the example pin with the name of the verified backup:

```sh
install -m 0755 scripts/rotate-local-backups.py /usr/local/libexec/easley/
/usr/local/libexec/easley/rotate-local-backups.py -out /var/backups/easley \
  -pin easley-backup-20261223T000000Z
```

To enable rotation only after a successful scheduled backup, use
`systemctl edit easley-backup.service` to add this override with the same pin:

```ini
[Service]
ExecStartPost=/usr/local/libexec/easley/rotate-local-backups.py -out /var/backups/easley -pin easley-backup-20261223T000000Z -apply
```

Changing the pin makes the old pinned snapshot eligible for removal on the
next successful backup. Before changing it, verify a restore of the replacement.

#### Optional Telegram capacity alerts

Get a bot token and chat ID from [Telegram signup alerts](#optional-telegram-signup-alerts).
On the server, save them as `{"token":"…","chat_id":123}` in
`/etc/easley/capacity-alerts-telegram.json`, readable only by root (`0600`).

From your Easley checkout on the server, install the timer, check what it will
monitor, and send a test message before enabling it:

```sh
install -m 0644 scripts/systemd/easley-capacity-alerts.service \
  scripts/systemd/easley-capacity-alerts.timer /etc/systemd/system/
/usr/local/bin/easley capacity-alerts -env /etc/easley/easley.env -check
/usr/local/bin/easley capacity-alerts -env /etc/easley/easley.env \
  -credentials /etc/easley/capacity-alerts-telegram.json -test
systemctl daemon-reload
systemctl enable --now easley-capacity-alerts.timer
```

The timer checks `/` and the configured app data directory every ten minutes.
For a disk mounted elsewhere, set `-filesystem` to its mount point in the
service command.

#### Optional Telegram signup alerts

Create a bot with [@BotFather](https://t.me/BotFather), open its private chat and
send `/start`.

On your server, enter the bot token at the prompt and note your chat ID:

```bash
read -r -s -p 'Telegram bot token: ' bot_token; printf '\n'
printf 'url = "https://api.telegram.org/bot%s/getUpdates"\n' "$bot_token" |
  curl --silent --show-error --fail --max-time 10 --config - |
  python3 -c 'import json, sys; print(*(chat["id"] for item in json.load(sys.stdin)["result"] if (chat := item.get("message", {}).get("chat", {})).get("type") == "private"), sep="\n")'
unset bot_token
```

In your root shell, install the timer and open the credentials file:

```bash
cd /opt/easley
install -m 0644 scripts/systemd/easley-signup-alerts.{service,timer} /etc/systemd/system/
umask 077
nano /etc/easley/signup-alerts-telegram.json
```

Save a JSON object with `token` (a string) and `chat_id` (a positive number).
The timer reads `DB_PATH` and `BASE_URL` from `/etc/easley/easley.env`. If your
web service sets either value through a systemd environment override, set the
same value in a drop-in for `easley-signup-alerts.service`.

In the same shell, send a test message, then initialize and enable the timer:

```bash
/usr/local/bin/easley signup-alerts -test -env /etc/easley/easley.env \
  -credentials /etc/easley/signup-alerts-telegram.json
systemctl daemon-reload
systemctl start easley-signup-alerts.service
systemctl enable --now easley-signup-alerts.timer
```

Check your Telegram chat for the test message and tap **Open in Admin**.
The first service run records the current position without sending historical
signups. Use `journalctl -u easley-signup-alerts.service` to inspect delivery
errors.

## Upgrade an existing installation

Keep your existing configuration and storage paths when updating Easley.

1. Wait for running app operations to finish, then stop Easley. Take a
   [backup](GUIDE.md#backup-and-restore) before updating. Stopping Easley does not
   stop app containers; coordinate app writes if their data needs a consistent
   backup. Keep a copy off the server and preserve Dokku configuration separately.
2. Update the checkout. If it tracks a branch, run `git pull --ff-only` from
   `/opt/easley`. In the checkout you want to run, sync the environment and
   regenerate the stylesheet:

   ```sh
   uv sync --locked --no-dev
   make css
   ```

   If you installed with pip, run `make css` followed by
   `.venv/bin/python -m pip install --upgrade .`. Use the environment that runs
   your service and keep your existing env file.
3. Reapply the network policy and start Easley. With systemd, restart
   `easley-network-init.service` first, then start `easley.service`. If the
   policy fails, fix it before starting Easley.
4. [Sign in from your browser](#5-check-the-installation) and open an existing
   app. If startup fails, check `journalctl -u easley.service` or the server
   terminal and keep the backup.

If you need to roll back after a database migration, restore the pre-upgrade
backup on an isolated server.
