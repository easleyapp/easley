# Easley

Easley is an open-source, self-hosted platform for running web apps on one
Ubuntu server. It builds apps from their Dockerfiles, runs them with Dokku,
and stores platform state in SQLite.

- **Workspaces.** Apps are private to workspace members unless their creator
  makes them public. Administrators control how people join and set workspace
  limits. Personal workspace owners and installation administrators can view
  and export the past 14 days of [audit events](GUIDE.md#workspace-audit-log).
- **Deployment.** Publish app source through the HTTP API or the
  [Model Context Protocol (MCP)](GUIDE.md#mcp). Easley records each accepted
  source revision in Git. Restoring a revision leaves app data in place. Use
  the API or CLI to
  [check which version is serving](GUIDE.md#check-whether-your-deployment-is-serving).
- **MCP tools.** A connected client can list, inspect, create, deploy and manage
  apps. It can also request a single-use code for temporary CLI or API access.
- **Custom domains.** Connect a hostname to an app while keeping its Easley
  address. Easley verifies domain ownership and manages HTTPS.
- **Shared records.** Private apps in the same workspace can share people,
  companies and deals through Customers.

## Getting started

### Local development

Use a local checkout to try the dashboard, admin pages, sign-in, MCP and HTTP
API without Docker or Dokku.

#### Dependencies

The commands below assume Linux. Install CPython 3.15.2 (see
[`.python-version`](.python-version)),
[`uv`](https://docs.astral.sh/uv/getting-started/installation/), Make, a
security-patched Git 2.43 or later, and the standalone Tailwind CSS v4 CLI as
`tailwindcss` on your `PATH`.

#### First admin setup

From the repository root, copy the development configuration:

```sh
umask 022
cp .env.example .env
```

Set `ADMIN_EMAILS` in `.env` to your address and use the same address below.
Enter your password at the prompt.

```sh
uv sync --locked --all-packages
uv run --locked easley admin set-password --email admin@example.com --env .env
make dev ARGS='-env .env'
```

Open <http://localhost:8080/admin/login> and sign in with the password you set.
Select **Create workspace** to configure who can join and issue invitations.

The development server listens on `127.0.0.1:8080`. Plain HTTP works only with
a loopback `BASE_URL`. To change the port, update `LISTEN_HTTP`, `BASE_URL` and
`SITE_PORT` together. Read development email in the server terminal.

### Ubuntu app hosting

Follow the [Ubuntu runbook](RUNBOOK.md) to install Easley with uv or pip on
Ubuntu Server 24.04 or 26.04 LTS (amd64). The runbook covers Docker, Dokku, DNS,
HTTPS and SMTP setup. You can also
[run Easley on a private network](RUNBOOK.md#install-behind-an-existing-vpn).

| Optional integration | Purpose |
|---|---|
| [Cloudflare for SaaS](RUNBOOK.md#optional-custom-app-domains) | Manages HTTPS for custom app domains. |
| Telegram | Sends [signup](RUNBOOK.md#optional-telegram-signup-alerts) and [storage capacity](RUNBOOK.md#optional-telegram-capacity-alerts) alerts. |

## Documentation

- [Guide](GUIDE.md): Workspaces, app deployment, APIs, and server operations.
- [Ubuntu runbook](RUNBOOK.md): Installation, configuration, and upgrades.
- [Configuration](.env.example): Server settings and defaults.
- [Remote CLI](cli/README.md): Commands for working with an Easley server.
- [Customers](blocks/customers/1.2.0/README.md): Shared people, companies and deals.

### Operator commands

See [Operator commands](GUIDE.md#operator-commands) for diagnostics, backups,
network policy, workspace administration and alerts.

### Per-app container limits

By default, each app runs in one container limited to 0.5 CPU cores, 512 MiB of
memory, and 256 processes and threads. Set `APP_CPU_LIMIT`, `APP_MEMORY_LIMIT`,
or `APP_PIDS_LIMIT` to change these defaults. `APP_STORAGE_LIMIT` can cap the
writable container layer on XFS with project quotas. App data under `/data` is
stored separately and has no platform disk quota.

## Support

Use repository issues for support. See [SECURITY.md](SECURITY.md) to report a
vulnerability.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines. For code
or build changes, run these checks from the repository root:

```sh
umask 022
uv lock --check
make check
```

`make check` runs the backend tests, builds the server and CLI packages,
and smoke-tests them in a clean environment. Run
`make build` to write the packages to `dist/`.

## License

Copyright (c) 2026 Perch Labs Pte Ltd. Contributors retain copyright in their
contributions. Easley is licensed under the
[GNU Affero General Public License, version 3 only](LICENSE), except where
separate notices apply.

If you run a modified deployment, you must offer its complete corresponding
source. Set `EASLEY_SOURCE_URL` to the release-specific source address as
described in [Source code link](GUIDE.md#source-code-link); when set, public
pages show a prominent Source code link.

- The [CLI](cli/LICENSE), [API contracts and fixtures](api/NOTICE.md), and
  [starters and block assets](src/easley_core/starters/NOTICE.md) use the MIT
  license.
