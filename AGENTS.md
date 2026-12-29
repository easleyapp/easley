# Easley

Easley runs one Python service and one SQLite database on a single host.
The dashboard, MCP and HTTP API share the same app services.

## Working rules

- Before editing, read [README.md](README.md) for setup, [GUIDE.md](GUIDE.md)
  for behavior and architecture, and [RUNBOOK.md](RUNBOOK.md) for installation.
  Update the relevant document when behavior changes.
- Limit changes and verification to the request. Preserve other people's work.
  Get approval for new features, Git history changes, publication and deployment.
  Documentation changes authorize no operations.
- Preserve installed databases, accepted source, app data and provider resources.
  Resets, store conversions, garbage collection and provider renames require
  explicit approval. Do not delete waitlist records or send bulk mail.
- Keep this file focused on agent instructions. Replace outdated rules in place.
  Keep plans, progress logs and environment-specific details out of the repo.
- Preserve user content, behavior and appearance. Easley handles transfer,
  packaging and recovery. Do not ask users to work around platform limits.
- When delegating, specify the task, files, constraints, deliverables and checks.

## Verification

For documentation-only changes, including this file, check wording, links and
formatting. Skip tests unless requested. Do not run commands from the docs.

For code, build or runtime configuration changes, install the standalone
Tailwind v4 CLI as `tailwindcss` on `PATH` and run from the repository root:

```sh
umask 022
uv lock --check
make check
```

- Keep CI limited to backend tests and package build and install checks.
  Exercise affected cross-process, cancellation and concurrency cases.
- Follow the [test guidelines](CONTRIBUTING.md#test-guidelines). Aim for about
  100 focused cases. Cover authorization, CSRF, replay, recovery, isolation and
  data integrity. Separate independent failure modes and races.
- Test backend behavior: status, redirects, cookies, permissions, stored state,
  byte integrity and sensitive data exposure. Extract form values only to drive
  a backend flow. Do not assert page copy, markup, CSS, layout or JavaScript.
- Use temporary databases and directories, fake providers, in-memory MCP
  transports and per-instance ASGI or HTTP transports. Do not patch global
  clients or start listeners in shared fixtures. Keep tests socket-free unless
  a maintainer approves a case that requires real transport or server behavior.
- Do not use browsers, browser automation, screenshots, image inspection,
  visual rendering or live vendor services. Maintainers verify appearance,
  browser behavior and live integrations.

## Code and documentation

- Follow the [package map](GUIDE.md#architecture). Keep server code in
  `src/easley_core/`. The [CLI](cli/README.md) uses only the standard library.
  Keep the CLI independent of server internals. Avoid rollout flags and prototype
  compatibility code. Keep `/api/v1`, [OpenAPI](api/openapi.v1.json) and the
  guide in sync.
- Follow local Python style and lock stable dependencies. Use `easley_core.mail`
  for server email. Chain translated exceptions with `raise ... from ...` and
  log once at the boundary. Use short docstrings for contracts and comments
  for non-obvious constraints.
- Configure Tailwind in `src/easley_core/web/styles/tailwind.css`. Define
  palette values in `@theme` and use semantic tokens. Keep generated
  `app.min.css` out of Git. Do not add npm or a CDN compiler.
- Let text fill its layout column. Do not constrain text or its wrappers with
  `max-w-*`, `max-width`, `max-inline-size` or prose containers. Size page
  shells, grids, controls and dialogs separately.
- Write directly to the reader in plain language. Give prerequisites, the
  default procedure, where to run commands and how to check the result.
  State requirements once. Link to alternatives and keep Ubuntu installation
  steps in the runbook.

## Access and isolation

- Follow the [access rules](GUIDE.md#access). Each account belongs to one
  workspace. Verify email before admission. Recheck membership, policy, name
  claims, invitation reservations and limits in the transaction that accepts
  the change. Count apps until deletion completes. Honor existing reservations
  when limits fall. Revoke access, transfer apps and audit removal atomically.
- Keep setup, control, admin, app, MCP and API credentials separate. Hash
  tokens, codes and session IDs. Recheck live authority when issuing or
  redeeming credentials and when using delegated tokens. Email resets apply
  only to invited-member passwords. Revoke the member's sessions, grants and
  keys in the reset transaction. Use the CLI for admin recovery.
- Require host-only cookies, CSRF on browser forms, matching Origin on unsafe
  private app requests and PKCE or scoped bearers on protocol endpoints.
  Keep development bypasses out of production. Get approval before tightening
  rate limits.
- Only app creators control lifecycle, visibility and team editing. Check the
  control revision for those changes. For source writes and restores, recheck
  the base version and creator or team editing rights at acceptance. Keep
  submissions private to their author. Owner and admin roles grant no extra
  app permissions.
- Serve [shared records](GUIDE.md#shared-directory) at
  `/__easley/blocks/v1/` before proxying. Require a signed-in member on the
  exact origin of a verified, running private app. Recheck access on reads
  and inside writes. Require same-origin JSON mutations and disable caching.
- Bind [custom domains](GUIDE.md#custom-app-domains), sessions and handoffs to
  the exact hostname, app ID and binding generation. Verify DNS ownership
  before claiming a hostname. Run provider calls outside transactions under
  persisted leases. Reject stale results. Verify resource ownership before
  adoption or removal. Pin route probes to public destinations without
  redirects or credentials.
- Strip Easley credentials and hosting headers at the proxy. Preserve app
  response policies. Keep provider details and raw logs operator-only.
  Exclude credentials, request bodies and Activity payloads from diagnostics.
  Keep secrets out of source, MCP and backup manifests.

## Storage and deployment

- Python defines the release formats and test fixtures. Core uses schema 1
  and a distinct SQLite `application_id`. Validate existing
  stores read-only before writes or WAL changes. Reject unsupported stores
  unchanged. Keep eight pooled connections and bounded `BEGIN IMMEDIATE` retries.
- Preserve submitted bytes. Every app supplies an editable root `Dockerfile`.
  Docker applies `.dockerignore`. Keep Git history outside build contexts.
  Use security-patched Git 2.43 or later with fixed arguments, controlled
  configuration, disabled hooks and helpers, bounded output and cancellation.
- Follow the [publication and recovery rules](GUIDE.md#database-and-snapshots).
  Key cross-process locks by immutable app ID. Verify digests and persist the
  snapshot before committing the revision, Git binding, pointer, receipt and
  deployment intent together. Recover unfinished publications before serving.
  Back up both SQLite and Git. Source updates leave stopped apps stopped.
- [Build and deploy](GUIDE.md#deployment) on the host with Docker and Dokku.
  Do not push app images to registries. Keep the 15-minute build deadline and
  runtime limits. Dokku owns runtime secrets. Deploy and Start must not read
  or change their values.
- Hold runtime locks through verification and activation. Verify the immutable
  image ID, baked labels, provider association, loopback route, health and
  [workspace network](GUIDE.md#network-policy) before serving. Reject stale
  operations. If release identity is uncertain, block serving.
- Allow peers within one workspace. Isolate other workspaces, the host, control
  services, management networks and metadata over IPv4 and IPv6. Keep private
  aliases internal. Trust forwarded client IPs only behind the trusted proxy.
