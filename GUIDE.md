# Easley guide

For local development, start with the [README](README.md). To host apps on
a server, follow the [Ubuntu runbook](RUNBOOK.md).

| Task | Where to start |
|---|---|
| Join a workspace or invite someone | [Access](#access) |
| Share an app, restore a version or connect a domain | [Applications](#applications) |
| Prepare a project and verify a release | [Source and deployment](#source-and-deployment) |
| Use people, companies and deals in an app | [Shared workspace data](#shared-workspace-data) |
| Connect an AI client or automate deployments | [MCP and HTTP API](#mcp-and-http-api) |
| Understand how Easley saves your work | [Storage and recovery](#storage-and-recovery) |
| Administer the server or restore a backup | [Production operations](#production-operations) |

## Architecture

One FastAPI process and one SQLite database run on the host. The control
hostname serves the dashboard, sign-in, OAuth, MCP and `/api/v1`. Each app
has its own hostname. Easley checks access and the running release before
forwarding a request to the app's loopback port.

The dashboard, MCP and HTTP API use the same services in
[`src/easley_core/`](src/easley_core/):

| Package | Responsibility |
|---|---|
| `server`, `operator` | HTTP routing, service startup and operator commands |
| `web`, `api_routes`, `mcp_transport` | Browser pages, HTTP API and MCP |
| `identity`, `gateway` | Sign-in, credentials, app access and proxying |
| `apps`, `source` | App lifecycle, source validation, publication and Git history |
| `store` | SQLite schema, models and transactions |
| `runtime`, `domains` | Deployment, release checks, networking and custom domains |
| [`blocks`](src/easley_core/blocks/), [`starters`](src/easley_core/starters/) | Workspace records and editable app templates |

The Core package bundles [Customers](blocks/customers/1.2.0/README.md) for the
Customers starter and MCP.
For development checks, see [Contributing](CONTRIBUTING.md#check-your-change).

## Access

Each account belongs to one workspace. Personal workspaces have an owner.
Installation administrators manage the other workspaces and decide who
can join them.

### Create or join a workspace

| How you join | What to do |
|---|---|
| Public signup | Enter a personal or work address at `/signup`, verify it and choose a workspace name. |
| Approved personal workspace | Sign in with the exact address the operator approved. The operator supplies the name. |
| Email invitation | Open the link, verify the invited address and set a password. |
| Single-use invitation link | Open the link and verify an eligible address. One person can claim the link. |
| Work domain | Sign in with a verified address at the admitted domain while space is available. Subdomains are separate. |

For public signup, confirm the emailed link or enter the six-digit code in
the original browser. You have five code attempts. Sign-in and signup share
a 60-second resend interval. A new email replaces earlier links, codes and
unfinished setup sessions for that address.

After verification, you have 15 minutes to finish setup. Choose a name with
4–60 Unicode characters after NFC normalization, trimming and collapsing
spaces. Use letters, marks, decimal digits, spaces, hyphens and underscores.
Include a letter or digit. Name matching ignores case and Unicode compatibility
differences. You cannot rename the workspace or transfer ownership after setup.

Confirmation checks your proof, account and name and creates the workspace
and owner together. A work address admits only you. If you have an invitation,
decide before finishing signup: you cannot move an account between workspaces.
Existing accounts keep their workspace and sign-in method.

### Invite members

Open **Members → Invite someone**. Enter an address allowed by the workspace
policy. The recipient has seven days to verify it. You can resend or cancel
invitations you sent. Resending replaces the link. A failed delivery keeps
the reservation, so check the address before resending.

Personal workspace owners can manage all pending invitations. Installation
administrators can issue links and [remove members](#remove-a-member) in
`/admin`. In a domain workspace, an administrator can invite an existing
member who signs in by email to set their first password.

### Workspace limits

The Free plan defaults to three members and three apps per workspace.

| Usage | What counts | Error at capacity |
|---|---|---|
| **Members** | All members, including the owner, plus unexpired reservations | `workspace_member_limit_reached` |
| Dashboard or `list_apps` → `workspace.app_quota` | Every app until deletion finishes, even if empty, stopped or failed | `workspace_app_limit_reached` |

Each new invitee reserves one place. Resending or inviting an existing member
uses no extra place. Cancellation, revocation or expiry releases it. Easley
checks capacity when accepting each change. If an administrator
[lowers a limit](#change-a-workspaces-limits), existing apps and members stay
in place and people with valid reservations can still join.

### Sign in and recover a password

At `/login`, enter your member password. If you have no password, request
an email link or code. Development mail prints working links and codes to
the server terminal. Keep that output private.

For an invited-member password, select **Forgot your password?**. The form
shows the same confirmation for every address. A reset link works once in
any browser for 15 minutes. You can request a replacement after 60 seconds.
Choose a password of at least eight Unicode characters and at most 1024 bytes.

A successful reset revokes your browser and app sessions, handoffs, app keys
and OAuth credentials. Accepted operations continue. Sign in again and
reconnect your clients. Resume a pending OAuth request in the original browser
while it is valid. For an administrator password, use
[the operator command](#admin-and-admission).

### Workspace audit log

Personal workspace owners can open **Members → Audit log**. Installation
administrators can open the log from a workspace in `/admin`. Filter by UTC
date range, actor, app, action, outcome, or source. Both dates include the
entire UTC day. Search for an actor by email or by the name before `@` (for
example, `Jane Doe` matches `jane.doe@example.com`). Choose an app by name,
including deleted apps with recent events. Workspace owners see outside
administrators as **Installation administrator** and cannot search for their
identity. Clear the filters to see all available entries.

The JSON and CSV downloads use the same filters and permissions as the page.
JSON is the default and includes a `next` URL when another page is available.
For both formats, follow the `Link` response header with `rel="next"` to
continue. Each download contains up to 1,000 events from the past 14 days.
Older records remain in the database.

Audit events record sign-ins and credential changes, workspace administration,
app changes, and custom-domain registration and serving transitions. A failed
sign-in is recorded only when Easley can identify an account in the workspace.
New events include their source and outcome when known. For example,
`app_source_published` records the accepted source version. If deployment was
queued, its operation ID links that record to `app_deploy_finished`, which
records the final result. An accepted source version might never serve.

Use **Activity Log** for app request traffic. Activity omits most static asset
reads and sensitive request details. Its queue can drop events under load.

## Applications

Open `/dashboard/` to find your apps. New apps are empty and private. Use
the immutable `app_id` for automation. The app's `url` is its stable Easley
address. `preferred_url` uses a connected custom address when available.

### Who can change an app

Workspace members can open private apps and read their source and history.
Only the creator controls visibility, team editing, custom domain connections
and the actions below. Workspace owners and administrators have no extra app
permissions. API clients need the [appropriate scope](#http-api).

| Action | Result |
|---|---|
| Start | Launch the latest accepted source from a verified image or rebuild it. |
| Stop | Stop serving and keep source, data, settings and domain registrations. |
| Retry | Attempt deployment again without creating a source version. |
| Delete | Revoke keys, remove provider resources, then remove app files. Interrupted cleanup resumes. |

Refresh the dashboard to check a deploy or retry. The app creator can use
**Start** after the operation finishes if no release is serving. If a Start
request returns `lifecycle_busy`, follow the existing operation. Stop and
Delete can interrupt a build. Reusing a deleted name creates a new app ID,
address and credentials.

### Team editing and source history

By default, only the creator can publish or restore source. Enable **Team
editing** to let teammates do both. Code they deploy can access the app's
data and runtime credentials. Each submission stays private to its author
until publication. Turning editing off revokes unfinished collaborator work.

Open **View change history** to see versions, authors and publication times.
Select a version and confirm **Restore** to publish its complete source as a
new version. Check that the restored code can read the current app data.
Restoring source leaves data, configuration, identity and access unchanged.

If another editor publishes first, read the new source, reapply your edits
and submit against the new `source_version`.

### Public and private access

To share an app outside the workspace, make it public from the app menu.
Public access bypasses Easley sign-in for ordinary reads **and writes**.
Protect restricted actions in your app. Making an app private again protects
future requests. A supplied invalid app key fails even on a public app.

For private access, the app origin sets a binding cookie and redirects the
visitor to the control hostname. After checking membership, Easley returns a
single-use code to the initiating origin. Redeeming it requires that cookie.
Production cookies are host-only, Secure and prefixed with `__Host-`.
An app session works only on its own origin.

Use relative URLs in the app. Browser forms on the control site require CSRF
protection. Unsafe private app requests require a matching `Origin`, even
when the control site and the app share a parent domain. The proxy strips
Easley credentials and hosting headers and preserves app-selected browser
policies, including CSP and CORS.

### Custom app domains

Ask the operator to set up [HTTPS](RUNBOOK.md#optional-custom-app-domains).
The app keeps its Easley address.

1. In the app menu, select **Add custom domain**. Enter the exact hostname,
   such as `www.example.com`, and select **Check address**. Correct the DNS
   provider if needed.
2. Select **Continue**. At your DNS provider, add the ownership TXT record
   and each certificate record as it appears. Keep separate TXT values even
   when they share a name. Leave the records in place for renewal.
3. Add the routing record when Easley shows it. If the address may already
   serve a website, save its current records. Wait for HTTPS and confirm the
   switch before replacing conflicting records. Leave mail records alone.
4. Select **Check now** or wait for background checks of ownership, hostname
   activation, HTTPS and routing. Easley emails the creator when ready. Check
   sign-in, forms, downloads and external OAuth callbacks at the new address.

Use the DNS target shown in the dashboard. For `www.example.com`, many
providers expect `www` in the name field. For a root domain, use `@` with
CNAME flattening or ALIAS support, or choose a subdomain. On Cloudflare,
select **DNS only**. A hostname already on Cloudflare may need the routing
change before activation.

Browser storage and cookies are separate for each address. Custom sessions
and handoffs bind the hostname, app ID and connection generation. Unknown
hosts return 404. Custom domains serve app traffic only.

Open **Domains** to review progress. Pending and connected hostnames count
toward the workspace and installation limits. Unverified drafts expire in
seven days. Confirmed loss of ownership or routing, or evidence older than
24 hours, blocks custom traffic. The native address keeps its own access rules.

To switch back, restore the previous website's DNS records and cancel or
disconnect the Easley connection. Disconnecting revokes sessions and handoffs
but keeps the registration. Remove it before transferring the domain, letting
it expire or connecting another app. Wait for cleanup before registering it
again. Check all hostnames before removing a grouped registration.

The creator manages domains added from the app. For registrations added in
**Domains**, the personal workspace owner can remove them and either the owner
or app creator can disconnect. If a provider result is uncertain, give the
operator the displayed reference to verify ownership before cleanup.

## Source and deployment

For a new project, choose a [starter](#starters) or supply a complete Docker
build context. To deploy a directory from your computer, follow the
[CLI instructions](cli/README.md#deploying-a-directory).

### Prepare the project

- Include an editable root `Dockerfile` with dependencies, build steps and
  a startup command. Static sites also need a web server. Docker applies
  your optional `.dockerignore` at build time.
- Listen on `0.0.0.0:5000` and return HTTP 200 for `GET /healthz`, or declare
  a different port and path in the manifest. Store persistent files in `/data`.
- Submit up to 5,000 files, 2 MiB per file and 16 MiB total decoded. Omit
  databases, caches, version control metadata, `Procfile`, `app.json` and
  `CHECKS`. Keep private keys, `.env` files and credentials out of source.
- Supply [runtime secrets](#dokku-secrets) through the operator. Builds have
  no access to those values.

### Manifest

To change the runtime defaults or declare configuration, add `easley.json`
at the project root. For example:

```json
{
  "runtime": {"port": 8080, "healthPath": "/healthz"},
  "secrets": ["SOURCE_API_KEY"],
  "outboundHosts": ["api.example.com"]
}
```

Match the port to your listener. Use a port from 1 to 65535 and an
origin-relative health path without a query or fragment. Omitted or zero
ports use 5000. Unknown fields are rejected.

Declare up to 32 unique secret names matching `[A-Z][A-Z0-9_]{0,63}`.
Platform and runtime names are reserved. `outboundHosts` accepts up to 32
unique lowercase DNS hostnames. It documents dependencies without granting
network access. Removing a secret name leaves its configured value intact.

### Deployment

Submit the current `source_version` as `base_version`, or `0` for an empty
app. Publishing saves a new immutable version and queues an asynchronous
build. Stopped apps accept source without building and stay stopped.

Easley checks the source digest and provider identity, configures private
routing, the workspace network, runtime limits and `/data`, then builds
locally with Docker. The 15-minute deadline starts when build capacity is
available. Runtime CPU, memory and process limits apply to running containers.
Builds have no hard CPU, memory, process or disk caps.

Dokku checks the candidate's health before switching traffic. Easley verifies
the route, health, workspace network, immutable image ID, baked source labels
and container association before marking the release active. Builds run in
order per app and skip superseded work. A failed update may leave a verified
previous release serving. Uncertain release identity blocks serving.

### Check whether your deployment is serving

1. Save the accepted `version` and `deployment_operation_id`. An HTTP `200`
   with `deployment_requested: false` means the source was saved without a
   deployment. Start the app as its creator when ready.
2. For a queued deployment, follow the HTTP `202` response's `Location` or
   call MCP `get_app` with `app_id` and the saved ID as `operation_id`. Read
   the top-level `operation`. The app's latest operation may be newer.
3. Wait `poll_after_ms` between reads when supplied. Stop when the operation
   is `completed`, `failed`, `skipped` or `cancelled`.
4. Read the app again with `GET /api/v1/apps/{app_id}` or `get_app`. Confirm
   `availability` is `running` and `active_version` equals the version you
   saved. If the read fails, the release is unverified.

For example, this app still serves version 7 after accepting version 8:

```json
{"availability":"running","source_version":8,"active_version":7}
```

For an HTTP health check, [send an app request](#app-inspection) to the
health path. Require success without a timeout or `evidence.read_failed`
flag. Both `active_version_before` and `active_version_after` must match
the requested version.

### Source handoff

To copy an app's editable source, use MCP `get_app` or the HTTP API with
`apps:read` or `apps:manage`. A stopped app's source is available. The copy
contains the latest accepted project, including its Dockerfile, assets and
license notices. Runtime settings, `/data` and shared records stay separate.

1. Save `app_id` and `source_version`. Request
   `GET /api/v1/apps/{app_id}/source?version=7` with your version. Pass each
   `next_cursor` as `cursor` until `complete` is true.
2. For each inventory path, request
   `GET /api/v1/apps/{app_id}/source/file?version=7&path=Dockerfile&offset=0`.
   Encode the path as a query parameter. Follow `next_offset` with the
   preceding `stored_sha256` until `eof`. Offsets count decoded bytes.
3. Write files at their relative paths in an empty directory. Decode `base64`
   chunks before joining them. Check sizes and SHA-256 digests against the
   inventory. If source changes or a digest differs, restart from step 1.

For MCP, send the same parameters in `source` with `kind: "inventory"` or
`kind: "file"`. For small projects you can request `include_files: true`;
use range reads if `files_complete` is false.

## Shared workspace data

Private apps in the same workspace can share people, companies and deals.
Stopping or deleting an app leaves these records available to the other apps.

### Starters

| `starter` | What you get |
|---|---|
| `python` | A small editable Python app |
| `customers` | The Customers block with people, companies and deals |
| `social-links` | A private preview of a links page. Edit `links.json`, then make the app public to share it. |

### Shared directory

Call these routes from a signed-in browser on a verified, running private
app. Prefix the paths below with `/__easley/blocks/v1`. For example, to
list active contacts, use `GET /__easley/blocks/v1/directory/contacts`.
Send mutations as `application/json` from the app's exact origin.
Easley rechecks membership and the private release on each request.
Responses are private and uncacheable. Public apps, app keys, peer requests,
build candidates, the dashboard, MCP and the control API have no record access.

List requests accept `limit` (1–100, default 50) and `after` (the last `id`).
Use a new `request_id` for each operation that requires one. Reuse it only for
an identical retry. Errors contain `error.code` and
`error.message`. On `revision_conflict`, reload before editing again.

| Request | Result or fields |
|---|---|
| `GET /directory/contacts` | Active `entries`, optionally filtered by `company_id`. |
| `GET /directory/companies` | Active company `entries`. |
| `POST /directory/{kind}` | Create an entry with `name` and optional `email`, `phone` and contact `company_id`. |
| `GET /directory/{kind}/{id}` | Read one entry, including an archived one. |
| `PUT /directory/{kind}/{id}` | Send the full entry fields and `revision`. |
| `DELETE /directory/{kind}/{id}` | Send `revision` to archive the entry. |

Use `contacts` or `companies` for `{kind}`. Creating a contact grants no
workspace access. Archiving keeps existing links. Choose an active contact
for new deals.

### Customers

| Request | Result or fields |
|---|---|
| `GET /crm/deals` | List `deals`, optionally filtered by `stage` or `contact_id`. |
| `POST /crm/deals` | Send `request_id`, `title`, `contact_id` and optional `stage` and `note`. Returns `id`. |
| `GET /crm/deals/{id}` | Read the deal and its revision. |
| `PATCH /crm/deals/{id}` | Send `revision` and changes to `title`, `stage` or `note`. |

Stages are `new` (default), `in_progress`, `won` and `lost`. Send an empty
note to clear it. A deal keeps its original contact.

### Add Customers to an existing app

Follow the [Customers integration instructions](blocks/customers/1.2.0/README.md#add-customers-to-an-existing-app).
The same instructions are available over MCP at `easley://customers/1.2.0/README.md`.

## MCP and HTTP API

Connect an AI client with Model Context Protocol (MCP). Use the HTTP API or
[remote CLI](cli/README.md#commands) for staged uploads, history, restore,
visibility, team editing and deletion.

### MCP

Open **Setup Guide** in the dashboard. Copy the server URL ending in `/mcp`
into your client, sign in and review the requested access. List your apps
to confirm the connection. Each person authorizes their own account.

| Tool | How to use it |
|---|---|
| `list_apps` | Check workspace usage, transfer limits and app IDs. Pass `next_cursor` as `cursor` to continue. |
| `create_app` | Supply `name` and a request identity. Save the returned `app_id`. |
| `deploy_app` | Supply `app_id`, `base_version`, a new request identity and the complete `files` list. For an empty app, you can supply a `starter` in place of `files`. |
| `get_app` | Use separate calls for an operation, [source](#source-handoff) or an [app request](#app-inspection). |
| `manage_app` | Send `app_id`, `action` (`start`, `stop` or `retry`) and a request identity. Start and Stop require `control_revision`. |
| `issue_api_access` | Request [temporary API or CLI access](#continue-from-mcp). |

For a first deployment, call `create_app`, then `deploy_app` with
`base_version: 0` and `starter: "python"`. Use `get_app` to
[verify the release](#check-whether-your-deployment-is-serving).

For larger uploads from Claude on the web, follow **Setup Guide → Claude →
Allow larger uploads**. A working connector does not give Claude’s code
execution network access to the HTTP API. If your Claude account cannot add
the Easley hostname, [deploy from your computer](cli/README.md#deploying-a-directory).

For both MCP and HTTP, a **request identity** consists of `request_id`
(1–128 printable ASCII characters) and `request_created_at` (UTC, RFC 3339).
Save both before sending. After a lost reply, repeat the identical request.
Use a new identity for changed input. For staged writes that take only
`request_id`, generate a new ID for each change and reuse it only for retries.

### HTTP API

See [OpenAPI](api/openapi.v1.json) for routes and fields. The
[fixtures](api/fixtures/) show example responses. Prefix the API paths below
with `/api/v1`. Send JSON unless uploading raw bytes. Authenticate with one
`Authorization: Bearer <token>` header for the `<BASE_URL>/api` audience.

| Scope | Access |
|---|---|
| `apps:read` | Workspace apps, operations, source and history |
| `apps:manage` | Read access and permitted changes to apps and submissions |
| `apps:use` | App requests and app keys, granted independently |

Use `GET /me` to check the account, workspace and granted scopes. Browser
cookies, app keys and MCP tokens cannot authenticate API requests. Inspect
`can_edit`, `can_manage` and `can_change_team_editing` before making changes.

For visibility and lifecycle requests, pass the current `control_revision`
as `expected_revision`. For team editing, send `control_revision` and
`enabled`. For restore, send the historical `version`, current `base_version`
and a new request identity. History and operations list newest first; continue
with `before_version` or `before_operation_id` using the returned next value.

### Continue from MCP

Call `issue_api_access` with `scopes` (default `["apps:read"]`). Request
`["apps:manage"]` to upload and publish source. Within 60 seconds, send
`{"handoff_code":"…"}` to `POST /auth/exchange` on the issuing
server or [pass the code to the CLI](cli/README.md#sign-in-with-an-mcp-handoff-code)
on standard input. Keep it out of URLs, arguments and logs. The single-use
code grants an API token valid for up to 15 minutes, tied to the original
MCP credential. There is no refresh token. To resume, obtain another code.

### OAuth clients

Use the protected resource metadata at `/.well-known/oauth-protected-resource/api`
for the API. MCP uses the separate `<BASE_URL>/mcp` audience. Public clients
use authorization code with PKCE `S256`, explicit consent and no client secret.
Easley supports dynamic registration and HTTPS client ID metadata documents.

- Match registered HTTPS redirects exactly. An explicit HTTP loopback callback
  can vary its port. Repeat the actual redirect URI during code exchange.
- For metadata documents, match `client_id` to the document URL and include
  `client_name` and `redirect_uris`. If you list authentication methods,
  grants or response types, include `none`, `authorization_code` and `code`
  respectively. Client secrets and signed client assertions are unsupported.
- Rotate refresh tokens on use. Reuse revokes the token family. Refresh can
  narrow scopes. Adding scopes requires consent.
- Configure exact browser origins with `PROTOCOL_ALLOWED_ORIGINS`. Redirect
  registration and a successful CORS preflight grant no authorization.

### Transfer limits

Read `GET /capabilities` for HTTP limits and `list_apps` for MCP limits.
`transfer_bytes` counts decoded data per write. The default HTTP upload chunk
limit and source range-read limit are both 16 KiB.

MCP `deploy_app` accepts up to 1 MiB of serialized arguments by default
(`transfer_capabilities.limits.tool_input_bytes`). JSON field names, escaping
and base64 all count. Clients and proxies may impose smaller limits. Each
call needs the complete project or a starter for an empty app. For larger
projects, use [HTTP staged uploads](#upload-and-inspect-staged-source) or
[deploy from a directory with the CLI](cli/README.md#deploying-a-directory).

If your service environment or env file already sets `SOURCE_TOOL_INPUT_BYTES`,
that value still applies. To adopt the new default, set it to `1048576` or
remove the override, then restart Easley. Environment variables take precedence
over the env file.
See [`.env.example`](.env.example) for staging, expiry and storage settings.

### Upload and inspect staged source

1. `POST /apps/{app_id}/submissions` with `base_version`, a request identity
   and `mode`. Choose `full` to replace the project or `incremental` to keep
   omitted files. Save `submission_id` and `submission_revision`.
2. `PATCH /submissions/{submission_id}` with a new `request_id`, the latest
   `submission_revision` as `expected_revision` and a `changes` list.
   Use `put_file` for small files, `patch_file` for exact replacements or
   `delete_file` for removal. Supply the current `expected_sha256` for patches
   and deletions. Use the new revision from each response.
3. For a large file, `POST /submissions/{submission_id}/files` with `path`,
   `request_id` and `expected_revision`. Send `application/octet-stream` chunks
   to `PUT /submissions/{submission_id}/uploads/{upload_id}` with query fields
   `offset`, `expected_revision` and `complete`. Start at zero, respect
   `limits.max_upload_chunk_bytes`, resume at `next_offset` and mark the last
   chunk `complete=true`, including an empty file.
4. Inspect with `GET /submissions/{submission_id}`. To check staged bytes, use
   `GET /submissions/{submission_id}/file?revision=7&path=Dockerfile` with the
   current submission revision. Follow the [range read rules](#source-handoff).
   When `pending` is true, the previous complete file may still be visible.
5. Finish or cancel open uploads. To check structure without building, send
   `POST /submissions/{submission_id}/validate` with `expected_revision`.
6. Send `POST /submissions/{submission_id}/publish` with `expected_revision`
   and a new `request_id`. Then
   [verify the release](#check-whether-your-deployment-is-serving).
   To discard unfinished work, use `POST /submissions/{submission_id}/cancel`.

Only the submission author with current editing rights can inspect staged
files. A submission revision tracks staged edits independently of the app's
source version and control revision.

### Responses and errors

Use `X-Request-Id` to identify a failed API call. An error response includes
`error.code`, `error.message`, `error.retryable` and `error.request_id`.

| Response | What to do |
|---|---|
| `401` or `insufficient_scope` | Check the token audience, expiry and scopes. Authorize again if necessary. |
| `version_conflict` | Read current source and reapply changes against its version. |
| `patch_missing` or `patch_ambiguous` | Read the file again and choose text that matches once. |
| `upload_offset_conflict` | Inspect the upload and resume at the acknowledged offset. |
| `workspace_app_limit_reached` | Free a slot or raise the limit before trying a new creation. |
| `413` | Check the request, chunk and project limits. Use staged uploads for large requests. |

### App inspection

With `apps:use`, send `POST /apps/{app_id}/requests` with a body such as
`{"method":"GET","path":"/healthz"}`. With MCP, pass that object as
`request` to `get_app`. Use an app-relative path, optionally with a query.
Easley sends writes once and returns redirects without following them.

Check `status`, `timed_out`, `truncated` and `evidence`. The limits are
10 seconds, 1 MiB of request data, 256 KiB of response data, 32 headers and
8 KiB of header values. MCP may truncate further to fit its result budget.

For direct access, send `{}` to `POST /apps/{app_id}/access`. Use the returned
`X-Easley-App-Key` only on that app's native address. The key lasts 15 minutes.
Do not forward it through redirects or to a custom address.

## Storage and recovery

### Database and snapshots

Core uses SQLite schema 1 and retains the tables and records for retired
blocks. Before opening an existing database for writes, Easley checks the
application ID, version, structure and records. An unsupported store stays
unchanged. Preserve the file and investigate the reported error.

| Location | Contents |
|---|---|
| `DB_PATH` | Accounts, workspaces, permissions, shared records, app state, revision references, receipts and operations |
| `SOURCES_DIR/<app-id>/<snapshot-ref>` | The exact accepted files for an immutable source version |
| `SOURCES_DIR/<app-id>/history.git` | Linear Git history, with one commit per accepted revision |
| `DATA_DIR/<app-id>` | Persistent files mounted at `/data` |
| `SUBMISSIONS_DIR` | Private uploads, staging and cross-process locks |

Keep these storage roots separate. SQLite uses WAL, foreign keys, eight
pooled connections and bounded retries around `BEGIN IMMEDIATE`. Back up
SQLite, snapshots, Git and app data together. Git alone cannot restore
accounts, permissions or the verified running release.

### Publication and recovery

Easley validates the submitted bytes, records a recovery journal and makes
the snapshot durable. One transaction rechecks permissions, the base version
and lifecycle state, then saves the new revision, Git commit reference,
current pointer, receipt and deployment intent. A rejected publication
creates no accepted revision.

At startup, Easley recovers interrupted publications before serving requests.
It verifies journaled bytes and ownership before cleanup. If recovery cannot
identify a snapshot, preserve the files and journal for diagnosis. Accepted
snapshots remain available after staging expires.

Cross-process locks under `SUBMISSIONS_DIR/locks` use the immutable app ID.
Lock order is provider/lifecycle, source/app, submission, candidate, then
SQLite. Runtime locks span verification and activation. A newer operation
prevents a stale result from becoming active.

### Capacity

Source staging reserves disk space and inodes before accepting writes.
`SOURCE_MIN_FREE_BYTES` sets extra free space to retain. Setting it to zero
still requires space for existing reservations and the new request.
Monitor the filesystems that hold source, staging and `/data` separately.
The optional [container storage limit](README.md#per-app-container-limits)
covers the writable layer. Persistent `/data` has no Easley quota.

## Production operations

Run the examples in a root shell on the server. They use the paths and
systemd units from the [Ubuntu runbook](RUNBOOK.md). Use the service's
configuration and storage paths. Environment variables override the env file.
Restart after configuration changes. Keep `DEV_TOKEN` unset in production.
For upgrades, follow the [runbook](RUNBOOK.md#upgrade-an-existing-installation).

### Operator commands

Run `easley <command> --help` for flags. Set the configuration path once in
the current shell for the examples below. `network-init` reads host state.

```sh
conf=/etc/easley/easley.env
```

| Command | Purpose |
|---|---|
| `serve` | Start the control service on its loopback listener. |
| `apps`, `app` | List apps or inspect one app's source, release, operations and provider handle. |
| `doctor`, `logs` | Check a release or read deployment and runtime output. |
| `retry` | Resume an already queued operation. |
| `pack` | Check a local project and optionally write its build context. |
| `admin set-password`, `admin workspace-limits` | Manage administrator credentials or workspace limits. |
| `network-init`, `reconcile-network` | Check host isolation or repair a running app's private network. |
| `backup`, `restore` | Save or recover an installation. |
| `capacity-alerts`, `signup-alerts` | Check storage or deliver optional notifications. |
| `reset` | Erase a stopped development installation with `-yes`. |

### Admin and admission

Set `ADMIN_EMAILS` to exact addresses. To set or recover a password, enter
8–1024 bytes at the hidden prompt:

```sh
easley admin set-password --email admin@example.com --env "$conf"
```

This revokes browser sessions and handoffs. For a suspected compromise,
restrict ingress first. Also revoke affected OAuth grants, delegated tokens,
app keys and exposed provider credentials. To withdraw admin access, remove
the address from `ADMIN_EMAILS` and restart. The account keeps its workspace.

In `/admin`, select **Create workspace**. Choose targeted invitations,
single-use links or a verified work domain. Creation adds no members or owner.
To issue an invitation, open the workspace and use **Members and invitations**.
Review access changes before confirming: incompatible pending invitations are
revoked and current members retain access. Turning off new custom connections
pauses unfinished setups while connected domains keep serving and renewing.

To approve a personal workspace, enter one email and name. Verification
creates the workspace. Resubmit a conflicting name before activation to keep
the original approval and attribution. To allow self-service creation, set
`PUBLIC_SIGNUP_ENABLED=true`. The example sets it to `false`; omitting the
setting enables signup. Invitations and sign-in work in either mode.

Existing waitlist records stay in SQLite. The public signup page uses email
verification at `/signup`.

#### Change a workspace's limits

In `/admin`, open **Workspace limits**. Enter a positive integer for apps or
members. Changes apply immediately. Clear a field to use `WORKSPACE_APP_LIMIT`
or `WORKSPACE_MEMBER_LIMIT`. The CLI accepts `--apps` and `--members` with
a number or `default`, for example:

```sh
easley admin workspace-limits --env "$conf" --workspace-id 42 --apps 5
```

#### Remove a member

Open **Members** in the workspace's admin page. Select **Remove member** and
choose an active member of the same workspace to receive any apps. Removal
revokes access and member-issued invitations, blocks rejoining and records
the transfer in the audit log. Apps retain their addresses, data and history.
Owners and configured installation administrators are protected.

### Diagnostics

Run `easley apps -env "$conf"` to find the app ID. Replace the example ID:

```sh
app_id=app_9f86d081884c7d659a2feaa0c55ad015
easley app -env "$conf" -app "$app_id"
easley doctor -env "$conf" -app "$app_id"
easley logs -env "$conf" -app "$app_id" -kind deploy
```

`doctor` checks routing, health, image identity and the recorded release
without changing them. It exits nonzero on failure or uncertainty. Use
`-kind runtime -lines 100` for recent runtime output. Raw logs may contain
credentials. Keep provider details, private addresses and logs operator-only.

Use `easley retry -env "$conf" -app "$app_id" -operation <id>` to resume
queued work. For a new attempt, ask the creator to use Retry or Start.

### Dokku secrets

Read the provider handle from `app`. In Bash, replace `example-handle` with
that handle and enter the secret at the hidden prompt:

```bash
handle=example-handle
read -r -s -p 'API_KEY: ' value
printf '\n'
dokku --quiet config:set --no-restart "$handle" API_KEY="$value"
unset value
dokku config:keys "$handle"
```

Remove a value with `dokku config:unset --no-restart "$handle" API_KEY`.
Have the creator retry or stop and start the app to apply changes. Dokku
stores plaintext values and passes them as process arguments. Encrypt and
back up configuration separately.

### Network policy

Keep host administration on a private network over IPv4 and IPv6. The TLS
proxy must preserve `Host` and replace incoming `CF-Connecting-IP` with the
observed client address. Keep the control service and app ports on loopback.

Each workspace has one Docker network. Its apps, including public apps, can
reach each other. Authenticate peer requests in the receiving app: direct
traffic bypasses the HTTP gateway and may reach a deployment candidate.
Easley checks the container's network and private DNS alias before activation.

The host policy permits public internet access and blocks other workspaces,
host services, management networks and metadata endpoints. Keep IPv6 enabled.
Check VPN rules for paths that bypass `DOCKER-USER`. Preview rules with
`easley network-init -dry-run`.

Containers may restart before isolation rules return. For Docker restarts,
reboots and firewall maintenance:

1. Schedule a maintenance window and stop Easley before making changes.
2. Run `systemctl restart easley-network-init.service` or, without systemd,
   `easley network-init` to reapply policy.
3. Run `easley network-init -check`. If it succeeds, start Easley.

To repair the private alias on a verified running app, set `app_id` as in
[Diagnostics](#diagnostics). Wait for operations to finish and confirm the
active version matches current source. Expect a brief interruption:

```sh
easley reconcile-network -env "$conf" -app "$app_id" -yes
```

The command suspends serving, replaces the container with its recorded image
and verifies it before reopening traffic. Resolve any failure and repeat the
repair. If no verified container remains, the creator must use Start.
`-all-running` repairs eligible apps sequentially and stops on the first error.

### Backup and restore

Pause app writes for consistent app data. Stopping Easley leaves containers
running. Create an online backup with:

```sh
easley backup -env "$conf" -out /var/backups/easley
```

The backup includes SQLite, accepted source, Git history, app data and a
manifest. It excludes unfinished uploads, images and Dokku configuration
and rejects symlinks and special files. Protect the backup, keep a copy
off the server and test restoration on an isolated host.

To restore, use the same release and separate, non-overlapping storage paths
on the target. Leave production Cloudflare credentials unset on a test host.
Pause container and client writes. Stop the signup alert timer if enabled.
Restore needs an exclusive installation lock. Replace the example directory
with your backup path:

```sh
backup_dir=/var/backups/easley/easley-backup-20261223T000000Z
systemctl stop easley.service
easley restore -env "$conf" -from "$backup_dir" -yes
```

Restore checks schema, source history and storage counts against the manifest.
It refuses an existing database, SQLite sidecars and nonempty storage trees.
`-force` replaces existing data. Restore and reset reject symbolic links in
destination paths.

After a successful restore, verify network policy, start Easley, sign in
and check an app's data and release. Custom domains need fresh checks before
serving. If you restored an older backup, set the signup timer's `workspace-id`
checkpoint aside before resuming alerts.

### Monitoring

After [setting up monitoring](RUNBOOK.md#optional-backups-and-monitoring),
check the backup timer, last result and host health with your control hostname:

```sh
systemctl list-timers --all easley-backup.timer
systemctl show easley-backup.service -p Result -p ExecMainStatus
EASLEY_HEALTH_HOST=example.com /usr/local/libexec/easley/host-check.sh
```

The host check covers backup age, disk usage, service health and both firewall
tables. Defaults are 36 hours for backup age, 85% disk use and 30 seconds for
policy checks. Signup alerts record progress after delivery, so a lost
confirmation can repeat a message.

| Symptom | First checks |
|---|---|
| Local `/healthz` fails | Service log, env file, storage permissions and recovery errors |
| Local health works but HTTPS fails | DNS, reverse proxy, TLS and the forwarded `Host` |
| MCP fails | OAuth discovery, redirect URI, token audience, scopes and edge policy |
| Email fails | SMTP settings, sender verification, SPF/DKIM and resend interval |
| Admin sign-in fails | Exact email allowlist, service configuration and password recovery |
| App unavailable | Operation ID, active version, `doctor`, health path and deployment logs |
