# easley-cli

The Easley CLI uses the Python 3.15 standard library and the
[`/api/v1` HTTP API](../api/openapi.v1.json). It is licensed under MIT.

Install the CLI from source. From the repository root, run:

```sh
uv sync --locked --all-packages
uv run --locked easley-cli --help
```

Use `uv run --locked easley-cli` in the examples if you are running from the
checkout. Run `uv run --locked pytest -q cli/tests` to test the client.

### Smoke-test a built wheel

From the repository root, build a wheel and run the smoke test against your
installation. The script installs the wheel offline into a fresh environment and
prompts privately for an MCP handoff code with `apps:read` and `apps:use`.

```sh
uv build --package easley-cli --wheel
python3 cli/scripts/smoke.py --wheel dist/easley_cli-0.1.0-py3-none-any.whl \
  --server https://easley.example.test
```

The default run checks deployment inventory and makes read-only app requests.
Use `--read-app APP_ID` and `--read-path PATH` to check a specific app and path
that returns HTTP 200. Add `--deploy` and issue `apps:manage` with `apps:use` to
test a disposable private app. The script ends the first wait early, resumes the
same operation, verifies the serving version, and removes its test app. With no
free app slot, it skips deployment and exits with status 6.

## Sign in

```sh
easley-cli login --server https://easley.example.test
easley-cli login --server https://easley.example.test --scope apps:use
easley-cli context list
easley-cli context use default
```

Pass the installation origin as `--server`, for example
`https://easley.example.test`. Use HTTPS except for loopback development.
Open the authorization URL printed by `login` in your browser. The CLI prints
the workspace name, or the domain if an older server omits the name.

Use `--scope` to request API permissions. Repeat the flag or separate values
with spaces or commas. The default is `apps:read apps:manage`. Request
`apps:use` for app-relative requests.

The CLI stores tokens and context settings in `0600` files under
`$EASLEY_CLI_CONFIG_DIR`, or under `$XDG_CONFIG_HOME/easley-cli` or
`~/.config/easley-cli` when the variable is unset. Refresh uses the context's
OAuth registration. Sign in again when a grant expires and has no refresh token.

Signing in to an existing context reuses its registration when the server,
issuer and resource match. If the server revoked the registration, sign in with
`--new-registration`. A failed sign-in leaves the existing context intact.

### Sign in with an MCP handoff code

When your MCP client returns a one-use handoff code, pass it through standard
input:

```sh
printf '%s' "$EASLEY_HANDOFF_CODE" | \
  easley-cli login --server https://easley.example.test --handoff-stdin
```

The CLI exchanges the code and verifies the resulting token with `GET /api/v1/me`
before saving it. The grant lasts up to 15 minutes. The CLI selects and stores it
in `handoff` by default. Use `--context NAME` to choose another context. The
selected context must be unused or hold a handoff for the same server. When the
grant expires, request a new code from MCP.
`--handoff-stdin` cannot be combined with `--scope`, `--new-registration` or
`--timeout`.

## Commands

```text
easley-cli [--context NAME] [--json] [--no-input] <command>

login  [--server URL] [--scope SCOPE]... [--new-registration] [--timeout 5m]
login  --server URL --handoff-stdin [--context NAME]
logout [--context NAME]
context list | use NAME | show
capabilities
apps [--limit N] [--cursor C]
create --name NAME
deploy (--app APP_ID | --new NAME) [--root DIR] [--base-version N] [--wait]
        [--timeout 30m]
deploy --dry-run [--root DIR] [--list]
resume [--wait] [--root DIR] [--timeout 30m]
status --app APP_ID [--expect-version N] [--root DIR] [--wait]
operations --app APP_ID [--before-operation-id N] [--limit N]
inspect (--submission ID | --operation ID --app ID) [--wait]
request --app APP_ID --path PATH [--method GET] [--header 'Name: value']...
        [--body TEXT | --body-file FILE] [--encoding utf8|base64]
        [--content-type TYPE] [--timeout 60s]
start|stop|retry --app APP_ID [--wait]
delete --app APP_ID --yes [--wait]
cancel --submission ID --yes
visibility --app APP_ID (--public | --private)
history APP_ID [--before-version N] [--limit N]
team-editing APP_ID --enabled=true|false
restore APP_ID --version N
version
```

Put global flags before or after the command. Use `--help` for offline help.
`--json` writes one result or error object to stdout. Progress goes to stderr.
With `--no-input`, pass `--yes` to commands that require confirmation.

Use a positive duration such as `30s`, `5m` or `1h`. The defaults are `5m` for
login, `60s` for app requests and `30m` for deployment and lifecycle waits.
A wait timeout ends polling; the server continues the operation.

Exit codes are stable:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | general failure |
| 2 | usage or invalid request |
| 3 | authorization/login required |
| 4 | source validation (unsafe path, suspected credential, rejected source) |
| 5 | conflict (stale revision, changed source, reused request identity, serving version mismatch) |
| 6 | advertised source or workspace app limit exceeded |
| 7 | observation timeout |
| 8 | not found |

`--wait` follows the requested operation ID until it completes, fails, is skipped
or is cancelled. It uses `poll_after_ms` up to 30 seconds and stays within the
remaining timeout. A deployment succeeds only if the operation completes and a
fresh read reports `availability: running` and the expected `active_version`.
If the final read fails, the CLI reports the release as unverified, exits
nonzero, and keeps the operation details and pending resume state. Publishing
source to a stopped app leaves it stopped.

Use `deploy --app APP_ID --base-version N` to require the source version you
prepared against. The requirement also applies when you resume.

`status --app APP_ID --expect-version N` requires a positive integer and checks a
fresh `GET /apps/{app_id}`. It exits 0 only when fresh `availability` is `running`
and `active_version` equals `N`. A fresh read that does not match exits 5
(conflict); an observation timeout exits 7. Failed final reads report unverified
nonzero evidence and never reuse an earlier snapshot. `--json` includes a `check`
object with `app_id`, `fresh`, `expected_version` when requested, `verified`,
`availability`, `active_version`, `source_version`, `status`, `desired`,
`serving_version`, `release_verified`, `reason` (`matched`, `version_mismatch`,
`not_running`, `no_active_release`, `serving` or `unverified`) and `error_code`
when the read failed. `serving_version` is null when no fresh read succeeded and
0 when no release is verified. Operation results and serving checks are reported
separately, so a completed deployment that another version superseded is not a
successful version check.

`operations --app APP_ID` lists the app's operations newest first from
`GET /apps/{app_id}/operations`. Use `--before-operation-id` (positive, exclusive)
and `--limit` (1-100, default 50) to page; `--json` includes the safe operation
records and `next_before_operation_id` only when more rows exist. The command
requires the server capability `features.operation_history: true`. An older
server returns a clear unsupported failure without affecting basic `status`.
Failed rows point to `inspect --app APP_ID --operation ID`; the client suggests
`retry` for transient failures or a corrected `deploy` for invalid source and
never retries on its own.

Delete requires `--yes` and the app's current control revision (the client
reads it when `--expected-revision` is omitted; zero is a valid explicit
revision). Retry queues work for the current
accepted source; it never publishes a source revision.

Operation records include safe progress details, `poll_after_ms` while work is
unfinished, and bounded `stages` timings when available. These timings distinguish
capacity wait, image creation and release; they don't promise a completion time.
`inspect --operation ID --app APP_ID --json` preserves these fields without
exposing raw logs. Deployment and status summaries distinguish the accepted
source version, the verified live release, and the reported operation, and print
the app ID, operation ID and preferred URL.

## Workspace app limit

Every workspace uses the Free plan and shares one app allowance across all its
members, including invited members. The default is three apps, and an Easley
administrator can change the allowance for one workspace. Empty, stopped, failed, public
and deleting apps all count, and an app releases its slot only after its
deletion completes. `apps` shows the plan and the workspace's actual usage,
including usage above a reduced limit.

When all slots are used, `create` and `deploy --new` exit 6 and report the
current limit. You can still update and manage existing apps. To free a slot
for an app you created, run:

```sh
easley-cli delete --app APP_ID --yes --wait
```

`--wait` reports when deletion completes and the slot is released.

## Team editing, history and restore

Team editing is off by default for every app, including apps created before this
setting existed. Only the app's creator can change it:

```sh
easley-cli team-editing APP_ID --enabled=true
easley-cli team-editing APP_ID --enabled=false
```

Pass `--enabled=true` or `--enabled=false`. The CLI reads the app's current
control revision before changing the setting.

Team editing lets workspace members deploy and restore source under their own
identity. Their code can access app data and runtime credentials. Visibility,
Start, Stop, Delete and the editing setting remain creator-only.

`history` lists accepted source revisions newest first. Use `--limit` (1-100,
default 50) and `--before-version` to page. The output labels a revision as
`current source` when it is the accepted source and `live` when it is the verified
running version. The two labels are independent: an accepted revision can be
current without serving, and the live revision can be older. Failed builds remain
in history, and the command does not read source file contents or provider logs.

```sh
easley-cli history APP_ID
easley-cli history APP_ID --before-version 25 --limit 20
easley-cli --json history APP_ID --limit 20
```

`restore` copies the whole source tree from an earlier revision into a new,
monotonic source version through the normal publication path. It reads the app's
current source version as the base revision and persists one request identity
before the effect, so a lost response or restart replays the same request instead
of creating a second restore. A newer base revision is a conflict (exit code 5);
rerun the command after checking `history` and the app's current source version.

A retryable publication-pending response keeps that identity because the restore
may already be accepted while the server finishes recording it. Rerun the same
`--version` after the pending result settles; a different target is refused until
then. The next run also replays the accepted restore if the source was accepted but
the current app state could not be read, rather than creating another revision.
The retained restore identity, target and base version are replayed through the
follow-up operation and app reads. Known definite rejections such as a stale
base, unavailable target, creator or scope refusal, or a request identity already
bound to different input clear the pending identity so you can retry with fresh
state.

```sh
easley-cli restore APP_ID --version 25
```

Restore publishes source only. For a running app, use `inspect` to follow the
reported operation or `status` to check the serving version. For a stopped app,
the creator uses `start` when ready.

`history` requires API read access (`apps:read`, or `apps:manage` which includes
read) plus the server's existing source-read authority; it does not require
`apps:use`. `team-editing` requires `apps:manage` and creator authority.
`restore` requires `apps:manage` plus editing authority for that app. A missing
scope exits 3 with login guidance; a creator-only or editing rejection exits 3 with
the server's safe message.

## Deploying a directory

Use `deploy --new NAME` to create a private app and submit the directory. Use
`deploy --app APP_ID` to update an existing app by ID.

Include a root `Dockerfile` and, optionally, `.dockerignore`. The Dockerfile
defines the build and startup command. Invalid source, including a missing
Dockerfile, exits 4 before upload. Source-limit violations exit 6.

The inventory is sorted and complete. `.gitignore` is **not** applied. Lockfiles
and untracked required files are kept. Default safety exclusions cover VCS
metadata, dependency/language/build caches, root runtime `data/`, local databases
and logs, common credential files and provider-managed files (`Procfile`,
`app.json`, `CHECKS`, `.easleyignore`). The project `Dockerfile` and
`.dockerignore` are uploaded as ordinary source. A root `.easleyignore` can add
exclusions with a small gitignore-like subset: comments, blank lines, `!`
negation, `*`, `?`, `**`, a trailing `/` for directories, and root-relative
patterns containing `/`. A leading `/` anchors a pattern to the project root, so
`/build-output/` does not exclude `nested/build-output/`. Excluded directories
are not descended, so negation inside them is unsupported. Files are limited to
64 KiB of ignore rules and 256 rules. Safety defaults cannot be re-included.

Symlinks and non-regular files are rejected, as are non-portable paths (absolute
paths, `..`, backslashes, colons, control characters, spaces and separator
lookalikes). Path-component rules and the default exclusions align with the
server source contract, leaving accepted Unicode names byte-exact. A bounded
credential probe rejects high-confidence key/token shapes without printing the
value; a false positive can be excluded explicitly in `.easleyignore`.

`--dry-run` shows a concise human summary and excluded paths with their matching
rule, plus the byte count and inventory digest; it makes no mutations. Add
`--list` to print the included paths too. `--json` keeps the complete inventory
(`files`, `excluded`, `total_bytes`, `file_count`, `inventory_digest`, and an
`error` object on failure) regardless of `--list`. If the directory scan cannot
finish, `inventory_complete` is false and the inventory fields are empty. When
an authenticated context is available, the CLI also checks the server-advertised
source limits. Otherwise, it reports that only local checks ran.

The CLI streams each file in raw byte chunks. Each `PUT` respects the server's
`limits.max_upload_chunk_bytes` (16384 by default). The final chunk sets
`complete=true`. For an empty file, the CLI sends an empty body at offset `0`.

### Resume, lost responses and conflicts

The CLI saves deployment state under `resume/` in its config directory. After a
lost response, it checks the submission or replays the same request. It keeps
publication state until it can verify the submission, app, accepted version and
deployment operation.

For a lost lifecycle or retry response, rerun the same command with the same
arguments. The CLI reuses the saved request ID, time and revision. An accepted
response clears the saved request before waiting; a failed wait is not a reason
to send the action again. A definite rejection such as a stale revision clears
the request so the next run can use current state. If a request remains pending,
follow the recovery instructions before passing a different revision.

`resume` recovers a partially transferred deployment: it inspects the
submission, continues from the server's acknowledged upload offsets and verifies
the final file sizes/hashes. If local files changed since the inventory was
recorded, it refuses with `source_changed` rather than publishing mixed bytes.
Cancel the staged submission and deploy again to accept the new source:

```sh
easley-cli cancel --submission sub_x --yes
easley-cli deploy --app app_x
```

If the app's source changed in the meantime, a new `deploy --app` uses the
current version after confirming the old submission was cancelled. Pass
`--base-version` to require the version you prepared the update against.

Stale base/control revisions, reused request identities and upload offset
conflicts surface as exit code 5 with the server's safe request ID. If a
submission expires while retaining the same app source version, `resume` starts
a new submission for the same app; it never creates a new app. Validation
failures leave no accepted revision and keep the staged submission for repair.

After publication, the CLI keeps the state until it observes the operation
finish. Use `resume --wait` or `status --wait` to finish checking. A deploy
without `--wait` checks once and clears the state if the operation has finished.

## App-relative runtime requests

`request` sends one bounded request through the server to the app's private
origin. `--path` is app-relative; a scheme, host or fragment is refused. Headers
must use `Name: value`, and credentials or hop-by-hop headers managed by the
client are refused. `--body-file` bytes are sent as UTF-8 when valid, otherwise
as base64; `--encoding` can force `utf8` or `base64`.

The CLI sends each request once and returns redirects to the caller.
Output includes the status, safe headers/body, encoding, truncation, timeout,
duration, check time and release evidence (app, source version, active version
before/after, status before/after, runtime outcome before/after, read failure and
note). JSON emits one result object; human output prints the same facts. App-use
keys are never printed by normal output. A missing scope returns exit code 3 with
an explicit instruction to run `easley-cli login --scope ...`.

## Wire assumptions

For browser sign-in, the client discovers the protected resource at
`/.well-known/oauth-protected-resource/api`. OAuth authorization, token and
registration endpoints must use the issuer's origin. The callback must identify
that issuer if the server requires it. The client registers a public client and
uses PKCE `S256` with a loopback callback. Refresh can keep or narrow the scopes
in the grant. The CLI does not follow redirects for discovery, registration,
tokens or API requests.

The client uses these routes under `/api/v1`:

- `GET /capabilities`, `GET /me`
- `POST /auth/exchange` (JSON `{"handoff_code": "..."}`; returns
  `{access_token, token_type: "Bearer", expires_in, scope}` with no refresh
  token; used by `login --handoff-stdin`)
- `GET /apps`, `POST /apps`, `GET /apps/{app_id}`
- `PUT /apps/{app_id}/visibility`
- `PUT /apps/{app_id}/team-editing` (`TeamEditingRequest` -> `App`)
- `GET /apps/{app_id}/history?before_version=&limit=` (`HistoryPage`)
- `POST /apps/{app_id}/restore` (`RestoreRequest` -> `Restore`, the publication shape)
- `POST /apps/{app_id}/start|stop|delete|retry` (`OperationRequest`)
- `POST /apps/{app_id}/access` (JSON `{}`; requires `apps:use`)
- `POST /apps/{app_id}/requests` (`AppRequest` -> `AppResponse`)
- `GET /apps/{app_id}/operations?before_operation_id=&limit=`
  (`OperationsPage`: `app_id`, newest-first `operations`, and
  `next_before_operation_id` only when more rows exist)
- `GET /apps/{app_id}/operations/{integer_id}`
- `GET /apps/{app_id}/source`, `GET /apps/{app_id}/source/file`
  (client library only)
- `POST /apps/{app_id}/submissions`
- `GET|PATCH /submissions/{submission_id}`
- `POST /submissions/{submission_id}/validate|publish|cancel`
- `POST /submissions/{submission_id}/files`
- `PUT /submissions/{submission_id}/uploads/{upload_id}`

An `App` carries `team_editing`, `can_edit` and `can_change_team_editing` alongside
the existing permission flags. `HistoryPage` has newest-first `revisions` and
`next_before_version`; each revision has `version`, `commit`, `author_email`,
`created_at`, `summary`, `is_current`, `is_active` and `restored_from_version`.
Restore uses the publication response shape (`version`, `submission_id`,
`deployment_requested`, `deployment_operation_id`) and is idempotent for one
`request_id` and target version. It sends `version`, `base_version`, `request_id`
and `request_created_at`.

`GET /apps` may include `workspace.plan` and `workspace.app_quota` alongside
`apps` and `next_cursor`. The client shows that summary in `apps` and preserves
it in `--json`; an older response without it is accepted. A creation quota
rejection uses `409 workspace_app_limit_reached` with `retryable:false` and maps
to exit code 6.

`capabilities` reports `api_version: "v1"`, scopes (`apps:read`, `apps:manage`,
`apps:use`), the required project Dockerfile contract and generic `oauth`
discovery facts (issuer, metadata URLs, registration endpoint, `code` response
and `S256` PKCE). Optional `features` such as `features.operation_history: true`
advertise newer routes; clients treat an absent or false feature as unsupported
and keep basic commands such as `status` working without it. It contains no
first-party client identity. App access returns
a flat `{app_id,url,header_name,key,expires_at}` object; runtime requests use a
direct `{method,path,headers,body,encoding}` request and
`{status,headers,body,encoding,truncated,timed_out,duration_ms,checked_at,evidence}`
response.

`publish` returning `202` is followed through its `Location` operation URL.
Errors use the `ErrorEnvelope` JSON shape; the client displays only its stable
code, safe message and request ID, and redacts credential-shaped values and raw
hosting-provider details. Auth is exactly one
`Authorization: Bearer <API-audience token>`; browser cookies, MCP tokens,
refresh tokens and app-use keys are never accepted as API credentials.

The client requires `GET /capabilities` to report `api_version: "v1"`, a
positive `limits.max_upload_chunk_bytes`, the required `source.dockerfile`, and
the file/byte limits it enforces. One HTTP PUT carries one chunk no larger than
that value, with the final request marked `complete=true` (or an empty body at
the acknowledged offset for a zero-byte file). It does not fall back to a
different route name or a larger chunk if a server changes the contract.

## Server operations

For logs, backups, runtime secrets and host maintenance, use the
[server operator commands](../GUIDE.md#operator-commands). Manage custom
domains in the dashboard.
