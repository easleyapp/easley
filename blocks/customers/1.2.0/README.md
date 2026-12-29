# Customers block 1.2.0

Use People, Companies and Deals in a private Easley app. Each signed-in
member works with the same workspace records.

## Start a new app

Create an empty private app, then call `deploy_app` with `starter: "customers"`
and `base_version: 0`. Follow the returned deployment operation and use
`get_app` with its `operation_id` to confirm `availability` is `running` and
`active_version` matches the accepted version.

To run the extracted starter locally, run `python cmd/app/main.py` from the
project root and open `http://localhost:8080`. Workspace records are available
through the private Easley app after you sign in.

## Add Customers to an existing app

1. Read `easley://customers/1.2.0/manifest.json` with your MCP client. Read
   each required file under the same resource prefix and verify its size
   and SHA-256 hash against the manifest.
2. Find the existing private app and read its current `source_version` and
   files with `get_app` using `include_files: true` or with source inventory
   and range reads. Find its static root, navigation and `BLOCKS.md` if present.

Keep the same app ID, URL, framework, Dockerfile and customized screens.

| Release path | Destination |
|---|---|
| `customers/` | Below the app's static root. Keep the page, CSS and JavaScript together. |
| `workspace-api.js` | In the parent of `customers/`. Reuse a compatible adapter. |
| `LICENSE.txt` | Outside served assets, for example `licenses/customers.txt`. |

Preserve unrelated files and customizations. Add a Customers link in the
app's navigation and match the URL to the directory you installed:

```html
<a href="customers/">Customers</a>
```

The adapter provides `window.workspaceAPI.request(path, {method, body})`.
It uses the signed-in browser session at `/__easley/blocks/v1`. Keep request
IDs, revisions and pagination in the callers.

Record the installed version, paths and navigation changes in `BLOCKS.md`.
If Customers is already installed, compare the installed files before
replacing them so you preserve customizations.

## Publish and check

Use the HTTP API to begin an incremental submission with the current
`source_version` as `base_version`. Write the new or edited files. Publish once
and follow the returned deployment operation.
Check that `availability` is `running` and `active_version` matches the
accepted version, then open Customers through the app’s existing URL.
A stopped app saves the changes without deploying.
