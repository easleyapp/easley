# Easley Python starter

- `Dockerfile` is ordinary editable source and owns the build and startup. This
  starter also has an optional `easley.json` that declares the HTTP port, health
  path and the secret names the app reads. Secret declarations are metadata only:
  values are configured by the operator. Easley never generates or rewrites
  either file.
- Edit the Dockerfile, application code, static assets and dependencies freely.
  Submit the editable source returned by Easley's tools.
- Bind all interfaces on `PORT`; expose `GET /healthz`.
- Serve the frontend and API together. Use relative frontend URLs so the app
  works at its Easley URL.
- This starter stores durable data in SQLite under `DATA_DIR`. Add new migrations
  under `internal/db/migrations/` rather than changing already-applied ones.
- Read secrets from the environment; never include credentials in source or logs.
- Keep secret-bearing integrations and API keys on the backend. The frontend may
  call external APIs, load external assets and use normal browser capabilities,
  subject to browser CORS and mixed-content rules. `outboundHosts` is declaration
  metadata; Easley does not currently enforce an egress allowlist.
- Keep deployment providers, infrastructure configuration and internal diagnostics
  out of user interfaces and application documentation. Describe hosting as Easley.
- Run `python -m compileall cmd/app` when your environment supports it.
  The HTTP API can validate a staged submission before publication. It checks
  structure, not execution.
- Deploy the full file set with the current `base_version`, then poll
  `get_app`. Do not claim success solely because source was stored.

## Browser contract

Easley does not inject a hosted CSP or same-origin opener/resource policies, so
external scripts, styles, fonts, images/media, browser connections, forms,
iframes, embeds and workers load normally; browser CORS and any app-supplied CSP
still apply. Use relative URLs for local assets and keep secrets on the backend.
Apps are private by default; the creator can Make public or private. Public is
link access without sign-in, not availability. Use `get_app(request=…)` for an
HTTP check or open the app in your browser to check rendering.
