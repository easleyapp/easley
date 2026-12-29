# Easley Social Links starter

- `Dockerfile` is ordinary editable source and owns the build and startup. The
  optional `easley.json` declares the HTTP port and health path. Easley never
  generates or rewrites either file.
- Edit the Dockerfile, application code, `links.json`, the template and the
  stylesheet freely. Submit the editable source returned by Easley's tools.
- Bind all interfaces on `PORT`; expose `GET /healthz`.
- Read page content from the root `links.json`. Keep its shape:
  `title`, optional `bio`, optional `avatar` and ordered
  `links: [{label,url}]`. The parser trims spaces, rejects unknown fields and
  enforces the byte and count limits in the README.
- Accept only `http` or `https` destination URLs with a host. Render link
  destinations as direct links with the editable template's escaping. Do not
  fetch, probe, redirect through or track the destinations.
- Accept only an image under `assets/` for `avatar`. Serve that one file at
  `/avatar`; do not expose `links.json`, source files or a directory listing.
- This starter stores no records and calls no Easley data route. It needs no
  secret, token, database or connection setting. Public visitors need no
  account once the creator makes the app public.
- Keep deployment providers, infrastructure configuration and internal
  diagnostics out of user interfaces and application documentation. Describe
  hosting as Easley.
- Run `python -m compileall page.py cmd/app` when your environment supports it.
  The HTTP API can validate a staged submission before publication. It checks
  structure, not execution.
- Deploy the full file set with the current `base_version`, then poll `get_app`.
  Do not claim success solely because source was stored. Change visibility only
  when the creator asks.

## Browser contract

Easley does not inject a hosted CSP or same-origin opener/resource policies, so
external scripts, styles, fonts, images/media, browser connections, forms,
iframes, embeds and workers load normally; browser CORS and any app-supplied CSP
still apply. Use relative URLs for local assets and keep secrets on the backend.
Apps are private by default; the creator can Make public or private. Public is
link access without sign-in, not availability. Use `get_app(request=…)` for an
HTTP check or open the app in your browser to check rendering.
