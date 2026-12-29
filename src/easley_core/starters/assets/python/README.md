# Easley Python starter

An editable Python dashboard with a small JSON API and SQLite storage. It uses
only the Python standard library, so there is no dependency install step.

## Run locally

```sh
python cmd/app/main.py
```

Open <http://localhost:8080>. Local defaults are port 8080 and `./data`. The
bundled Dockerfile sets `PORT=5000` and `DATA_DIR=/data` for hosting.

The application serves:

- `GET /healthz` for readiness.
- `GET /api/records` as `{"records":[...]}`.
- `POST /api/refresh` to replace records from an optional source.

Set `SOURCE_API_URL` to a URL that returns a JSON array. Set `SOURCE_API_KEY`
when the source expects `Authorization: Bearer ...`. Records persist in
`DATA_DIR/app.db`; schema changes live in `internal/db/migrations/`.

## Deploy

Create an empty private app, then submit the maintained starter through the
normal deployment path:

```text
deploy_app(app_id, base_version: 0, starter: "python", request_id, request_created_at)
```

Poll `get_app` with the returned deployment operation until the accepted version
is running. You can also download the editable files, change them and submit the
complete source with `deploy_app(files: ...)`.

The root `Dockerfile` owns the build and startup, and the optional `easley.json`
declares the HTTP port, health path and the secret names the app reads. Both are
ordinary editable source. Secret values and egress remain operator configuration.
Describe hosting as Easley in the interface and documentation.

## Browser contract

Easley does not inject a hosted CSP or same-origin opener/resource policies, so
external scripts, styles, fonts, images/media, browser connections, forms,
iframes, embeds and workers load normally; browser CORS and any app-supplied CSP
still apply. Use relative URLs for local assets and keep secrets on the backend.
Apps are private by default; the creator can Make public or private. Public is
link access without sign-in, not availability. Use `get_app(request=…)` for an
HTTP check or open the app in your browser to check rendering.
