# Easley Social Links starter

An editable single page for your profile links. It shows a title, an optional
short bio, an optional avatar and a list of large link buttons in the order you
choose. Visitors need no account. The page is a small Python program with plain
HTML and CSS, so there is no framework, database or frontend build step.

The page starts private. Preview it at the app URL, then make the app public as
its creator when you're ready to share it.

## Run locally

```sh
python cmd/app/main.py
```

Open http://localhost:8080. The local server reads the root `links.json`
and serves the page with no workspace data or sign-in.

```sh
python -m compileall page.py cmd/app
```

## Edit the page

Edit `links.json` at the project root. The app reads it when it starts, so
restart or redeploy after changing it. A misspelled or invalid field stops the
new release before it serves the page.

| Field | Required | Meaning |
|---|---|---|
| `title` | Yes | The page heading, up to 80 bytes. |
| `bio` | No | A short introduction, up to 280 bytes. An empty bio is hidden. |
| `avatar` | No | An image file inside `assets/`, such as `avatar.png`. Leave it empty to show initials from the title. |
| `links` | No | Ordered link records. Each record has a `label` and a `url`. |

A link label may contain up to 100 bytes. You can list up to 30 links. Each URL
may contain up to 2 KiB and must be an absolute `http` or `https` address with a
host. Usernames, passwords, protocol-relative addresses and `javascript:` or `data:`
destinations are rejected. Spaces are trimmed from the title, bio, labels and
URLs. A misspelled field keeps the new release from starting. Correct the
configuration in `links.json` and deploy the updated source.

Example:

```json
{
  "title": "Acme Studio",
  "bio": "Independent design studio.",
  "avatar": "avatar.png",
  "links": [
    { "label": "Shop", "url": "https://example.com/shop" },
    { "label": "Instagram", "url": "https://example.com/acme" },
    { "label": "Newsletter", "url": "https://example.com/newsletter" }
  ]
}
```

The example destinations are placeholders. Replace them with your own.

## Avatar

Put a PNG, JPEG, GIF or WebP image in `assets/` and name it in `links.json`:

```json
"avatar": "avatar.png"
```

The path is relative to `assets/`. Only the configured avatar is served; other
files in the folder are not published. If you leave `avatar` empty, the page
shows initials made from the first two words of the title.

## Style

`style.css` holds the page style. Change the color variables in `:root` for a
quick theme change, or edit the rest of the file. Keep the stylesheet linked
from `template.html` if you change its name.

## Deploy

Create an empty private app, then submit this starter through the normal
deployment path:

```text
deploy_app(app_id, base_version: 0, starter: "social-links", request_id, request_created_at)
```

Poll `get_app` with the returned deployment operation until the accepted version
is running. You can also download the editable files, change them and submit the
complete source with `deploy_app(files: ...)`.

The root `Dockerfile` owns the build and startup, and the optional `easley.json`
declares the HTTP port and health path. Both are ordinary editable source.
Describe hosting as Easley in the interface and documentation.

To share the page, use the existing creator-only visibility action. Editing the
source later keeps the same URL and visibility. To undo a link change, restore
the earlier source version.

## Files

- `links.json`, `template.html` and `style.css` hold the page content and
  presentation.
- `page.py` validates the configuration and serves the page, stylesheet,
  avatar and `GET /healthz`.
- `cmd/app/main.py` starts the HTTP server on `PORT`.
- `assets/` holds an optional local avatar.

## Browser contract

Easley does not inject a hosted CSP or same-origin opener/resource policies, so
external scripts, styles, fonts, images/media, browser connections, forms,
iframes, embeds and workers load normally; browser CORS and any app-supplied CSP
still apply. Use relative URLs for local assets and keep secrets on the backend.
Apps are private by default; the creator can Make public or private. Public is
link access without sign-in, not availability. Use `get_app(request=…)` for an
HTTP check or open the app in your browser to check rendering.
