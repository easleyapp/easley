"""Serve a static Easley starter and its health endpoint."""

from __future__ import annotations

import os
import signal
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

STATIC_ROOT = Path(__file__).resolve().parent / "static"


class Handler(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_ROOT), **kwargs)

    def do_GET(self):
        if urlsplit(self.path).path == "/healthz":
            self._health()
            return
        super().do_GET()

    def do_HEAD(self):
        if urlsplit(self.path).path == "/healthz":
            self._health(head=True)
            return
        super().do_HEAD()

    def _health(self, head=False):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def end_headers(self):
        # Require browsers to use the declared content type for static files.
        if self.path.split("?", 1)[0] not in ("/healthz",):
            self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()


def port_from_environment() -> int:
    raw = os.environ.get("PORT", "").strip()
    if not raw:
        return 8080
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit(f'invalid PORT "{raw}"') from None
    if port < 1 or port > 65535:
        raise SystemExit(f'invalid PORT "{raw}"')
    return port


def main() -> None:
    server = ThreadingHTTPServer(("", port_from_environment()), Handler)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"listening on :{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
