"""Serve the editable Social Links page and a readiness endpoint."""

from __future__ import annotations

import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import page  # noqa: E402

PAGE = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self._respond("GET")

    def do_HEAD(self):
        self._respond("HEAD")

    def do_POST(self):
        self._respond("POST")

    def do_PUT(self):
        self._respond("PUT")

    def do_PATCH(self):
        self._respond("PATCH")

    def do_DELETE(self):
        self._respond("DELETE")

    def do_OPTIONS(self):
        self._respond("OPTIONS")

    def _respond(self, method):
        status, headers, body = PAGE.respond(method, self.path)
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(body)


def port_from_environment() -> int:
    raw = os.environ.get("PORT", "").strip()
    if not raw:
        return 8080
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit(f'social links: invalid PORT "{raw}"') from None
    if port < 1 or port > 65535:
        raise SystemExit(f'social links: invalid PORT "{raw}"')
    return port


def main() -> None:
    global PAGE
    try:
        PAGE = page.load()
    except page.ConfigError as exc:
        raise SystemExit(f"social links: {exc}") from None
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
