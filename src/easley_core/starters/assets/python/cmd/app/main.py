"""A small editable dashboard with SQLite records and an optional source."""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

APP_ROOT = Path(__file__).resolve().parents[2]
STATIC_ROOT = Path(__file__).resolve().parent / "static"
MIGRATIONS_DIR = APP_ROOT / "internal" / "db" / "migrations"
MAX_SOURCE_BYTES = 5 << 20
STATIC_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}


@dataclass(frozen=True)
class Config:
    port: int
    data_dir: Path
    source_url: str
    source_api_key: str


class SourceError(Exception):
    """Raised when the configured source cannot supply records."""


class SourceRedirect(HTTPRedirectHandler):
    """Keep the source credential on the configured origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        previous, target = urlsplit(req.full_url), urlsplit(newurl)
        if redirected is not None and (previous.scheme, previous.netloc) != (target.scheme, target.netloc):
            redirected.remove_header("Authorization")
        return redirected


def load_config() -> Config:
    load_dotenv(Path(".env"))
    raw_port = os.environ.get("PORT", "").strip()
    port = 8080
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            raise SystemExit(f'dashboard: invalid PORT "{raw_port}"') from None
        if port < 1 or port > 65535:
            raise SystemExit(f'dashboard: invalid PORT "{raw_port}"')
    data_dir = os.environ.get("DATA_DIR") or "./data"
    return Config(
        port=port,
        data_dir=Path(data_dir),
        source_url=os.environ.get("SOURCE_API_URL", ""),
        source_api_key=os.environ.get("SOURCE_API_KEY", ""),
    )


def load_dotenv(path: Path) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator:
            continue
        key = key.strip()
        if not key or key in os.environ:
            continue
        os.environ[key] = value.strip().strip("'\"")


def connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=5000")
    return connection


def migrate(path: Path) -> None:
    connection = connect(path)
    try:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        for migration in sorted(MIGRATIONS_DIR.glob("*.sql")):
            applied = connection.execute(
                "SELECT COUNT(1) FROM schema_migrations WHERE version = ?",
                (migration.name,),
            ).fetchone()[0]
            if applied:
                continue
            body = migration.read_text(encoding="utf-8")
            applied_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                connection.executescript("BEGIN IMMEDIATE;\n" + body)
                connection.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)",
                    (migration.name, applied_at),
                )
                connection.execute("COMMIT")
            except sqlite3.Error:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
    finally:
        connection.close()


def list_records(path: Path) -> list[str]:
    connection = connect(path)
    try:
        rows = connection.execute("SELECT payload FROM records ORDER BY id").fetchall()
        return [row[0] for row in rows]
    finally:
        connection.close()


def store_records(path: Path, records: list[str], fetched_at: str) -> None:
    connection = connect(path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM records")
        connection.executemany(
            "INSERT INTO records(payload, fetched_at) VALUES(?, ?)",
            [(record, fetched_at) for record in records],
        )
        connection.execute("COMMIT")
    except sqlite3.Error:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        connection.close()


def fetch_records(url: str, api_key: str) -> list[str]:
    if not url:
        raise SourceError("source URL is not configured")
    headers = {"Authorization": "Bearer " + api_key} if api_key else {}
    try:
        request = Request(url, headers=headers, method="GET")
        with build_opener(SourceRedirect()).open(request, timeout=20) as response:
            status = getattr(response, "status", 200)
            if status < 200 or status >= 300:
                raise SourceError(f"source returned status {status}")
            payload = response.read(MAX_SOURCE_BYTES + 1)
    except HTTPError as exc:
        raise SourceError(f"source returned status {exc.code}") from None
    except (URLError, OSError, ValueError, HTTPException):
        raise SourceError("source request failed") from None
    try:
        if len(payload) > MAX_SOURCE_BYTES:
            raise SourceError("source returned an invalid response")
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise SourceError("source returned an invalid response") from None
    try:
        return parse_raw_array(text)
    except (ValueError, RecursionError):
        raise SourceError("source returned an invalid response") from None


def parse_raw_array(text: str) -> list[str]:
    decoder = json.JSONDecoder(parse_constant=_reject_constant)
    index = _skip_space(text, 0)
    if index >= len(text) or text[index] != "[":
        raise ValueError("records must be a JSON array")
    index = _skip_space(text, index + 1)
    records: list[str] = []
    if index < len(text) and text[index] == "]":
        index += 1
    else:
        while True:
            _value, end = decoder.raw_decode(text, index)
            records.append(text[index:end])
            index = _skip_space(text, end)
            if index >= len(text):
                raise ValueError("unterminated records array")
            if text[index] == ",":
                index = _skip_space(text, index + 1)
                continue
            if text[index] == "]":
                index += 1
                break
            raise ValueError("invalid records array")
    if _skip_space(text, index) != len(text):
        raise ValueError("unexpected content after records")
    return records


def _reject_constant(value: str):
    raise ValueError(f"invalid JSON number: {value}")


def _skip_space(text: str, index: int) -> int:
    while index < len(text) and text[index] in " \t\r\n":
        index += 1
    return index


def now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10
    config: Config
    database: Path

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_OPTIONS(self):
        self._dispatch("OPTIONS")

    def _dispatch(self, method: str) -> None:
        head = method == "HEAD"
        try:
            path = urlsplit(self.path).path
        except ValueError:
            self._not_found(head=head)
            return
        if path == "/healthz":
            if method not in ("GET", "HEAD"):
                self._method_not_allowed("GET, HEAD", head=head)
                return
            self._body(200, "text/plain; charset=utf-8", b"ok", head=head)
            return
        if path == "/api/records":
            if method not in ("GET", "HEAD"):
                self._method_not_allowed("GET, HEAD", head=head)
                return
            self._list_records(head=head)
            return
        if path == "/api/refresh":
            if method != "POST":
                self._method_not_allowed("POST", head=head)
                return
            self._refresh()
            return
        if method not in ("GET", "HEAD"):
            self._method_not_allowed("GET, HEAD", head=head)
            return
        self._static(path, head=head)

    def _list_records(self, *, head: bool) -> None:
        try:
            records = list_records(self.database)
        except sqlite3.Error:
            self._error(500, "read records", head=head)
            return
        body = ('{"records":[' + ",".join(records) + "]}\n").encode("utf-8")
        self._body(200, "application/json", body, head=head)

    def _refresh(self) -> None:
        if not self.config.source_url:
            self._error(503, "no data source configured")
            return
        try:
            records = fetch_records(self.config.source_url, self.config.source_api_key)
        except SourceError as exc:
            print(f"refresh failed ({type(exc).__name__})", file=sys.stderr, flush=True)
            self._error(502, "data source refresh failed")
            return
        fetched_at = now_rfc3339()
        try:
            store_records(self.database, records, fetched_at)
        except sqlite3.Error:
            self._error(500, "store records")
            return
        body = (
            json.dumps(
                {"count": len(records), "fetched_at": fetched_at},
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        self._body(200, "application/json", body, head=False)

    def _static(self, raw_path: str, *, head: bool) -> None:
        try:
            relative = unquote(raw_path, errors="strict").lstrip("/")
        except (UnicodeError, ValueError):
            self._not_found(head=head)
            return
        if not relative:
            relative = "index.html"
        candidate = (STATIC_ROOT / relative).resolve()
        root = STATIC_ROOT.resolve()
        if candidate != root and root not in candidate.parents:
            self._not_found(head=head)
            return
        if candidate.is_dir():
            candidate = candidate / "index.html"
        if not candidate.is_file():
            self._not_found(head=head)
            return
        try:
            body = candidate.read_bytes()
        except OSError:
            self._error(500, "read asset", head=head)
            return
        content_type = STATIC_TYPES.get(candidate.suffix.lower(), "application/octet-stream")
        self._body(200, content_type, body, head=head, last_modified=candidate.stat().st_mtime)

    def _body(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        head: bool,
        last_modified: float | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if last_modified is not None:
            self.send_header("Last-Modified", self.date_time_string(last_modified))
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _error(self, status: int, message: str, *, head: bool = False) -> None:
        body = (message + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _not_found(self, *, head: bool = False) -> None:
        self._error(404, "404 page not found", head=head)

    def _method_not_allowed(self, allow: str, *, head: bool = False) -> None:
        body = b"Method Not Allowed\n"
        self.send_response(405)
        self.send_header("Allow", allow)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def log_message(self, format: str, *args: Any) -> None:
        return


def main() -> None:
    config = load_config()
    config.data_dir.mkdir(parents=True, exist_ok=True)
    database = config.data_dir / "app.db"
    try:
        migrate(database)
    except (OSError, sqlite3.Error) as exc:
        raise SystemExit(f"dashboard: {exc}") from None
    Handler.config = config
    Handler.database = database
    server = ThreadingHTTPServer(("", config.port), Handler)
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
