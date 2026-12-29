"""Command surface, flags, output and stable exit codes."""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, TextIO

from . import api, auth, deploy, inventory
from .errors import (
    EXIT_AUTH,
    EXIT_CONFLICT,
    EXIT_FAILURE,
    EXIT_LIMIT,
    EXIT_NOT_FOUND,
    EXIT_OK,
    EXIT_TIMEOUT,
    EXIT_USAGE,
    EXIT_VALIDATION,
    CliError,
    InventoryError,
    LoginRequired,
    LoginTimeout,
    OperationFailure,
    ServingVersionMismatch,
    SourceChanged,
    UsageError,
    ValidationFailure,
    WaitTimeout,
)
from .jsonio import format_time, is_zero, utcnow
from .privatefile import default_dir, write_private
from .transport import Transport, TransportError, UrllibTransport
from .types import (
    AppResponse,
    AppsResponse,
    Capabilities,
    operation_to_mapping,
)

VERSION = "0.1.0"
MAX_REQUEST_BODY = 1 << 20
MAX_HANDOFF_CODE = 4096

_FORBIDDEN_HEADERS = {
    "authorization",
    "cookie",
    "host",
    "content-length",
    "connection",
    "proxy-authorization",
    "transfer-encoding",
}
_REQUEST_METHODS = {
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
}
_AUTH_VALUE_RE = re.compile(r"(?i)\b(Bearer|Basic)(\s+)[A-Za-z0-9._~+/=-]+")
_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)(\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?token|"""
    r"""refresh[_-]?token|authorization)\b["']?\s*[:=]\s*)"""
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"""
)
_URL_CREDENTIALS_RE = re.compile(r"""(?i)(https?://)[^\s/?#<>"']+@""")
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:sk_live_|sk_test_|gh[pousr]_|xox[baprs]-|AKIA)"
    r"[A-Za-z0-9_-]{8,}\b"
)
_PROVIDER_TERM_RE = re.compile(
    r"(?i)\b(?:dokku|docker(?!file)|container|provider|nginx|"
    r"buildpack|heroku|cloudflare|stripe)\b"
)


class _HelpRequested(Exception):
    """Argparse stopped after writing command help."""

    def __init__(self, status: int = 0):
        self.status = status
        super().__init__(status)


class _Parser(argparse.ArgumentParser):
    def __init__(self, *, output: TextIO | None = None, **kwargs: Any):
        self._output = output or sys.stdout
        super().__init__(**kwargs)
        self.add_argument("-h", "--help", action="help", help="show this help and exit")

    def print_help(self, file: TextIO | None = None) -> None:
        super().print_help(file or self._output)

    def exit(self, status: int = 0, message: str | None = None) -> None:
        if message:
            self._output.write(message)
            self._output.flush()
        raise _HelpRequested(status)

    def error(self, message: str) -> None:  # type: ignore[override]
        raise UsageError(message)


def _parser(name: str, output: TextIO | None = None) -> _Parser:
    return _Parser(
        prog=f"easley-cli {name}",
        add_help=False,
        allow_abbrev=False,
        output=output,
    )


def _bool_flags(args: list[str], names: set[str]) -> list[str]:
    """Expand boolean flags written as ``--flag=true|false`` or ``--flag=1|0``."""
    out: list[str] = []
    for arg in args:
        matched = False
        for name in names:
            prefix = name + "="
            if arg.startswith(prefix):
                value = arg[len(prefix) :].strip().lower()
                if value in {"true", "1"}:
                    out.append(name)
                elif value not in {"false", "0"}:
                    raise UsageError(f"invalid value for {name}: {value}")
                matched = True
                break
        if not matched:
            out.append(arg)
    return out


def parse_duration(value: str) -> float:
    if not value:
        return 0.0
    parts = re.findall(r"([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)", value)
    if not parts or "".join(size + unit for size, unit in parts) != value:
        raise ValueError(f"invalid duration {value!r}")
    scale = {
        "ns": 1e-9,
        "us": 1e-6,
        "µs": 1e-6,
        "ms": 1e-3,
        "s": 1.0,
        "m": 60.0,
        "h": 3600.0,
    }
    return sum(float(size) * scale[unit] for size, unit in parts)


def parse_timeout(value: str | None, default: str) -> float:
    """Parse an omitted or explicit timeout and require a positive duration."""
    selected = default if value is None else value
    try:
        seconds = parse_duration(selected)
    except ValueError as exc:
        raise UsageError(f"invalid --timeout: {exc}") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise UsageError("invalid --timeout: duration must be positive and finite")
    return seconds


@dataclass
class ContextInfo:
    name: str
    active: bool
    server: str
    audience: str
    issuer: str = ""
    client_id: str = ""
    token_endpoint: str = ""
    scopes: list[str] | None = None
    email: str = ""
    workspace: str = ""
    workspace_id: str = ""
    workspace_kind: str = ""
    expires_at: str = ""

    def to_mapping(self) -> dict:
        out: dict[str, Any] = {
            "name": self.name,
            "active": self.active,
            "server": self.server,
            "audience": self.audience,
        }
        for key, value in (
            ("issuer", self.issuer),
            ("client_id", self.client_id),
            ("token_endpoint", self.token_endpoint),
        ):
            if value:
                out[key] = value
        out["scopes"] = list(self.scopes or [])
        for key, value in (
            ("email", self.email),
            ("workspace", self.workspace),
            ("workspace_id", self.workspace_id),
            ("workspace_kind", self.workspace_kind),
            ("expires_at", self.expires_at),
        ):
            if value:
                out[key] = value
        return out


class StaticTokenSource:
    def __init__(self, token: str):
        self.token = token

    def access_token(self) -> str:
        return self.token


class App:
    def __init__(
        self,
        *,
        stdout: TextIO,
        stderr: TextIO,
        stdin: TextIO,
        config_dir: Path,
        now: Callable[[], datetime],
        transport: Transport,
        json_output: bool = False,
        no_input: bool = False,
        context: str = "",
    ):
        self.stdout = stdout
        self.stderr = stderr
        self.stdin = stdin
        self.config_dir = config_dir
        self.now = now
        self.transport = transport
        self.json_output = json_output
        self.no_input = no_input
        self.context = context
        self.emitted = False

    # Output.

    def write_json(self, value: Any) -> None:
        self.emitted = True
        self.stdout.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
        self.stdout.flush()

    def parser(self, name: str) -> _Parser:
        return _parser(name, self.stdout)

    def print_error(self, error: BaseException, code: int) -> None:
        message = redact_message(str(error))
        if api.error_code(error) == "insufficient_scope":
            message += (
                "; this grant lacks a required scope: run easley-cli login"
                " with --scope for the scopes you need (apps:read, apps:manage,"
                " apps:use)"
            )
        if self.json_output and not self.emitted:
            body: dict[str, Any] = {
                "code": error_code(error),
                "message": message,
            }
            if isinstance(error, api.ApiError) and error.request_id:
                body["request_id"] = error.request_id
            if (
                isinstance(error, api.ApiError)
                and error.code == api.WORKSPACE_APP_LIMIT_REACHED
                and error.message
            ):
                body["message"] = redact_message(error.message)
            self.write_json({"ok": False, "error": body})
            return
        self.stderr.write(f"easley-cli: {message}\n")
        self.stderr.flush()

    def print_usage(self) -> None:
        self.stdout.write(
            """easley-cli — deploy and manage Easley apps over /api/v1

Usage:
  easley-cli [--context NAME] [--json] [--no-input] <command> [flags]

Commands:
  login       Sign in with OAuth or an MCP handoff code (--handoff-stdin)
  logout      Remove one context and its cached credential
  context     list | use NAME | show
  capabilities
  apps        List apps
  create      Create an empty private app (--name NAME)
  deploy      Deploy a directory (--app ID, --new NAME or --dry-run --list)
  resume      Continue an interrupted deployment for this project
  status      Show app status (--app ID [--expect-version N])
  operations  List an app's operations newest first (--app ID)
  inspect     Show a submission or operation
  request     Send one app-relative runtime request
  start       Start an app (--app ID [--wait])
  stop        Stop an app (--app ID [--wait])
  retry       Retry the current accepted source (--app ID [--wait])
  delete      Delete an app (--app ID --yes [--wait])
  cancel      Cancel a staged submission (--submission ID --yes)
  visibility  Set app visibility (--app ID --public|--private)
  history     List accepted source revisions
  team-editing  Enable or disable workspace editing
  restore     Restore an earlier source version
  version

Global flags:
  --context NAME   Select a stored context
  --json           Emit one JSON result on stdout; progress goes to stderr
  --no-input       Never wait for terminal input; missing flags fail
  -h, --help       Show help for a command without signing in or requesting

Duration options use positive values such as 30s, 5m or 1h; omit them for
each command's default.

Exit codes:
  0 success, 1 failure, 2 usage/validation request, 3 authorization,
  4 source validation, 5 conflict, 6 limit, 7 timeout, 8 not found.
"""
        )

    # Context selection.

    def selected(self) -> tuple[auth.Config, auth.Context, api.Client]:
        config = auth.load_config(self.config_dir)
        try:
            context = config.select(self.context)
        except ValueError as exc:
            raise LoginRequired(f"login required: {exc}") from exc
        server = api.normalize_server(context.server)
        store = auth.TokenStore(
            auth.token_path(self.config_dir, context.name),
            server,
            context.audience,
            transport=self.transport,
            now=self.now,
        )
        client = api.Client(server, store, self.transport)
        return config, context, client

    def context_info(
        self, name: str, config: auth.Config, context: auth.Context
    ) -> ContextInfo:
        info = ContextInfo(
            name=name,
            active=config.active == name,
            server=context.server,
            audience=context.audience,
            issuer=context.issuer,
            client_id=context.client_id,
            token_endpoint=context.token_endpoint,
            scopes=list(context.scopes),
        )
        try:
            tokens = auth.load_tokens(auth.token_path(self.config_dir, name))
        except (OSError, ValueError):
            return info
        info.email = tokens.email
        info.workspace = workspace_label(tokens.workspace_name, tokens.workspace_domain)
        info.workspace_id = tokens.workspace_id
        info.workspace_kind = tokens.workspace_kind
        if tokens.scopes:
            info.scopes = tokens.scopes
        info.audience = tokens.audience or info.audience
        info.issuer = tokens.issuer or info.issuer
        info.client_id = tokens.client_id or info.client_id
        info.token_endpoint = tokens.token_endpoint or info.token_endpoint
        if not is_zero(tokens.expires_at):
            info.expires_at = format_time(tokens.expires_at)
        return info

    # Dispatch.

    def run(self, args: list[str]) -> int:
        try:
            rest = self.parse_globals(args)
        except UsageError as error:
            if not self.json_output:
                self.print_usage()
            self.print_error(error, EXIT_USAGE)
            return EXIT_USAGE
        if not rest:
            self.print_usage()
            return EXIT_OK
        command, command_args = rest[0], rest[1:]
        try:
            if command in {"help", "-h", "--help"}:
                self.print_usage()
                return EXIT_OK
            if command == "version":
                parser = self.parser("version")
                parser.parse_args(command_args)
                if self.json_output:
                    self.write_json({"ok": True, "version": VERSION})
                else:
                    self.stdout.write(f"easley-cli {VERSION}\n")
                return EXIT_OK
            handlers = {
                "login": self.cmd_login,
                "logout": self.cmd_logout,
                "context": self.cmd_context,
                "capabilities": self.cmd_capabilities,
                "apps": self.cmd_apps,
                "create": self.cmd_create,
                "deploy": lambda a: self.cmd_deploy(a, False),
                "resume": lambda a: self.cmd_deploy(a, True),
                "status": self.cmd_status,
                "operations": self.cmd_operations,
                "inspect": self.cmd_inspect,
                "request": self.cmd_request,
                "cancel": self.cmd_cancel,
                "visibility": self.cmd_visibility,
                "history": self.cmd_history,
                "team-editing": self.cmd_team_editing,
                "restore": self.cmd_restore,
            }
            handler = handlers.get(command)
            if handler is None:
                if command in {"start", "stop", "retry", "delete"}:
                    handler = lambda a: self.cmd_action(a, command)  # noqa: E731
                else:
                    raise UsageError(f'unknown command "{command}"')
            handler(command_args)
            return EXIT_OK
        except _HelpRequested as requested:
            return EXIT_OK if requested.status == 0 else requested.status
        except UsageError as error:
            self.print_error(error, EXIT_USAGE)
            return EXIT_USAGE
        except CliError as error:
            code = exit_code(error)
            self.print_error(error, code)
            return code
        except (
            api.ApiError,
            TransportError,
            TimeoutError,
            ValueError,
            OSError,
        ) as error:
            code = exit_code(error)
            self.print_error(error, code)
            return code

    def parse_globals(self, args: list[str]) -> list[str]:
        rest: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "--json":
                self.json_output = True
            elif arg == "--no-input":
                self.no_input = True
            elif arg == "--context":
                if index + 1 >= len(args):
                    raise UsageError("--context requires a name")
                index += 1
                self.context = args[index]
            elif arg.startswith("--context="):
                self.context = arg.split("=", 1)[1]
            else:
                rest.append(arg)
            index += 1
        return rest

    # Commands.

    def cmd_login(self, args: list[str]) -> None:
        parser = self.parser("login")
        parser.add_argument("--server", default="")
        parser.add_argument("--timeout", default=None)
        parser.add_argument("--new-registration", action="store_true")
        parser.add_argument("--scope", action="append", default=[])
        parser.add_argument("--handoff-stdin", action="store_true")
        options = parser.parse_args(
            _bool_flags(args, {"--handoff-stdin", "--new-registration"})
        )
        name = self.context or (
            auth.HANDOFF_CONTEXT if options.handoff_stdin else auth.DEFAULT_CONTEXT
        )
        if not auth.valid_context_name(name):
            raise UsageError(
                "context names use lowercase letters, digits, '-' and '_'"
                " (maximum 32 characters)"
            )
        if options.handoff_stdin:
            if options.timeout is not None:
                raise UsageError("--timeout is not used with --handoff-stdin")
            self._login_handoff(options, name)
            return
        wait = parse_timeout(options.timeout, "5m")
        config = auth.load_config(self.config_dir)
        raw_server = (options.server or "").strip()
        existing = config.contexts.get(name)
        if not raw_server and existing is not None:
            raw_server = existing.server
        if not raw_server:
            raise UsageError("--server is required for the first login")
        try:
            base = api.normalize_server(raw_server)
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        reuse = None
        if (
            existing is not None
            and existing.server == base
            and not options.new_registration
        ):
            try:
                tokens = auth.load_tokens(auth.token_path(self.config_dir, name))
            except (OSError, ValueError):
                tokens = None
            if tokens is not None and tokens.server in {"", base}:
                reuse = auth.Registration(
                    client_id=tokens.client_id,
                    issuer=tokens.issuer,
                    audience=tokens.audience,
                    token_endpoint=tokens.token_endpoint,
                    resource_metadata=tokens.resource_metadata,
                    authorization_server_metadata=(
                        tokens.authorization_server_metadata
                    ),
                )
            elif existing.client_id:
                reuse = auth.Registration(
                    client_id=existing.client_id,
                    issuer=existing.issuer,
                    audience=existing.audience,
                    token_endpoint=existing.token_endpoint,
                    resource_metadata=existing.resource_metadata,
                    authorization_server_metadata=(
                        existing.authorization_server_metadata
                    ),
                )
            if reuse is not None and not reuse.client_id:
                reuse = None
        flow = auth.LoginFlow(
            server=base,
            transport=self.transport,
            scopes=options.scope,
            reuse=reuse,
            now=self.now,
        )
        output = self.stderr if self.json_output else self.stdout
        try:
            tokens = auth.login(flow, timeout=wait, output=output)
        except TimeoutError as exc:
            raise LoginTimeout(str(exc)) from exc
        except ValueError as exc:
            raise CliError(str(exc)) from exc
        token_path = auth.token_path(self.config_dir, name)
        try:
            previous = token_path.read_bytes()
        except FileNotFoundError:
            previous = None
        auth.save_tokens(token_path, tokens)
        context = auth.Context(
            name=name,
            server=base,
            audience=tokens.audience,
            client_id=tokens.client_id,
            issuer=tokens.issuer,
            token_endpoint=tokens.token_endpoint,
            resource_metadata=tokens.resource_metadata,
            authorization_server_metadata=(tokens.authorization_server_metadata),
            scopes=list(tokens.scopes),
            created_at=self.now().astimezone(UTC),
        )
        config.put(context)
        config.active = name
        try:
            auth.save_config(self.config_dir, config)
        except Exception:
            if previous is None:
                try:
                    token_path.unlink()
                except FileNotFoundError:
                    pass
            else:
                token_path.write_bytes(previous)
            raise
        email = tokens.email
        workspace = workspace_label(tokens.workspace_name, tokens.workspace_domain)
        try:
            client = api.Client(
                base, StaticTokenSource(tokens.access_token), self.transport
            )
            me = client.me()
        except Exception as error:  # noqa: BLE001 - sign-in still succeeded
            self.stderr.write(
                "Signed in, but could not read the workspace profile:"
                f" {redact_message(str(error))}\n"
            )
        else:
            email = me.email
            workspace = workspace_label(me.workspace_name, me.workspace_domain)
            tokens.email = email
            tokens.workspace_id = me.workspace_id
            tokens.workspace_kind = me.workspace_kind
            tokens.workspace_name = me.workspace_name
            tokens.workspace_domain = me.workspace_domain
            tokens.workspace_host = me.workspace_host
            auth.save_tokens(token_path, tokens)
        if self.json_output:
            out: dict[str, Any] = {
                "ok": True,
                "context": name,
                "server": base,
                "audience": tokens.audience,
            }
            for key, value in (
                ("issuer", tokens.issuer),
                ("client_id", tokens.client_id),
                ("email", email),
                ("workspace", workspace),
                ("workspace_id", tokens.workspace_id),
                ("workspace_kind", tokens.workspace_kind),
            ):
                if value:
                    out[key] = value
            out["scopes"] = list(tokens.scopes)
            if not is_zero(tokens.expires_at):
                out["expires_at"] = format_time(tokens.expires_at)
            self.write_json(out)
            return
        line = f"Logged in to {base} as {email}"
        if workspace:
            line += f" (workspace {workspace})"
        line += f' using context "{name}"'
        self.stdout.write(line + "\n")
        self.stdout.write("Granted scopes: " + " ".join(tokens.scopes) + "\n")

    def _login_handoff(self, options: argparse.Namespace, name: str) -> None:
        if options.scope or options.new_registration:
            raise UsageError(
                "--handoff-stdin cannot be combined with --scope or"
                " --new-registration"
            )
        if not options.server:
            raise UsageError("--handoff-stdin requires --server URL")
        try:
            base = api.normalize_server(options.server)
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        config = auth.load_config(self.config_dir)
        existing = config.contexts.get(name)
        existing_tokens = None
        if existing is not None:
            try:
                existing_tokens = auth.load_tokens(
                    auth.token_path(self.config_dir, name)
                )
            except (OSError, ValueError):
                existing_tokens = None
            if auth.context_uses_oauth(existing, existing_tokens):
                raise UsageError(
                    f'context "{name}" already holds an OAuth login; choose'
                    " another --context for the handoff"
                )
            try:
                existing_server = api.normalize_server(existing.server)
            except ValueError:
                existing_server = ""
            if existing_server != base:
                raise UsageError(
                    f'context "{name}" holds a handoff credential for another'
                    " server; choose another --context"
                )
            if (
                existing_tokens is not None
                and existing_tokens.server
                and existing_tokens.server != base
            ):
                raise UsageError(
                    f'context "{name}" holds a credential for another server;'
                    " choose another --context"
                )
        code = read_handoff_code(self.stdin)
        try:
            tokens = auth.exchange_handoff(
                self.transport, base, code, self.now
            )
        except ValueError as exc:
            raise CliError(str(exc)) from exc
        client = api.Client(
            base, StaticTokenSource(tokens.access_token), self.transport
        )
        me = client.me()
        if me.audience and not _same_url(me.audience, base + "/api"):
            raise CliError(
                "the handoff grant is not for this server's API audience"
            )
        if existing_tokens is not None and (
            (existing_tokens.workspace_id and existing_tokens.workspace_id != me.workspace_id)
            or (existing_tokens.email and existing_tokens.email != me.email)
        ):
            raise UsageError(
                f'context "{name}" belongs to another Easley account; choose another --context'
            )
        tokens.email = me.email
        tokens.workspace_id = me.workspace_id
        tokens.workspace_kind = me.workspace_kind
        tokens.workspace_name = me.workspace_name
        tokens.workspace_domain = me.workspace_domain
        tokens.workspace_host = me.workspace_host
        token_path = auth.token_path(self.config_dir, name)
        try:
            previous = token_path.read_bytes()
        except FileNotFoundError:
            previous = None
        auth.save_tokens(token_path, tokens)
        context = auth.Context(
            name=name,
            server=base,
            audience=tokens.audience,
            scopes=list(tokens.scopes),
            created_at=self.now().astimezone(UTC),
        )
        config.put(context)
        config.active = name
        try:
            auth.save_config(self.config_dir, config)
        except Exception:
            if previous is None:
                try:
                    token_path.unlink()
                except FileNotFoundError:
                    pass
            else:
                write_private(token_path, previous)
            raise
        email = tokens.email
        workspace = workspace_label(tokens.workspace_name, tokens.workspace_domain)
        if self.json_output:
            out: dict[str, Any] = {
                "ok": True,
                "context": name,
                "server": base,
                "audience": tokens.audience,
            }
            for key, value in (
                ("email", email),
                ("workspace", workspace),
                ("workspace_id", tokens.workspace_id),
                ("workspace_kind", tokens.workspace_kind),
            ):
                if value:
                    out[key] = value
            out["scopes"] = list(tokens.scopes)
            out["expires_at"] = format_time(tokens.expires_at)
            self.write_json(out)
            return
        line = f"Logged in to {base} as {email}"
        if workspace:
            line += f" (workspace {workspace})"
        line += f' using handoff context "{name}"'
        self.stdout.write(line + "\n")
        self.stdout.write("Granted scopes: " + " ".join(tokens.scopes) + "\n")
        self.stdout.write(
            f"Expires: {format_time(tokens.expires_at)} (not refreshable;"
            " request a new handoff code and sign in again)\n"
        )

    def cmd_logout(self, args: list[str]) -> None:
        parser = self.parser("logout")
        parser.parse_args(args)
        config = auth.load_config(self.config_dir)
        name = self.context or config.active
        if not name:
            raise UsageError("no context selected; use --context NAME")
        if name not in config.contexts:
            raise CliError(f'context "{name}" does not exist')
        try:
            auth.token_path(self.config_dir, name).unlink()
        except FileNotFoundError:
            pass
        config.remove(name)
        auth.save_config(self.config_dir, config)
        if self.json_output:
            self.write_json({"ok": True, "context": name})
            return
        self.stdout.write(f'Removed context "{name}" and its cached credential\n')

    def cmd_context(self, args: list[str]) -> None:
        parser = self.parser("context")
        parser.add_argument(
            "sub", nargs="?", default="list", choices=("list", "use", "show")
        )
        parser.add_argument("name", nargs="?")
        options = parser.parse_args(args)
        sub = options.sub
        rest = [] if options.name is None else [options.name]
        config = auth.load_config(self.config_dir)
        if sub == "list":
            if rest:
                raise UsageError("context list accepts no arguments")
            items = [
                self.context_info(name, config, config.contexts[name])
                for name in sorted(config.contexts)
            ]
            if self.json_output:
                out: dict[str, Any] = {"ok": True}
                if config.active:
                    out["active"] = config.active
                out["contexts"] = [item.to_mapping() for item in items]
                self.write_json(out)
                return
            if not items:
                self.stdout.write(
                    "No contexts. Run easley-cli login --server"
                    " https://easley.example.test\n"
                )
                return
            for item in items:
                marker = "*" if item.active else " "
                line = f"{marker} {item.name:<16} {item.server}"
                if item.workspace:
                    line += f"  {item.workspace}"
                self.stdout.write(line + "\n")
            return
        if sub == "use":
            if len(rest) != 1:
                raise UsageError("usage: easley-cli context use NAME")
            name = rest[0]
            if name not in config.contexts:
                raise CliError(f'context "{name}" does not exist')
            config.active = name
            auth.save_config(self.config_dir, config)
            if self.json_output:
                self.write_json({"ok": True, "active": name})
                return
            self.stdout.write(f'Using context "{name}"\n')
            return
        if sub == "show":
            name = self.context
            if rest:
                name = rest[0]
            try:
                context = config.select(name)
            except ValueError as exc:
                raise CliError(str(exc)) from exc
            info = self.context_info(context.name, config, context)
            if self.json_output:
                self.write_json({"ok": True, "context": info.to_mapping()})
                return
            self.stdout.write(
                f"Context:    {info.name}\n"
                f"Server:     {info.server}\n"
                f"Audience:   {info.audience}\n"
                f"Scopes:     {' '.join(info.scopes or [])}\n"
            )
            if info.issuer:
                self.stdout.write(
                    f"Issuer:     {info.issuer}\n" f"Client ID:  {info.client_id}\n"
                )
            if info.email:
                self.stdout.write(
                    f"Account:    {info.email}\n" f"Workspace:  {info.workspace}\n"
                )
            if info.expires_at:
                self.stdout.write(f"Expires:    {info.expires_at}\n")
            return
        raise UsageError("usage: easley-cli context list|use NAME|show")

    def cmd_capabilities(self, args: list[str]) -> None:
        parser = self.parser("capabilities")
        parser.parse_args(args)
        _, _, client = self.selected()
        capabilities = client.capabilities()
        if self.json_output:
            self.write_json(
                {
                    "ok": True,
                    "capabilities": _capabilities_mapping(capabilities),
                }
            )
            return
        self.stdout.write(
            f"API {capabilities.api_version}  audience" f" {capabilities.audience}\n"
        )
        source = capabilities.source
        self.stdout.write(
            "Scopes: "
            + " ".join(capabilities.scopes)
            + f"\nSource: {source.get('dockerfile', '')} (required) and"
            f" optional {source.get('dockerignore', '')}\n"
        )
        limits = capabilities.limits
        self.stdout.write(
            f"Transfer bytes: {limits.get('transfer_bytes', 0)}  upload"
            f" chunk: {limits.get('max_upload_chunk_bytes', 0)}  staging"
            f" bytes: {limits.get('staging_bytes', 0)}  max files:"
            f" {limits.get('max_files', 0)}  max total bytes:"
            f" {limits.get('max_total_bytes', 0)}\n"
        )
        oauth = capabilities.oauth
        if oauth.get("issuer"):
            self.stdout.write(
                f"OAuth issuer: {oauth.get('issuer', '')}\n"
                "Resource metadata:"
                f" {oauth.get('resource_metadata', '')}\n"
                "Authorization server metadata:"
                f" {oauth.get('authorization_server_metadata', '')}\n"
                f"Registration: {oauth.get('registration_endpoint', '')}\n"
            )
            self.stdout.write(
                f"Flow: {oauth.get('response_type', '')} with PKCE"
                f" {oauth.get('pkce', '')}\n"
            )
        features = [name for name, enabled in capabilities.features.items() if enabled is True]
        if features:
            self.stdout.write("Features: " + " ".join(sorted(features)) + "\n")

    def cmd_apps(self, args: list[str]) -> None:
        parser = self.parser("apps")
        parser.add_argument("--limit", type=int, default=50)
        parser.add_argument("--cursor", default="")
        options = parser.parse_args(args)
        _, _, client = self.selected()
        result = client.list_apps(options.cursor, options.limit)
        if self.json_output:
            self.write_json({"ok": True, "result": _apps_mapping(result)})
            return
        if result.workspace is not None:
            plan = workspace_plan_label(str(result.workspace.get("plan") or ""))
            quota = result.workspace.get("app_quota")
            if quota:
                usage = (
                    f"{quota.get('used', 0)} of {quota.get('limit', 0)}" " apps used"
                )
                if int(quota.get("used") or 0) > int(quota.get("limit") or 0):
                    usage += (
                        " (over the limit; new apps are blocked until usage"
                        f" falls below {quota.get('limit', 0)})"
                    )
                if plan:
                    self.stdout.write(f"Workspace: {plan}  {usage}\n")
                else:
                    self.stdout.write(f"Workspace: {usage}\n")
            elif plan:
                self.stdout.write(f"Workspace: {plan}\n")
        for app in result.apps:
            self.stdout.write(
                f"{app.app_id}  {app.name:<24} {app.status:<12} source"
                f" {app.source_version}  {app.open_url()}\n"
            )
        if result.next_cursor:
            self.stdout.write(f"next_cursor: {result.next_cursor}\n")

    def cmd_create(self, args: list[str]) -> None:
        parser = self.parser("create")
        parser.add_argument("--name", default="")
        options = parser.parse_args(args)
        if not options.name:
            raise UsageError("create requires --name NAME")
        _, _, client = self.selected()
        request_id, created = deploy.generate_identity(self.now, "create")
        app = _call_with_retry(
            lambda: client.create_app(options.name, request_id, format_time(created))
        )
        if self.json_output:
            self.write_json({"ok": True, "app": app.to_mapping()})
            return
        self.stdout.write(f"Created app {app.app_id} ({app.name})\n")

    def cmd_deploy(self, args: list[str], resume: bool) -> None:
        parser = self.parser("resume" if resume else "deploy")
        parser.add_argument("--app", default="", help="Existing app ID")
        parser.add_argument("--new", default="", help="Create an app with this name")
        parser.add_argument(
            "--base-version", type=int, default=None, help="Expected current source version"
        )
        parser.add_argument("--root", default=".", help="Project directory")
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Summarize the local inventory without uploading",
        )
        parser.add_argument("--wait", action="store_true", help="Wait for the operation")
        parser.add_argument(
            "--timeout", default="30m", help="Positive observation duration"
        )
        parser.add_argument(
            "--list",
            action="store_true",
            help="With --dry-run, also print included paths",
        )
        options = parser.parse_args(_bool_flags(args, {"--wait"}))
        if resume and options.new:
            raise UsageError("resume cannot create an app; use deploy --new")
        if options.base_version is not None and (
            options.base_version < 1
            or not options.app
            or options.new
            or resume
            or options.dry_run
        ):
            raise UsageError(
                "--base-version requires deploy --app and a positive source" " version"
            )
        if not resume and not options.dry_run:
            if not options.app and not options.new:
                raise UsageError("deploy requires --app APP_ID or --new NAME")
            if options.app and options.new:
                raise UsageError("use either --app or --new, not both")
        wait = parse_timeout(options.timeout, "30m")
        client: api.Client | None = None
        context_name = self.context
        context_error: BaseException | None = None
        try:
            _, context, selected = self.selected()
        except (LoginRequired, ValueError, OSError) as error:
            context_error = error
        else:
            client = selected
            context_name = context.name
        if client is None and not options.dry_run:
            assert context_error is not None
            raise context_error
        deployer = deploy.Deployer(
            api_client=client,
            config_dir=self.config_dir,
            context=context_name,
            root=options.root,
            progress=self.stderr,
            now=self.now,
            timeout=wait,
        )
        result = None
        error: BaseException | None = None
        try:
            result = deployer.deploy(
                deploy.Request(
                    app_id=options.app,
                    new_name=options.new,
                    expected_base_version=options.base_version or 0,
                    wait=options.wait,
                    dry_run=options.dry_run,
                    resume=resume,
                    timeout=wait,
                )
            )
        except CliError as exc:
            result = getattr(exc, "result", None)
            error = exc
        except (api.ApiError, TransportError, TimeoutError, ValueError) as exc:
            result = getattr(exc, "result", None)
            error = exc
        if result is not None and result.inventory is not None:
            self.print_inventory(
                result.inventory, options.list, error is None, error
            )
            if context_error is not None:
                self.stderr.write(
                    "Not logged in; only local inventory checks were" " performed.\n"
                )
        if result is not None and (
            result.app is not None
            or result.operation is not None
            or result.check is not None
            or result.version
            or result.app_id
        ):
            self.print_deploy_result(result, error is None, error)
        if error is not None:
            raise error

    def print_inventory(
        self,
        result: inventory.Result,
        list_files: bool,
        ok: bool,
        error: BaseException | None = None,
    ) -> None:
        if self.json_output:
            out: dict[str, Any] = {
                "ok": ok,
                "root": result.root,
                "files": [entry.to_mapping() for entry in result.entries],
                "excluded": [item.to_mapping() for item in result.excluded],
                "total_bytes": result.total_bytes,
                "file_count": len(result.entries),
                "inventory_digest": result.inventory_digest,
                "inventory_complete": bool(result.inventory_digest),
            }
            if error is not None:
                out["error"] = error_mapping(error)
            self.write_json(out)
            return
        if not result.inventory_digest:
            self.stdout.write(f"Source root: {result.root}\nInventory could not be completed.\n")
            return
        self.stdout.write(
            f"Source root: {result.root}\n"
            f"Files: {len(result.entries)}  Bytes: {result.total_bytes} "
            f" Digest: {result.inventory_digest}\n"
        )
        if result.excluded:
            self.stdout.write(f"Excluded {len(result.excluded)} path(s):\n")
            for item in result.excluded:
                self.stdout.write(f"  - {item.path}  ({item.rule})\n")
        if list_files:
            self.stdout.write("Included:\n")
            for entry in result.entries:
                self.stdout.write(f"  + {entry.path}  ({entry.size} bytes)\n")

    def print_deploy_result(
        self,
        result: deploy.Result,
        ok: bool,
        error: BaseException | None = None,
    ) -> None:
        operation = result.operation
        app = result.app
        check = result.check
        if check is None and app is not None:
            check = deploy.release_check(
                app.app_id, app, result.version,
            )
        app_id = (app.app_id if app is not None else "") or result.app_id
        name = app.name if app is not None else ""
        url = app.url if app is not None else ""
        preferred_url = app.preferred_url if app is not None else ""
        if not app_id and operation is not None:
            app_id = operation.app_id
        open_url = preferred_url or url
        if self.json_output:
            out: dict[str, Any] = {
                "ok": bool(ok and not result.wait_timed_out and not result.unverified),
                "app_id": app_id,
                "name": name,
                "url": url,
            }
            for key, value in (
                ("preferred_url", preferred_url),
                ("version", result.version),
                ("accepted_version", result.version),
                ("submission_id", result.submission_id),
            ):
                if value:
                    out[key] = value
            if app is not None:
                out["source_version"] = app.source_version
                for key, value in (
                    ("status", app.status),
                    ("desired", app.desired),
                    ("availability", app.availability),
                    ("active_version", app.active_version),
                ):
                    if value:
                        out[key] = value
                if app.domains:
                    out["domains"] = app.domains
            if check is not None:
                out["check"] = check
                out["serving_version"] = check.get("serving_version")
            if result.wait_timed_out:
                out["wait_timed_out"] = True
            if result.unverified:
                out["unverified"] = True
            if operation is not None:
                out["operation_id"] = operation.id
                out["operation_state"] = operation.state
                if operation.kind:
                    out["operation_kind"] = operation.kind
                if operation.stage:
                    out["operation_stage"] = operation.stage
                if operation.detail:
                    out["operation_detail"] = operation.detail
            if error is not None:
                out["error"] = error_mapping(error)
            self.write_json(out)
            return
        self.stdout.write(f"App: {app_id}")
        if name:
            self.stdout.write(f" ({name})")
        self.stdout.write("\n")
        self.stdout.write(f"Live release: {release_summary(app)}\n")
        if operation is not None:
            line = f"Operation: {operation.id} {operation.state}"
            if operation.kind:
                line += f" ({operation.kind})"
            if operation.stage:
                line += f" stage {operation.stage}"
            if operation.detail:
                line += f": {operation.detail}"
            self.stdout.write(line + "\n")
            if result.wait_timed_out:
                self.stdout.write(
                    "Observation ended at the timeout; operation"
                    f" {operation.id} continues on the server.\n"
                )
        elif result.version > 0:
            self.stdout.write(
                "Operation: none (source accepted without a deployment)\n"
            )
        if result.version > 0:
            self.stdout.write(f"Accepted source: v{result.version}\n")
        if app is not None:
            if result.version == 0:
                self.stdout.write(f"Accepted source: v{app.source_version}\n")
            elif app.source_version != result.version:
                self.stdout.write(f"Current source: v{app.source_version}\n")
            self.stdout.write(
                f"Status: {app.status}  Desired: {app.desired}"
                f"  Public: {'true' if app.public else 'false'}"
                f"  Control revision: {app.control_revision}\n"
            )
            if open_url:
                self.stdout.write(f"URL: {open_url}\n")
            if app.has_custom_address():
                self.stdout.write(f"Native URL: {app.url}\n")
            for domain in app.domains:
                role = "www redirect" if domain.get("redirect") else "primary"
                self.stdout.write(
                    f"Domain: {domain.get('hostname', '')} {role} {domain.get('status', '')}\n"
                )
        if check is not None and check.get("expected_version"):
            expected = check["expected_version"]
            if check["verified"]:
                self.stdout.write(f"Version check: v{expected} verified\n")
            elif check["fresh"]:
                self.stdout.write(f"Version check: v{expected} is not serving\n")
            else:
                self.stdout.write(f"Version check: v{expected} is unverified\n")

    def cmd_status(self, args: list[str]) -> None:
        parser = self.parser("status")
        parser.add_argument("--app", default="")
        parser.add_argument("--expect-version", type=int, default=None)
        parser.add_argument("--root", default=".")
        parser.add_argument("--wait", action="store_true")
        parser.add_argument("--timeout", default="30m")
        options = parser.parse_args(_bool_flags(args, {"--wait"}))
        if not options.app:
            raise UsageError("status requires --app APP_ID")
        if options.expect_version is not None and options.expect_version <= 0:
            raise UsageError("--expect-version must be a positive integer")
        wait = parse_timeout(options.timeout, "30m")
        expected = options.expect_version or 0
        root = os.path.abspath(options.root)
        _, context, client = self.selected()
        client.timeout = min(client.timeout, wait)
        result = deploy.Result(app_id=options.app)
        try:
            result.app = client.get_app(options.app)
        except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as error:
            if expected:
                deploy.mark_unverified(result, options.app, error, expected)
                self._output_status(result, options.wait, error)
            raise
        result.operation = result.app.operation
        error: BaseException | None = None
        read_error: BaseException | None = None
        if options.wait and result.operation is not None:
            deployer = deploy.Deployer(api_client=client, now=self.now, timeout=wait)
            try:
                result.operation = deployer.wait_operation(
                    options.app, result.operation.id, wait,
                    kind=result.operation.kind, source_version=result.operation.source_version,
                )
            except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired, WaitTimeout) as exc:
                error = exc
                result.wait_timed_out = isinstance(exc, (WaitTimeout, TimeoutError))
                result.operation = getattr(exc, "result", None) or result.operation
            try:
                result.app = client.get_app(options.app)
            except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as exc:
                read_error = exc
                deploy.mark_unverified(result, options.app, exc, expected)
            if error is None and read_error is None and result.operation.terminal():
                deploy.clear_observed_state(
                    self.config_dir, context.server, context.name, root, options.app, result.operation,
                )
                if not result.operation.successful():
                    error = deploy.operation_error(result.operation)
        result.check = deploy.release_check(options.app, result.app, expected, error=read_error)
        if error is None:
            error = read_error
        if expected and result.app is not None and not result.check["verified"]:
            if error is None or isinstance(error, OperationFailure):
                error = ServingVersionMismatch(expected, deploy.serving_version(result.app))
        self._output_status(result, options.wait, error)
        if error is not None:
            raise error

    def _output_status(
        self, result: deploy.Result, waited: bool, error: BaseException | None,
    ) -> None:
        if waited or not self.json_output:
            self.print_deploy_result(result, error is None, error)
            return
        out = {
            "ok": error is None,
            "app_id": result.app_id,
            "app": result.app.to_mapping() if result.app is not None else None,
            "check": result.check,
            "serving_version": result.check["serving_version"],
        }
        if error is not None:
            out["error"] = error_mapping(error)
        self.write_json(out)

    def cmd_operations(self, args: list[str]) -> None:
        parser = self.parser("operations")
        parser.add_argument("--app", default="")
        parser.add_argument("--before-operation-id", type=int, default=None)
        parser.add_argument("--limit", type=int, default=50)
        options = parser.parse_args(args)
        if not options.app:
            raise UsageError("operations requires --app APP_ID")
        if (
            options.before_operation_id is not None
            and options.before_operation_id <= 0
        ):
            raise UsageError("--before-operation-id must be a positive integer")
        if not 1 <= options.limit <= 100:
            raise UsageError("--limit must be between 1 and 100")
        _, _, client = self.selected()
        capabilities = client.capabilities()
        if not capabilities.feature("operation_history"):
            raise CliError(
                "this server does not advertise operation history"
                " (features.operation_history); upgrade the server to list"
                " operations",
                code="unsupported",
            )
        page = client.list_operations(
            options.app,
            options.before_operation_id or 0,
            options.limit,
        )
        if self.json_output:
            out: dict[str, Any] = {
                "ok": True,
                "app_id": page.app_id or options.app,
                "operations": [
                    operation_to_mapping(operation)
                    for operation in page.operations
                ],
            }
            if page.next_before_operation_id > 0:
                out["next_before_operation_id"] = (
                    page.next_before_operation_id
                )
            self.write_json(out)
            return
        if not page.operations:
            self.stdout.write(f"No operations for app {options.app}.\n")
        failed = False
        for operation in page.operations:
            line = (
                f"{operation.id}  {operation.kind or 'operation':<10}"
                f" {operation.state:<10}"
            )
            if operation.source_version:
                line += f" source v{operation.source_version}"
            if operation.stage:
                line += f"  stage {operation.stage}"
            if operation.created_at:
                line += f"  {operation.created_at}"
            if operation.detail:
                line += f"  {operation.detail}"
            self.stdout.write(line.rstrip() + "\n")
            if operation.state == "failed":
                failed = True
                self.stdout.write(
                    f"Inspect: easley-cli inspect --app {options.app} --operation {operation.id}\n"
                )
        if failed:
            self.stdout.write(
                "If the failure is transient, easley-cli retry --app"
                f" {options.app} queues the current accepted source; for"
                " invalid source, fix the project and run easley-cli deploy"
                " again.\n"
            )
        if page.next_before_operation_id > 0:
            self.stdout.write(
                "next_before_operation_id:"
                f" {page.next_before_operation_id}\n"
            )

    def cmd_inspect(self, args: list[str]) -> None:
        parser = self.parser("inspect")
        parser.add_argument("--submission", default="")
        parser.add_argument("--operation", type=int, default=0)
        parser.add_argument("--app", default="")
        parser.add_argument("--wait", action="store_true")
        parser.add_argument("--timeout", default="30m")
        options = parser.parse_args(_bool_flags(args, {"--wait"}))
        wait = parse_timeout(options.timeout, "30m")
        if bool(options.submission) == (options.operation != 0):
            raise UsageError(
                "inspect requires exactly one of --submission or --operation"
            )
        _, _, client = self.selected()
        if options.submission:
            inspection = client.inspect_submission(options.submission)
            if self.json_output:
                self.write_json(
                    {
                        "ok": True,
                        "inspection": {
                            "submission_id": inspection.submission_id,
                            "app_id": inspection.app_id,
                            "mode": inspection.mode,
                            "state": inspection.state,
                            "submission_revision": (inspection.submission_revision),
                            "base_version": inspection.base_version,
                            "files": inspection.files,
                            "uploads": inspection.uploads,
                            "receipt": inspection.receipt,
                            "next_cursor": inspection.next_cursor,
                            "complete": inspection.complete,
                            "items_total": inspection.items_total,
                        },
                    }
                )
                return
            self.stdout.write(
                f"Submission: {inspection.submission_id}  app:"
                f" {inspection.app_id}  state: {inspection.state} "
                f" revision: {inspection.submission_revision}  base:"
                f" {inspection.base_version}\n"
            )
            self.stdout.write(
                f"Files: {len(inspection.files)}  uploads:"
                f" {len(inspection.uploads)}  complete:"
                f" {'true' if inspection.complete else 'false'}  items:"
                f" {inspection.items_total}\n"
            )
            if inspection.receipt is not None:
                self.stdout.write(
                    f"Receipt: {inspection.receipt.get('method', '')}"
                    f" success={str(bool(inspection.receipt.get('success'))).lower()}"
                    f" version={inspection.receipt.get('version', 0)}\n"
                )
            if inspection.next_cursor:
                self.stdout.write(f"next_cursor: {inspection.next_cursor}\n")
            return
        if not options.app or options.operation < 1:
            raise UsageError("inspect requires --app APP_ID and a positive --operation ID")
        operation = client.get_operation(options.app, options.operation, timeout=wait)
        error: BaseException | None = None
        if options.wait and not operation.terminal():
            deployer = deploy.Deployer(api_client=client, now=self.now, timeout=wait)
            try:
                operation = deployer.wait_operation(
                    options.app, options.operation, wait,
                    kind=operation.kind, source_version=operation.source_version,
                )
            except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired, WaitTimeout) as exc:
                operation = getattr(exc, "result", None) or operation
                error = exc
        if options.wait and error is None and not operation.successful():
            error = deploy.operation_error(operation)
        app = None
        check = None
        if operation.terminal() and operation.kind != "delete":
            read_error = None
            try:
                app = client.get_app(options.app)
            except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as exc:
                read_error = exc
                if options.wait and error is None:
                    error = exc
            check = deploy.release_check(options.app, app, operation.source_version, error=read_error)
            if (
                options.wait and error is None
                and operation.kind in {"deploy", "start", "retry"}
                and operation.source_version > 0 and not check["verified"]
            ):
                error = ServingVersionMismatch(operation.source_version, deploy.serving_version(app))
        if self.json_output:
            out: dict[str, Any] = {
                "ok": error is None,
                "operation": operation_to_mapping(operation),
            }
            if app is not None:
                out["app"] = app.to_mapping()
            if check is not None:
                out["check"] = check
            if error is not None:
                out["error"] = error_mapping(error)
            self.write_json(out)
        else:
            line = (
                f"Operation: {operation.id}  app: {operation.app_id} "
                f" kind: {operation.kind}  state: {operation.state}"
            )
            if operation.stage:
                line += f"  stage: {operation.stage}"
            if operation.detail:
                line += f"  detail: {operation.detail}"
            self.stdout.write(line + "\n")
            if check is not None:
                self.stdout.write(f"Current serving: {release_summary(app)}\n")
            if app is not None:
                self.stdout.write(f"Current source: v{app.source_version}\n")
            if isinstance(error, WaitTimeout):
                self.stdout.write(
                    "Observation ended at the timeout; operation"
                    f" {operation.id} continues on the server.\n"
                )
        if error is not None:
            raise error

    def cmd_request(self, args: list[str]) -> None:
        parser = self.parser("request")
        parser.add_argument("--app", default="")
        parser.add_argument("--path", default="")
        parser.add_argument("--method", default="GET")
        parser.add_argument("--header", action="append", default=[])
        parser.add_argument("--body", default="")
        parser.add_argument("--body-file", default="")
        parser.add_argument("--encoding", default="")
        parser.add_argument("--content-type", default="")
        parser.add_argument("--timeout", default="60s")
        options = parser.parse_args(args)
        if not options.app:
            raise UsageError("request requires --app APP_ID")
        wire_path = app_relative_path(options.path)
        method = options.method.strip().upper()
        if method not in _REQUEST_METHODS:
            raise UsageError(
                "--method must be one of GET, HEAD, POST, PUT, PATCH, DELETE"
                " or OPTIONS"
            )
        headers = parse_request_headers(options.header)
        wire_body, wire_encoding = request_body(
            options.body, options.body_file, options.encoding
        )
        if options.content_type:
            if "\r" in options.content_type or "\n" in options.content_type:
                raise UsageError("--content-type contains an invalid character")
            headers["Content-Type"] = options.content_type
        wait = parse_timeout(options.timeout, "60s")
        _, _, client = self.selected()
        client.timeout = wait
        response = client.request_app(
            options.app,
            method,
            wire_path,
            headers or None,
            wire_body,
            wire_encoding,
        )
        if self.json_output:
            self.write_json(
                {
                    "ok": True,
                    "app_id": options.app,
                    "response": _app_response_mapping(response),
                }
            )
            return
        self.stdout.write(
            f"Status: {response.status}  duration: {response.duration_ms}ms"
            f"  checked: {response.checked_at}\n"
        )
        self.stdout.write(
            f"Truncated: {str(response.truncated).lower()}  timed out:"
            f" {str(response.timed_out).lower()}  encoding:"
            f" {response.encoding}\n"
        )
        evidence = response.evidence
        self.stdout.write(
            f"Evidence: app {evidence.get('app', '')}  source"
            f" {evidence.get('source_version', 0)}  active"
            f" {evidence.get('active_version_before', 0)} ->"
            f" {evidence.get('active_version_after', 0)}  status"
            f" {evidence.get('status_before', '')!r} ->"
            f" {evidence.get('status_after', '')!r}  runtime"
            f" {evidence.get('runtime_outcome_before', '')!r} ->"
            f" {evidence.get('runtime_outcome_after', '')!r}\n"
        )
        if evidence.get("read_failed") or evidence.get("note"):
            self.stdout.write(
                "Evidence note:"
                f" read_failed={str(bool(evidence.get('read_failed'))).lower()}"
                f" {evidence.get('note', '')}\n"
            )
        for name in sorted(response.headers):
            self.stdout.write(f"{name}: {response.headers[name]}\n")
        if response.encoding == "base64":
            self.stdout.write(f"\nBody (base64):\n{response.body}\n")
        else:
            self.stdout.write(f"\n{response.body}\n")

    def cmd_action(self, args: list[str], action: str) -> None:
        parser = self.parser(action)
        parser.add_argument("--app", default="")
        parser.add_argument("--wait", action="store_true")
        parser.add_argument("--timeout", default="30m")
        parser.add_argument("--yes", action="store_true")
        parser.add_argument("--expected-revision", type=int)
        options = parser.parse_args(_bool_flags(args, {"--wait", "--yes"}))
        if not options.app:
            raise UsageError(f"{action} requires --app APP_ID")
        if action == "delete" and not options.yes:
            raise UsageError(
                "delete requires explicit --yes (and the current control" " revision)"
            )
        if options.expected_revision is not None and options.expected_revision < 0:
            raise UsageError("--expected-revision must be nonnegative")
        wait = parse_timeout(options.timeout, "30m")
        _, context, client = self.selected()
        deployer = deploy.Deployer(
            api_client=client,
            config_dir=self.config_dir,
            context=context.name,
            progress=self.stderr,
            now=self.now,
            timeout=wait,
        )
        result = None
        error: BaseException | None = None
        try:
            result = deployer.action(
                deploy.ActionRequest(
                    app_id=options.app,
                    action=action,
                    expected_revision=options.expected_revision,
                    wait=options.wait,
                    timeout=wait,
                    yes=options.yes,
                )
            )
        except CliError as exc:
            result = getattr(exc, "result", None)
            error = exc
        except (api.ApiError, TransportError, TimeoutError, ValueError) as exc:
            result = getattr(exc, "result", None)
            error = exc
        if result is not None:
            out: dict[str, Any] = {
                "ok": error is None and not result.wait_timed_out,
                "app_id": options.app,
                "action": action,
            }
            if result.operation is not None:
                out["operation_id"] = result.operation.id
                out["operation_state"] = result.operation.state
            if result.wait_timed_out:
                out["wait_timed_out"] = True
            if result.unverified:
                out["unverified"] = True
            if result.check is not None:
                out["check"] = result.check
                out["serving_version"] = result.check.get("serving_version")
            if error is not None:
                out["error"] = error_mapping(error)
            if self.json_output:
                self.write_json(out)
            elif action == "delete":
                if result.wait_timed_out:
                    self.stdout.write(
                        "Delete accepted; operation"
                        f" {out.get('operation_id', 0)} continues on the"
                        " server\n"
                    )
                elif result.operation is not None and result.operation.successful():
                    self.stdout.write(f"Deleted app {options.app}\n")
                elif result.operation is not None:
                    self.stdout.write(
                        f"Delete operation {result.operation.id}"
                        f" {result.operation.state}\n"
                    )
                else:
                    self.stdout.write(f"Delete accepted for app {options.app}\n")
            elif result.operation is not None:
                self.stdout.write(
                    f"{action}: operation"
                    f" {result.operation.id} {result.operation.state}\n"
                )
            else:
                self.stdout.write(f"{action} accepted for app {options.app}\n")
            if result.unverified and not result.wait_timed_out:
                if not self.json_output:
                    self.stdout.write("Live release: unverified\n")
        if error is not None:
            raise error

    def cmd_cancel(self, args: list[str]) -> None:
        parser = self.parser("cancel")
        parser.add_argument("--submission", default="")
        parser.add_argument("--yes", action="store_true")
        options = parser.parse_args(_bool_flags(args, {"--yes"}))
        if not options.submission:
            raise UsageError("cancel requires --submission SUBMISSION_ID")
        if not options.yes:
            raise UsageError("cancel requires --yes")
        _, context, client = self.selected()
        deployer = deploy.Deployer(
            api_client=client,
            config_dir=self.config_dir,
            context=context.name,
            now=self.now,
        )
        cancelled = deployer.cancel_submission(options.submission, options.yes)
        if self.json_output:
            self.write_json(
                {
                    "ok": True,
                    "result": {
                        "submission_id": cancelled.submission_id,
                        "state": cancelled.state,
                        "submission_revision": (cancelled.submission_revision),
                        "replayed": cancelled.replayed,
                    },
                }
            )
            return
        self.stdout.write(
            f"Cancelled submission {cancelled.submission_id} (state"
            f" {cancelled.state}); the app and published revisions are"
            " unchanged\n"
        )

    def cmd_visibility(self, args: list[str]) -> None:
        parser = self.parser("visibility")
        parser.add_argument("--app", default="")
        parser.add_argument("--public", action="store_true")
        parser.add_argument("--private", action="store_true")
        options = parser.parse_args(_bool_flags(args, {"--public", "--private"}))
        if not options.app or options.public == options.private:
            raise UsageError(
                "visibility requires --app APP_ID and exactly one of"
                " --public or --private"
            )
        _, _, client = self.selected()
        deployer = deploy.Deployer(api_client=client, now=self.now)
        app = deployer.visibility(options.app, options.public)
        if self.json_output:
            self.write_json({"ok": True, "app": app.to_mapping()})
            return
        visibility = "public" if app.public else "private"
        self.stdout.write(f"App {app.app_id} is now {visibility}\n")

    def cmd_history(self, args: list[str]) -> None:
        parser = self.parser("history")
        parser.add_argument("app_id", nargs="?")
        parser.add_argument("--before-version", type=int, default=0)
        parser.add_argument("--limit", type=int, default=50)
        options = parser.parse_args(args)
        if not options.app_id or options.app_id.startswith("-"):
            raise UsageError(
                "usage: easley-cli history APP_ID [--before-version N]" " [--limit N]"
            )
        app_id = options.app_id
        if options.before_version < 0:
            raise UsageError("--before-version must be zero or a positive revision")
        if not 1 <= options.limit <= 100:
            raise UsageError("--limit must be between 1 and 100")
        _, _, client = self.selected()
        page = client.history(app_id, options.before_version, options.limit)
        if self.json_output:
            self.write_json(
                {
                    "ok": True,
                    "app_id": app_id,
                    "result": {
                        "revisions": page.revisions,
                        "next_before_version": page.next_before_version,
                    },
                }
            )
            return
        if not page.revisions:
            self.stdout.write("No accepted source revisions.\n")
        for revision in page.revisions:
            labels = []
            if revision.get("is_current"):
                labels.append("current source")
            if revision.get("is_active"):
                labels.append("live")
            if not labels:
                labels.append("historical")
            line = (
                f"{revision.get('version', 0)}  {', '.join(labels)} "
                f" {revision.get('author_email', '')}"
                f" {revision.get('created_at', '')}"
            )
            if int(revision.get("restored_from_version") or 0) > 0:
                line += "  restored from" f" {revision.get('restored_from_version')}"
            self.stdout.write(line + "\n")
            summary = revision.get("summary") or ""
            commit = revision.get("commit") or ""
            if summary or commit:
                if commit:
                    self.stdout.write(f"    {summary}  commit {commit}\n")
                else:
                    self.stdout.write(f"    {summary}\n")
        if page.next_before_version > 0:
            self.stdout.write(f"next_before_version: {page.next_before_version}\n")

    def cmd_team_editing(self, args: list[str]) -> None:
        parser = self.parser("team-editing")
        parser.add_argument("app_id", nargs="?")
        parser.add_argument("--enabled", default="")
        options = parser.parse_args(args)
        if not options.app_id or options.app_id.startswith("-"):
            raise UsageError(
                "usage: easley-cli team-editing APP_ID" " --enabled=true|false"
            )
        app_id = options.app_id
        if not options.enabled:
            raise UsageError("team-editing requires --enabled=true or --enabled=false")
        value = options.enabled.strip().lower()
        if value not in {"true", "false"}:
            raise UsageError("--enabled must be true or false")
        enabled = value == "true"
        _, _, client = self.selected()
        app = client.get_app(app_id)
        updated = client.set_team_editing(app_id, app.control_revision, enabled)
        if self.json_output:
            self.write_json({"ok": True, "app": updated.to_mapping()})
            return
        if updated.team_editing:
            self.stdout.write(
                f"Team editing enabled for app {updated.app_id}\n"
                "Current workspace members can read this app's source,"
                " submit updates and restore versions. Source access can"
                " expose the app's data and runtime credentials.\n"
            )
        else:
            self.stdout.write(
                f"Team editing disabled for app {updated.app_id}\n"
                "Workspace members who are not the creator can no longer"
                " read or change this app's source.\n"
            )

    def cmd_restore(self, args: list[str]) -> None:
        parser = self.parser("restore")
        parser.add_argument("app_id", nargs="?")
        parser.add_argument("--version", type=int, default=0)
        options = parser.parse_args(args)
        if not options.app_id or options.app_id.startswith("-"):
            raise UsageError("usage: easley-cli restore APP_ID --version N")
        app_id = options.app_id
        if options.version <= 0:
            raise UsageError(
                "restore requires --version with a positive source revision"
            )
        _, context, client = self.selected()
        deployer = deploy.Deployer(
            api_client=client,
            config_dir=self.config_dir,
            context=context.name,
            progress=self.stderr,
            now=self.now,
        )
        outcome = None
        error: BaseException | None = None
        try:
            outcome = deployer.restore(deploy.RestoreRequest(app_id, options.version))
        except CliError as exc:
            outcome = getattr(exc, "restore", None)
            error = exc
        except (api.ApiError, TransportError, TimeoutError, ValueError) as exc:
            outcome = getattr(exc, "restore", None)
            error = exc
        if outcome is not None:
            self.print_restore_result(outcome, error is None, error)
        if error is not None:
            raise error

    def print_restore_result(
        self,
        outcome: deploy.RestoreOutcome,
        ok: bool,
        error: BaseException | None = None,
    ) -> None:
        app = outcome.app
        app_id = app.app_id if app is not None else outcome.app_id
        operation = outcome.operation
        check = outcome.check
        if self.json_output:
            out: dict[str, Any] = {
                "ok": ok and not outcome.unverified,
                "app_id": app_id,
                "restored_from_version": outcome.restored_from_version,
            }
            if outcome.version:
                out["version"] = outcome.version
                out["accepted_version"] = outcome.version
            if outcome.submission_id:
                out["submission_id"] = outcome.submission_id
            out["deployment_requested"] = outcome.deployment_requested
            out["source_version"] = app.source_version if app is not None else 0
            out["active_version"] = app.active_version if app is not None else 0
            if app is not None:
                if app.status:
                    out["status"] = app.status
                if app.availability:
                    out["availability"] = app.availability
                if app.name:
                    out["name"] = app.name
                if app.url:
                    out["url"] = app.url
                if app.preferred_url:
                    out["preferred_url"] = app.preferred_url
            if check is not None:
                out["check"] = check
                out["serving_version"] = check.get("serving_version")
            if outcome.unverified:
                out["unverified"] = True
            if operation is not None:
                out["operation_id"] = operation.id
                out["operation_state"] = operation.state
                if operation.kind:
                    out["operation_kind"] = operation.kind
                if operation.stage:
                    out["operation_stage"] = operation.stage
                if operation.detail:
                    out["operation_detail"] = operation.detail
            if error is not None:
                out["error"] = error_mapping(error)
            self.write_json(out)
            return
        self.stdout.write(
            f"Restored source version {outcome.restored_from_version} into"
            f" new source version {outcome.version}\n"
        )
        self.stdout.write(f"App: {app_id}\nLive release: {release_summary(app)}\n")
        if app is not None and app.open_url():
            self.stdout.write(f"URL: {app.open_url()}\n")
        if outcome.deployment_requested:
            if operation is not None:
                line = f"Deployment: operation {operation.id}" f" {operation.state}"
                if operation.kind:
                    line += f" ({operation.kind})"
                if operation.stage:
                    line += f" stage {operation.stage}"
                if operation.detail:
                    line += f": {operation.detail}"
                self.stdout.write(line + "\n")
                if not operation.terminal():
                    self.stdout.write(
                        "Source acceptance is not proof the restored version"
                        " is live; observe the operation before relying on"
                        " it.\n"
                    )
            else:
                self.stdout.write(
                    "Deployment requested, but the server did not return an"
                    " operation reference; check status before relying on"
                    " the restored version.\n"
                )
        else:
            self.stdout.write(
                "Deployment: not requested. The app was not started; a"
                " stopped app stays stopped.\n"
            )
        self.stdout.write(
            "Restore copies source only: app data, access settings and"
            " external effects such as sent email are unchanged.\n"
        )


def release_summary(app: deploy.App | None) -> str:
    if app is None:
        return "unverified (app status could not be read)"
    version = deploy.serving_version(app)
    release = f"v{version}" if version else "none verified"
    return f"{release} ({app.availability or 'unknown'})"


def redact_message(message: str) -> str:
    """Remove credential-shaped values and control characters from an error."""
    text = _URL_CREDENTIALS_RE.sub(r"\1[redacted]@", str(message))
    text = _AUTH_VALUE_RE.sub(r"\1\2[redacted]", text)
    text = _SECRET_ASSIGN_RE.sub(
        r"\1[redacted]", text
    )
    text = _SECRET_TOKEN_RE.sub("[redacted]", text)
    text = _PROVIDER_TERM_RE.sub("[hosting detail]", text)
    text = "".join(
        char
        for char in text
        if char in "\n\t" or (0x20 <= ord(char) != 0x7F)
    )
    if len(text) > 2000:
        text = text[:2000] + "..."
    return text


def error_mapping(error: BaseException) -> dict[str, str]:
    body = {"code": error_code(error), "message": redact_message(str(error))}
    if isinstance(error, api.ApiError) and error.request_id:
        body["request_id"] = error.request_id
    return body


def workspace_label(name: str, domain: str) -> str:
    name = (name or "").strip()
    if name:
        return name
    return (domain or "").strip()


def workspace_plan_label(plan: str) -> str:
    value = (plan or "").strip()
    if not value:
        return ""
    if value.lower() == "free":
        return "Free plan"
    return value + " plan"


def error_code(error: BaseException) -> str:
    if isinstance(error, UsageError):
        return "usage"
    if isinstance(error, InventoryError):
        return error.kind
    if isinstance(error, ValidationFailure):
        return "validation_failed"
    if isinstance(error, LoginRequired):
        return "login_required"
    if isinstance(error, LoginTimeout):
        return "login_timeout"
    if isinstance(error, WaitTimeout):
        return "wait_timeout"
    if isinstance(error, TimeoutError):
        return "wait_timeout"
    if isinstance(error, TransportError):
        return "transport_error"
    if isinstance(error, SourceChanged):
        return "source_changed"
    if isinstance(error, ServingVersionMismatch):
        return "serving_version_mismatch"
    if isinstance(error, api.ApiError):
        return error.code
    if isinstance(error, CliError):
        return error.code
    return "cli_error"


def exit_code(error: BaseException) -> int:
    if isinstance(error, UsageError):
        return EXIT_USAGE
    if isinstance(error, InventoryError):
        return EXIT_LIMIT if error.kind == inventory.KIND_LIMIT else EXIT_VALIDATION
    if isinstance(error, ValidationFailure):
        return EXIT_VALIDATION
    if isinstance(error, LoginRequired):
        return EXIT_AUTH
    if isinstance(error, SourceChanged):
        return EXIT_CONFLICT
    if isinstance(error, (LoginTimeout, WaitTimeout, TimeoutError)):
        return EXIT_TIMEOUT
    if isinstance(error, ServingVersionMismatch):
        return EXIT_CONFLICT
    if isinstance(error, OperationFailure):
        return EXIT_FAILURE
    if isinstance(error, api.ApiError):
        if error.code == api.WORKSPACE_APP_LIMIT_REACHED:
            return EXIT_LIMIT
        if error.code == "validation_failed":
            return EXIT_VALIDATION
        return {
            400: EXIT_USAGE,
            401: EXIT_AUTH,
            403: EXIT_AUTH,
            404: EXIT_NOT_FOUND,
            409: EXIT_CONFLICT,
            410: EXIT_CONFLICT,
            413: EXIT_LIMIT,
        }.get(error.status, EXIT_FAILURE)
    return EXIT_FAILURE


def _call_with_retry(function: Callable[[], Any]) -> Any:
    last: BaseException | None = None
    backoff = 0.25
    for _ in range(4):
        try:
            return function()
        except Exception as error:  # noqa: BLE001 - retry classification
            last = error
            if api.error_code(error) == api.WORKSPACE_APP_LIMIT_REACHED:
                raise
            if api.http_status(error) != 0 and not api.retryable(error):
                raise
            if isinstance(error, LoginRequired):
                raise
        time.sleep(backoff)
        backoff *= 2
    assert last is not None
    raise last


def _capabilities_mapping(capabilities: Capabilities) -> dict:
    out: dict[str, Any] = {
        "api_version": capabilities.api_version,
        "audience": capabilities.audience,
        "scopes": capabilities.scopes,
        "source": capabilities.source,
        "oauth": capabilities.oauth,
        "limits": capabilities.limits,
    }
    if capabilities.features:
        out["features"] = capabilities.features
    return out


def _apps_mapping(result: AppsResponse) -> dict:
    out: dict[str, Any] = {
        "apps": [app.to_mapping() for app in result.apps],
    }
    if result.next_cursor:
        out["next_cursor"] = result.next_cursor
    if result.workspace is not None:
        out["workspace"] = result.workspace
    return out


def _app_response_mapping(response: AppResponse) -> dict:
    out: dict[str, Any] = {
        "status": response.status,
        "headers": response.headers,
        "body": response.body,
        "encoding": response.encoding,
        "truncated": response.truncated,
        "timed_out": response.timed_out,
        "duration_ms": response.duration_ms,
        "checked_at": response.checked_at,
        "evidence": response.evidence,
    }
    return out


def read_handoff_code(stream: TextIO) -> str:
    """Read one bounded handoff code token from stdin without echoing it."""
    try:
        data = stream.read(MAX_HANDOFF_CODE + 1)
    except (OSError, UnicodeDecodeError) as exc:
        raise CliError("could not read the handoff code from stdin") from exc
    if len(data) > MAX_HANDOFF_CODE:
        raise UsageError(
            f"the handoff code from stdin exceeds {MAX_HANDOFF_CODE} characters"
        )
    code = data.strip()
    if not code:
        raise UsageError("--handoff-stdin requires a handoff code on stdin")
    if any(
        char.isspace() or ord(char) < 0x21 or ord(char) == 0x7F
        for char in code
    ):
        raise UsageError("the handoff code from stdin must be a single token")
    return code


def _same_url(left: str, right: str) -> bool:
    return (left or "").strip().rstrip("/") == (right or "").strip().rstrip("/")


def parse_request_headers(values: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in values:
        name, separator, value = raw.partition(":")
        name = name.strip()
        value = value.strip()
        if not separator or not name:
            raise UsageError(f'header {raw!r} must use "Name: value"')
        if any(char in name for char in " \t\r\n") or any(
            char in value for char in "\r\n"
        ):
            raise UsageError(f"header {name!r} contains an invalid character")
        canonical = "-".join(
            part[:1].upper() + part[1:].lower() for part in name.split("-")
        )
        if canonical.lower() in _FORBIDDEN_HEADERS:
            raise UsageError(f'header "{canonical}" is managed by the API client')
        headers[canonical] = value
    return headers


def app_relative_path(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise UsageError("request requires --path PATH")
    if not raw.startswith("/"):
        raw = "/" + raw
    if raw.startswith("//") or "://" in raw or "\\" in raw or "#" in raw:
        raise UsageError(
            "--path must be app-relative without a scheme, host or fragment"
        )
    for char in raw:
        if ord(char) <= 0x20 or ord(char) == 0x7F:
            raise UsageError("--path must not contain spaces or control characters")
    path_part = raw.split("?", 1)[0]
    if "%" in path_part:
        raise UsageError(
            "--path must not percent-encode the path; query encoding is" " allowed"
        )
    trimmed = path_part.lstrip("/")
    if trimmed.endswith("/"):
        trimmed = trimmed[:-1]
    if trimmed:
        for segment in trimmed.split("/"):
            if segment in {"", ".", ".."}:
                raise UsageError("--path must not contain empty, '.' or '..' segments")
    return raw


def request_body(body: str, body_file: str, encoding: str) -> tuple[str, str]:
    if body and body_file:
        raise UsageError("use either --body or --body-file, not both")
    value = (encoding or "").strip().lower()
    if value not in {"", "utf8", "base64"}:
        raise UsageError("--encoding must be utf8 or base64")
    if body_file:
        try:
            info = os.stat(body_file)
        except OSError as exc:
            raise CliError(f"read request body: {exc}") from exc
        if info.st_size > MAX_REQUEST_BODY:
            raise UsageError("the request body exceeds the 1 MiB limit")
        data = Path(body_file).read_bytes()
        if len(data) > MAX_REQUEST_BODY:
            raise UsageError("the request body exceeds the 1 MiB limit")
        if value == "":
            try:
                return data.decode("utf-8"), "utf8"
            except UnicodeDecodeError:
                return base64.b64encode(data).decode("ascii"), "base64"
        if value == "utf8":
            try:
                return data.decode("utf-8"), "utf8"
            except UnicodeDecodeError as exc:
                raise UsageError(
                    "--body-file is not valid UTF-8; use --encoding base64"
                ) from exc
        return base64.b64encode(data).decode("ascii"), "base64"
    if len(body.encode("utf-8")) > MAX_REQUEST_BODY:
        raise UsageError("the request body exceeds the 1 MiB limit")
    if value == "base64":
        return (
            base64.b64encode(body.encode("utf-8")).decode("ascii"),
            "base64",
        )
    return body, "utf8"


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    config_dir: Path | None = None,
    transport: Transport | None = None,
    now: Callable[[], datetime] = utcnow,
) -> int:
    """Run one CLI invocation and return its stable exit code."""
    app = App(
        stdout=stdout or sys.stdout,
        stderr=stderr or sys.stderr,
        stdin=stdin or sys.stdin,
        config_dir=config_dir or default_dir(),
        now=now,
        transport=transport or UrllibTransport(),
    )
    return app.run(sys.argv[1:] if argv is None else argv)
