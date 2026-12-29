"""Command-line entry point for the Python installation."""

import argparse
import json
import re
import shutil
import signal
import sys
from contextlib import contextmanager
from getpass import getpass
from pathlib import Path
from threading import Event, Timer, current_thread, main_thread

import httpx
import uvicorn
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from .config import Config, ConfigError, load_config
from .identity.admin import (
    _RESERVED_HOSTS,
    _valid_host_label,
    bootstrap_admin_with_host,
    configured_admin_emails,
    set_admin_password,
)
from .identity.passwords import hash_password
from .identity.signup import IdentityError, MemberLimitReached, normalize_email
from .logging_config import configure_logging
from .maintenance import capacity_alerts, diagnostics, installation_lock
from .maintenance.backup import BackupError, backup, restore
from .maintenance.installation_lock import InstallationLockError
from .maintenance.network import NetworkMaintenanceError, reconcile_network
from .maintenance.signup_alerts import (
    DEFAULT_STATE_DIR,
    TELEGRAM_TIMEOUT_SECONDS,
    SignupAlertError,
    check_signup_alerts,
    parse_telegram_credentials,
    require_https_base_url,
    telegram_sender,
)
from .maintenance.workspaces import (
    AdminNotFound,
    InvalidWorkspaceLimits,
    adjust_workspace_limits,
)
from .runtime.commands import ProcessRunner
from .runtime.network import NetworkPolicy, NetworkPolicyError, NetworkPolicyMode
from .server import create_app
from .source.package import PackError, pack
from .store.database import Database
from .store.models import App, Workspace
from .store.readonly import InvalidStore, open_readonly


def _apps(database: Path, host: str) -> None:
    columns = (
        App.id,
        Workspace.host,
        App.name,
        App.current_version,
        App.active_version,
        App.desired,
        App.state,
        App.runtime_outcome,
    )
    query = (
        select(*columns)
        .join(Workspace, App.workspace_id == Workspace.id)
        .where(App.deleted_at.is_(None))
        .order_by(App.workspace_id, App.name)
    )
    if host:
        query = query.where(Workspace.host == host)
    lines = [("APP ID", "WORKSPACE", "NAME", "SOURCE", "ACTIVE", "DESIRED", "STATE", "OUTCOME")]
    with open_readonly(database) as session:
        lines.extend(tuple(str(value) for value in row) for row in session.execute(query))
    widths = tuple(max(map(len, column)) for column in zip(*lines, strict=True))
    for line in lines:
        print("  ".join(value.ljust(width) for value, width in zip(line, widths)).rstrip())


def _pack(directory: Path, destination: Path | None) -> None:
    package = pack(directory)
    runtime = package.manifest.runtime
    if runtime.port:
        print(f"port: {runtime.port}")
    if runtime.health_path:
        print(f"health-path: {runtime.health_path}")
    print(f"files: {len(package.files)}")
    print(f"bytes: {package.total_bytes}")
    print(f"digest: {package.digest}")
    if destination is not None:
        with destination.open("wb") as archive:
            package.write_tar_gz(directory, archive)
        print(f"wrote: {destination}")


def _set_operator_password(config: Config, email_value: str, host: str) -> None:
    configured_admin_emails(config.admin_emails)
    email = normalize_email(email_value)
    if not config.is_admin(email):
        raise ConfigError(f"{email} is not listed in ADMIN_EMAILS")
    if host and (not _valid_host_label(host) or host in _RESERVED_HOSTS):
        raise ConfigError("--host must be an unreserved lowercase DNS label")
    if not sys.stdin.isatty():
        raise ConfigError("admin set-password requires a terminal")
    password = getpass("Password: ")
    if password != getpass("Confirm password: "):
        raise ConfigError("The passwords do not match")
    encoded = hash_password(password)
    database = Database(Path(config.db_path), initialize=True)
    try:
        try:
            bootstrap_admin_with_host(database, email, host, member_limit=config.workspace_member_limit)
        except MemberLimitReached as exc:
            raise ConfigError(
                f"workspace member limit reached ({exc.limit}); raise "
                "WORKSPACE_MEMBER_LIMIT or set a larger member limit override "
                "for the operator workspace before provisioning this address"
            ) from exc
        set_admin_password(database, email, encoded)
    finally:
        database.close()
    print(f"Operator password set for {email}.")
    print(f"Sign in at {config.base_url}/admin/login with that email and the new password.")
    print("All existing browser sessions for that account were signed out.")


def _limit_override(raw: str) -> int:
    if raw == "default":
        return 0
    if re.fullmatch(r"\+?[0-9]{1,19}", raw) and 0 < int(raw) <= (1 << 63) - 1:
        return int(raw)
    raise argparse.ArgumentTypeError("must be a positive whole number or default")


def _workspace_limits(config: Config, workspace_id: int, apps: int | None, members: int | None) -> None:
    if workspace_id < 1 or workspace_id >= 1 << 63 or (apps is None and members is None):
        raise ConfigError("admin workspace-limits: supply --workspace-id and at least one of --apps or --members")
    database = Database(Path(config.db_path))
    try:
        apps, members = adjust_workspace_limits(
            database, workspace_id, app_limit=apps, member_limit=members,
        )
    finally:
        database.close()
    print(f"Workspace {workspace_id} limits saved. "
          f"Apps: {apps or config.workspace_app_limit}; "
          f"members: {members or config.workspace_member_limit}.")


def _signup_alerts(config: Config, credentials_path: Path, state_dir: Path, test: bool) -> None:
    credentials = parse_telegram_credentials(credentials_path)
    base_url = require_https_base_url(config.base_url)
    with httpx.Client(timeout=TELEGRAM_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False) as client:
        if test:
            credentials.send_test(client, base_url)
            return
        cancel = Event()
        deadline = Timer(20, cancel.set)
        deadline.daemon = True
        deadline.start()
        try:
            check_signup_alerts(
                config.db_path, state_dir,
                telegram_sender(credentials, base_url, client=client),
                timeout=20, cancel=cancel,
            )
        finally:
            deadline.cancel()


def _capacity_alerts(config: Config, args: argparse.Namespace) -> None:
    if args.check:
        available, notices = capacity_alerts.measure(args.filesystem, Path(config.data_dir))
        print(f"Disk space available: {available / capacity_alerts.GIB:.1f} GiB")
        for _, message in notices.values():
            print(message)
        return
    if args.credentials is None:
        raise ConfigError("capacity-alerts: supply -credentials or run with -check")
    credentials = parse_telegram_credentials(args.credentials)
    admin_url = require_https_base_url(config.base_url) + "/admin"
    with httpx.Client(timeout=TELEGRAM_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False) as client:
        if args.test:
            credentials.send(client, "Easley capacity alerts: test message.", admin_url)
            return
        _, notices = capacity_alerts.measure(args.filesystem, Path(config.data_dir))
        capacity_alerts.deliver(
            args.state_dir, notices, lambda message: credentials.send(client, message, admin_url)
        )


def _reset_paths(config: Config) -> tuple[Path, list[Path]]:
    try:
        database_path = installation_lock.offline_path(
            config.db_path, "database path", directory=False
        )
    except InstallationLockError as exc:
        raise ConfigError(f"reset: {exc}") from exc
    checked_roots: list[Path] = []
    for value in (config.sources_dir, config.data_dir, config.submissions_dir):
        try:
            path = installation_lock.offline_path(value, "storage path", directory=True)
        except InstallationLockError as exc:
            raise ConfigError(f"reset: unsafe storage path: {exc}") from exc
        if installation_lock.overlaps(database_path, path):
            raise ConfigError(
                f"reset: refusing unsafe storage path {path}: database path "
                f"overlaps storage path"
            )
        for previous in checked_roots:
            if installation_lock.overlaps(previous, path):
                raise ConfigError(
                    f"reset: storage paths overlap: {previous} and {path}"
                )
        checked_roots.append(path)
    return database_path, checked_roots


def _reset(config: Config, *, confirmed: bool = False) -> None:
    if not confirmed:
        raise ConfigError("reset: refusing to run without -yes")
    if not config.is_dev:
        raise ConfigError("reset: only allowed in development (EASLEY_ENV=dev)")
    database_path, checked_roots = _reset_paths(config)
    with installation_lock.acquire(
        database_path,
        exclusive=True,
        protected_roots=checked_roots,
    ):
        if _reset_paths(config) != (database_path, checked_roots):
            raise ConfigError("reset: storage paths changed while acquiring the lock")
        database = Database(database_path, initialize=True)
        try:
            database.reset()
        finally:
            database.close()
        for path in checked_roots:
            if path.exists():
                for entry in path.iterdir():
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry)
                    else:
                        entry.unlink()
    print("reset complete")


@contextmanager
def _operator_signals():
    cancelled = Event()
    if current_thread() is not main_thread():
        yield cancelled
        return
    signals = (signal.SIGINT, signal.SIGTERM)
    previous = {kind: signal.getsignal(kind) for kind in signals}
    try:
        for kind in signals:
            signal.signal(kind, lambda *_: cancelled.set())
        yield cancelled
    finally:
        for kind, handler in previous.items():
            signal.signal(kind, handler)


def _app_diagnostics(config: Config, args: argparse.Namespace) -> None:
    command, app_id = args.command, args.app
    if command == "app":
        detail = diagnostics.app_detail(
            config, app_id, include_logs=args.logs, operation_id=(args.operation or 0) if args.logs else 0,
        )
        print(json.dumps(detail, indent=2, ensure_ascii=False))
    elif command == "doctor":
        with _operator_signals() as cancelled:
            report = diagnostics.doctor(config, app_id, cancel=cancelled)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if report["problems"]:
            raise diagnostics.DiagnosticsError(
                f"doctor: {report['result']}: {report['problems']} issue(s) found"
            )
    elif command == "retry":
        with _operator_signals() as cancelled:
            result = diagnostics.retry_queued(config, app_id, operation_id=args.operation or 0, cancel=cancelled)
        operation = result.operation
        print(json.dumps(operation, indent=2, ensure_ascii=False))
        if not result.completed:
            raise diagnostics.DiagnosticsError(
                f"retry: operation {operation['id']} finished {operation['state']}: {operation.get('detail', '')}"
            )
    else:
        _app_logs(config, args)


def _app_logs(config: Config, args: argparse.Namespace) -> None:
    if args.kind == "deploy":
        if args.follow or args.lines is not None:
            raise diagnostics.DiagnosticsError("logs: -follow and -lines require -kind runtime")
        sys.stdout.write(diagnostics.deploy_logs(config, args.app, operation_id=args.operation or 0))
        return
    if args.operation is not None:
        raise diagnostics.DiagnosticsError("logs: -operation requires -kind deploy")
    if args.lines is not None and not 1 <= args.lines <= diagnostics.MAX_RUNTIME_LOG_LINES:
        raise diagnostics.DiagnosticsError(
            f"logs: -lines must be between 1 and {diagnostics.MAX_RUNTIME_LOG_LINES}"
        )
    with _operator_signals() as cancelled:
        diagnostics.runtime_logs(
            config, args.app, out=sys.stdout.buffer,
            lines=args.lines or 0, follow=args.follow, cancel=cancelled,
        )
    sys.stdout.buffer.flush()


def _operation_id(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if not 0 < value < 1 << 63:
        raise argparse.ArgumentTypeError("must be a positive operation ID")
    return value


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0].split("=", 1)[0] in ("-env", "--env"):
        arguments.insert(0, "serve")
    parser = argparse.ArgumentParser(prog="easley")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("-env", "--env", type=Path, default=Path(".env"))
    apps = commands.add_parser("apps")
    apps.add_argument("-env", "--env", type=Path, default=Path(".env"))
    apps.add_argument("-host", "--host", default="")
    for name in ("app", "doctor", "logs", "retry"):
        command = commands.add_parser(name)
        command.add_argument("-env", "--env", type=Path, default=Path(".env"))
        command.add_argument("-app", required=True)
        if name != "doctor":
            command.add_argument("-operation", type=_operation_id)
        if name == "app":
            command.add_argument("-logs", action="store_true")
        if name == "logs":
            command.add_argument("-kind", choices=("deploy", "runtime"), required=True)
            command.add_argument("-follow", action="store_true")
            command.add_argument("-lines", type=int)
    package = commands.add_parser("pack")
    package.add_argument("-dir", type=Path, default=Path("."))
    package.add_argument("-o", type=Path)
    network = commands.add_parser("network-init")
    mode = network.add_mutually_exclusive_group()
    mode.add_argument("-dry-run", dest="network_mode", action="store_const",
                      const=NetworkPolicyMode.DRY_RUN)
    mode.add_argument("-check", dest="network_mode", action="store_const",
                      const=NetworkPolicyMode.VERIFY)
    network.set_defaults(network_mode=NetworkPolicyMode.APPLY)
    repair = commands.add_parser("reconcile-network")
    repair.add_argument("-env", "--env", type=Path, default=Path(".env"))
    selected = repair.add_mutually_exclusive_group(required=True)
    selected.add_argument("-app", default="")
    selected.add_argument("-all-running", action="store_true")
    repair.add_argument("-yes", action="store_true")
    admin = commands.add_parser("admin").add_subparsers(dest="admin_command", required=True)
    password = admin.add_parser("set-password")
    password.add_argument("-env", "--env", type=Path, default=Path(".env"))
    password.add_argument("-email", "--email", required=True)
    password.add_argument("-host", "--host", default="")
    limits = admin.add_parser("workspace-limits")
    limits.add_argument("-env", "--env", type=Path, default=Path(".env"))
    limits.add_argument("-workspace-id", "--workspace-id", type=int, required=True)
    limits.add_argument("-apps", "--apps", type=_limit_override)
    limits.add_argument("-members", "--members", type=_limit_override)
    save = commands.add_parser("backup")
    save.add_argument("-env", "--env", type=Path, default=Path(".env"))
    save.add_argument("-out", type=Path, default=Path("./backups"))
    recover = commands.add_parser("restore")
    recover.add_argument("-env", "--env", type=Path, default=Path(".env"))
    recover.add_argument("-from", dest="source", type=Path, required=True)
    recover.add_argument("-yes", action="store_true")
    recover.add_argument("-force", action="store_true")
    reset = commands.add_parser("reset")
    reset.add_argument("-env", "--env", type=Path, default=Path(".env"))
    reset.add_argument("-yes", action="store_true")
    alerts = commands.add_parser("signup-alerts")
    alerts.add_argument("-env", "--env", type=Path, default=Path(".env"))
    alerts.add_argument("-state-dir", type=Path, default=Path(DEFAULT_STATE_DIR))
    alerts.add_argument("-credentials", type=Path, required=True)
    alerts.add_argument("-test", action="store_true")
    capacity = commands.add_parser("capacity-alerts")
    capacity.add_argument("-env", "--env", type=Path, default=Path(".env"))
    capacity.add_argument("-state-dir", type=Path, default=Path(capacity_alerts.DEFAULT_STATE_DIR))
    capacity.add_argument("-filesystem", type=Path, default=Path("/"))
    capacity.add_argument("-credentials", type=Path)
    check_mode = capacity.add_mutually_exclusive_group()
    check_mode.add_argument("-check", action="store_true")
    check_mode.add_argument("-test", action="store_true")
    args = parser.parse_args(arguments)
    try:
        if args.command == "pack":
            _pack(args.dir, args.o)
            return 0
        if args.command == "network-init":
            NetworkPolicy(ProcessRunner()).reconcile(args.network_mode, out=sys.stdout)
            return 0
        if args.command == "reset" and not args.yes:
            raise ConfigError("reset: refusing to run without -yes")
        config = load_config(args.env)
        configure_logging(config.log_level)
        path = Path(config.db_path)
        held = None
        if args.command not in ("serve", "backup", "restore", "reset"):
            held = installation_lock.acquire(
                config.db_path,
                exclusive=False,
                protected_roots=(
                    config.sources_dir, config.data_dir, config.submissions_dir,
                ),
            )
        try:
            if args.command == "apps":
                _apps(path, args.host)
            elif args.command in ("app", "doctor", "logs", "retry"):
                _app_diagnostics(config, args)
            elif args.command == "reconcile-network":
                with _operator_signals() as cancelled:
                    repaired = reconcile_network(
                        config, app_id=args.app, all_running=args.all_running, yes=args.yes, cancel=cancelled,
                    )
                for identity in repaired:
                    print(f"{identity}: runtime network verified; recorded image and lifecycle intent preserved")
            elif args.command == "admin":
                if args.admin_command == "set-password":
                    _set_operator_password(config, args.email, args.host)
                else:
                    _workspace_limits(config, args.workspace_id, args.apps, args.members)
            elif args.command == "signup-alerts":
                _signup_alerts(config, args.credentials, args.state_dir, args.test)
            elif args.command == "capacity-alerts":
                _capacity_alerts(config, args)
            elif args.command == "reset":
                _reset(config, confirmed=args.yes)
            elif args.command == "backup":
                result = backup(config, args.out)
                print(f"backup created: {result.directory}")
                print(f"bytes: {result.bytes}")
                print("Back up Dokku configuration separately. Running apps may still write their data.")
            elif args.command == "restore":
                if not args.yes:
                    raise BackupError("restore: refusing to run without -yes")
                result = restore(config, args.source, force=args.force)
                print(f"restore complete: {result.database}")
                for directory in result.roots:
                    print(f"restored: {directory}")
                print("Restore Dokku configuration separately.")
            else:
                host, separator, port = config.listen_http.rpartition(":")
                if not separator or not port.isdecimal() or not 1 <= int(port) <= 65535:
                    raise ConfigError("LISTEN_HTTP must specify a valid TCP port")
                uvicorn.run(
                    create_app(config),
                    host=host.strip("[]"),
                    port=int(port),
                    workers=1,
                    access_log=False,
                    proxy_headers=False,
                    timeout_graceful_shutdown=15,
                )
        finally:
            if held is not None:
                held.release()
    except (
        AdminNotFound, BackupError, capacity_alerts.CapacityAlertError, ConfigError,
        diagnostics.DiagnosticsError, IdentityError, InstallationLockError,
        InvalidStore, InvalidWorkspaceLimits,
        NetworkMaintenanceError, NetworkPolicyError, PackError, SignupAlertError, OSError,
        SQLAlchemyError,
    ) as exc:
        print(f"easley: {exc}", file=sys.stderr)
        return 1
    return 0
