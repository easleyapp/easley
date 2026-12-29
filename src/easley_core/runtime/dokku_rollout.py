"""Prepare the Dokku hooks for one local-image rollout."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from shlex import quote
from tempfile import TemporaryDirectory


@contextmanager
def local_rollout(
    root: Path, app: str, tag: str, check: bytes
) -> Iterator[tuple[str, ...]]:
    """Select the candidate image and HTTP check for one Dokku scheduler call."""
    plugins = root / "plugins"
    with TemporaryDirectory(prefix="easley-dokku-") as directory:
        overlay = Path(directory)
        overlay.chmod(0o755)
        invocation = overlay.name
        staged = root / "data" / "app-json" / app / f"app.json.{invocation}"
        hooks = {
            "app-json": (
                "app-json-get-content", f"exec cat -- {quote(str(staged))}",
            ),
            "registry": (
                "deployed-app-image-tag", f"printf '%s\\n' {quote(tag)}\n  exit",
            ),
            "nginx-vhosts": ("scheduler-post-deploy-process", "exit 0"),
        }
        enabled = overlay / "enabled"
        enabled.mkdir()
        enabled.chmod(0o755)
        config = plugins / "config.toml"
        if not config.is_file():
            raise FileNotFoundError(config)
        (overlay / "config.toml").symlink_to(config)
        (overlay / "available").symlink_to(plugins / "available", target_is_directory=True)
        for plugin in (plugins / "enabled").iterdir():
            target = enabled / plugin.name
            if plugin.name not in hooks:
                target.symlink_to(plugin, target_is_directory=True)
                continue
            hook, action = hooks[plugin.name]
            original = plugin / hook
            if not original.is_file():
                raise FileNotFoundError(original)
            target.mkdir()
            target.chmod(0o755)
            for entry in plugin.iterdir():
                if entry.name != hook:
                    (target / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())
            script = target / hook
            script.write_text(
                f"#!/bin/sh\nif [ \"$1\" = {quote(app)} ]; then\n"
                f"  {action}\nfi\nexec {quote(str(original))} \"$@\"\n",
                encoding="utf-8",
            )
            script.chmod(0o755)
        if any(not (enabled / plugin / hook).is_file() for plugin, (hook, _) in hooks.items()):
            raise FileNotFoundError("Required Dokku rollout hooks are unavailable")

        # Dokku keeps the process-specific check for Start only after cutover.
        with staged.open("xb") as output:
            try:
                output.write(check)
                output.flush()
                os.fchmod(output.fileno(), 0o644)
                yield (
                    "sudo", "-n", "-H", "-u", "dokku", "--", "env",
                    f"PLUGIN_PATH={overlay}", f"DOKKU_PID={invocation}",
                    "dokku", "deploy", app, tag,
                )
            finally:
                staged.unlink(missing_ok=True)
