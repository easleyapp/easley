import io
import logging

from easley_core.config import load_config
from easley_core.logging_config import configure_logging
from easley_core.mail import Message, make_sender


def _messages():
    logger = logging.getLogger("easley_core.test")
    logger.debug("debug sentinel")
    logger.info("info sentinel")
    logger.warning("warn sentinel")
    logger.error("error sentinel")


def _clear_configured_handlers():
    logger = logging.getLogger("easley_core")
    for handler in list(logger.handlers):
        if getattr(handler, "_easley_diagnostics_handler", False):
            logger.removeHandler(handler)
            handler.close()


def test_invalid_log_level_warns_and_keeps_sensitive_values_out(tmp_path, caplog):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "DOKKU_SCRIPT=sentinel-token-value\n"
        "malformed sentinel-body-without-assignment\n"
        "SMTP_PASS=sentinel\x00password\n",
        encoding="utf-8",
    )
    caplog.set_level(logging.WARNING, logger="easley_core")
    try:
        stream = io.StringIO()
        configure_logging("debug", stream=stream)
        cfg = load_config(
            env_file,
            {
                "LOG_LEVEL": "sentinel-log-level",
                "SMTP_TLS": "sentinel-tls-mode",
                "SMTP_PASS": "sentinel-process-password",
                "DEV_TOKEN": "",
            },
        )
        assert cfg.log_level == "info"
        logging.getLogger("easley_core.audit").debug("synthetic debug event")
        output = stream.getvalue() + caplog.text
    finally:
        _clear_configured_handlers()
    for secret in (
        "sentinel-token-value",
        "sentinel-body-without-assignment",
        "sentinel-password",
        "sentinel-log-level",
        "sentinel-tls-mode",
        "sentinel-process-password",
    ):
        assert secret not in output
    assert "synthetic debug event" in output
    assert "key=LOG_LEVEL" in output
    assert "key=SMTP_TLS" in output


def test_dev_mail_warning_does_not_log_proofs_or_credentials():
    config = load_config(None, {})
    printed = []
    try:
        stream = io.StringIO()
        configure_logging("debug", stream=stream)
        sender = make_sender(config, dev_output=printed.append)
        sender(
            Message(
                "user@example.com",
                "Sign in to Easley",
                "Use this link: http://localhost:8080/signin/sentinel-proof "
                "or code 654321.",
            )
        )
        logged = stream.getvalue()
    finally:
        _clear_configured_handlers()
    assert "live sign-in and password-reset links" in logged
    for secret in (
        "user@example.com",
        "Sign in to Easley",
        "sentinel-proof",
        "654321",
        "/signin/",
    ):
        assert secret not in logged
    assert any("sentinel-proof" in line for line in printed)
