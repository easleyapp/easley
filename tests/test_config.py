from datetime import timedelta

import pytest

from easley_core.config import (
    ConfigError,
    default_source_submission,
    load_config,
)
from easley_core.mail import Message, make_sender


def production(**overrides):
    values = {
        "EASLEY_ENV": "prod",
        "BASE_URL": "https://easley.app",
        "SITE_DOMAIN": "apps.example.test",
        "BEHIND_PROXY": "true",
        "SMTP_HOST": "smtp.easley.app",
        "SMTP_FROM": "noreply@easley.app",
    }
    values.update(overrides)
    return values


def test_config_uses_environment_precedence_and_fails_closed(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        "\n"
        "SMTP_HOST='file.example.com'\n"
        "SMTP_FROM=\"noreply@example.com\"\n"
        "WORKSPACE_APP_LIMIT=2\n"
        "PUBLIC_SIGNUP_ENABLED=false\n"
    )

    cfg = load_config(env_file, {"SMTP_HOST": "process.example.com"})
    assert cfg.smtp.host == "process.example.com"
    assert cfg.smtp.sender == "noreply@example.com"
    assert cfg.workspace_app_limit == 2
    assert not cfg.public_signup_enabled
    assert cfg.is_dev
    assert cfg.base_url == "http://localhost:8080"
    assert cfg.site_domain == "lvh.me"
    assert cfg.listen_http == "127.0.0.1:8080"
    assert cfg.apps_base_url == "http://lvh.me:8080"
    assert cfg.source_url == ""
    assert cfg.site_origin("abc123") == "http://abc123.lvh.me:8080"
    assert cfg.api_resource == "http://localhost:8080/api"
    assert cfg.mcp_resource == "http://localhost:8080/mcp"
    assert cfg.session_ttl == timedelta(hours=168)
    assert cfg.source_submission == default_source_submission()
    assert cfg.source_submission.staging_idle_ttl == timedelta(hours=24)
    assert cfg.app_bounds.cpu == "0.5"

    # An empty process value still wins over the file.
    cfg = load_config(env_file, {
        "WORKSPACE_APP_LIMIT": "8", "SMTP_HOST": "", "PUBLIC_SIGNUP_ENABLED": "true",
    })
    assert cfg.workspace_app_limit == 8
    assert cfg.public_signup_enabled
    assert cfg.smtp.host == ""

    # A mapped IPv6 loopback canonicalizes to IPv4 in dev.
    cfg = load_config(
        None, {"BASE_URL": "http://[::ffff:127.0.0.1]:8080"}
    )
    assert cfg.base_url == "http://127.0.0.1:8080"
    with pytest.raises(ConfigError, match="BASE_URL"):
        load_config(None, {"BASE_URL": "http://[::ffff:192.0.2.10]:8080"})

    cfg = load_config(None, production())
    assert cfg.public_signup_enabled
    assert cfg.listen_http == "127.0.0.1:8080"
    assert cfg.site_port == ""
    assert cfg.apps_base_url == "https://apps.example.test"
    assert cfg.site_origin("perchlook") == "https://perchlook.apps.example.test"
    # Unknown TLDs use the implicit last-label rule, while a public suffix
    # such as co.uk is not itself registrable.
    load_config(None, production(SITE_DOMAIN="apps.example.test"))
    with pytest.raises(ConfigError, match="SITE_DOMAIN"):
        load_config(None, production(SITE_DOMAIN="co.uk"))

    invalid = [
        ("BASE_URL", "http://easley.app"),
        ("BASE_URL", "https://user:sentinel@easley.app"),
        ("BEHIND_PROXY", "false"),
        ("LISTEN_HTTP", ":8080"),
        ("SITE_PORT", "8080"),
        ("DEV_TOKEN", "token"),
        ("SMTP_TLS", "none"),
        ("PUBLIC_SIGNUP_ENABLED", "sometimes"),
        ("SUBMISSIONS_DIR", "/var/lib/easley/sources/staging"),
        ("WORKSPACE_APP_LIMIT", "0"),
        ("SOURCE_TRANSFER_BYTES", "3"),
        ("SOURCE_STAGING_BYTES", "99999999999999999999999"),
    ]
    for key, value in invalid:
        with pytest.raises(ConfigError, match=key) as raised:
            load_config(None, production(**{key: value}))
        assert "sentinel" not in str(raised.value)


def test_smtp_validation_preserves_valid_formats_and_modes(caplog):
    for tls in ("starttls", "implicit"):
        cfg = load_config(None, production(SMTP_TLS=tls))
        assert cfg.smtp.port == "587"
        assert cfg.smtp.tls == tls
        assert cfg.smtp.sender == "noreply@easley.app"

    for sender in (
        "noreply@easley.app",
        "Easley <noreply@easley.app>",
        "Easley Support <noreply@easley.app>",
        '"Easley, Inc." <noreply@easley.app>',
        '"Quoted sender"@easley.app',
        "ops@[192.0.2.1]",
        "ops@[IPv6:2001:db8::1]",
    ):
        cfg = load_config(None, production(SMTP_FROM=sender))
        assert cfg.smtp.sender == sender

    cfg = load_config(None, production(SMTP_PORT="000587"))
    assert cfg.smtp.port == "587"
    cfg = load_config(
        None, production(SMTP_PORT="0" * 10000 + "587")
    )
    assert cfg.smtp.port == "587"

    for key, value in (
        ("SMTP_HOST", "bad host"),
        ("SMTP_HOST", "http://smtp.easley.app"),
        ("SMTP_HOST", "smtp:587"),
        ("SMTP_HOST", "999.999.999.999"),
        ("SMTP_HOST", "smtp.easley.app\r\nX-Test: 1"),
        ("SMTP_PORT", ""),
        ("SMTP_PORT", "abc"),
        ("SMTP_PORT", "0"),
        ("SMTP_PORT", "65536"),
        ("SMTP_PORT", "-1"),
        ("SMTP_PORT", "5 87"),
        ("SMTP_PORT", "５８７"),
        ("SMTP_PORT", "1" * 10000),
        ("SMTP_FROM", ""),
        ("SMTP_FROM", "   "),
        ("SMTP_FROM", "not-an-email"),
        ("SMTP_FROM", "@example.com"),
        ("SMTP_FROM", "a@"),
        ("SMTP_FROM", "a@example..com"),
        ("SMTP_FROM", "a@-example.com"),
        ("SMTP_FROM", "a@example-.com"),
        ("SMTP_FROM", "a@" + "b" * 64 + ".com"),
        ("SMTP_FROM", "a" * 65 + "@example.com"),
        ("SMTP_FROM", "a@[invalid]"),
        ("SMTP_FROM", "a@b@example.com"),
        ("SMTP_FROM", "Ops <ops@easley.app>, other@easley.app"),
        ("SMTP_FROM", "Ops <ops@easley.app> extra"),
        ("SMTP_FROM", "Name <>"),
        ("SMTP_FROM", "Group: ops@easley.app;"),
        ("SMTP_FROM", "Ops <ops@easley.app\r\nBcc: evil@example.com>"),
        ("SMTP_FROM", "Name <ops@easley.app"),
    ):
        with pytest.raises(ConfigError, match=key) as raised:
            load_config(None, production(**{key: value}))
        assert "sentinel" not in str(raised.value)
        if key == "SMTP_HOST" and "bad host" in value:
            assert "bad host" not in str(raised.value)
        if key == "SMTP_PORT" and value:
            assert value not in str(raised.value)
        if key == "SMTP_FROM" and value:
            assert value not in str(raised.value)

    # Development mail simulation ignores SMTP connection settings.
    caplog.clear()
    cfg = load_config(
        None,
        {
            "EASLEY_ENV": "dev",
            "SMTP_HOST": "invalid sentinel host",
            "SMTP_PORT": "not-a-port",
            "SMTP_FROM": "not an address",
        },
    )
    printed = []
    sender = make_sender(cfg, dev_output=printed.append)
    sender(Message("user@example.com", "Your code", "Code: 123456"))
    assert printed == [
        "To: user@example.com\nSubject: Your code\n\nCode: 123456"
    ]
    assert "123456" not in caplog.text
    assert "user@example.com" not in caplog.text


def test_source_url_is_optional_and_validated_safely(tmp_path, caplog):
    assert load_config(None, {}).source_url == ""
    assert load_config(None, production()).source_url == ""

    url = "https://source.example.com/easley/tree/v1.0.0"
    assert load_config(None, production(EASLEY_SOURCE_URL=url)).source_url == url
    assert load_config(None, {"EASLEY_SOURCE_URL": url}).source_url == url
    install_guide = f"{url}/RUNBOOK.md"
    assert load_config(None, {}).install_guide_url == ""
    assert (
        load_config(None, {"EASLEY_INSTALL_GUIDE_URL": install_guide}).install_guide_url
        == install_guide
    )

    env_file = tmp_path / ".env"
    env_file.write_text(f"EASLEY_SOURCE_URL={url}\n", encoding="utf-8")
    other = "https://source.example.org/easley/tree/v2.0.0"
    assert load_config(
        env_file, {"EASLEY_SOURCE_URL": other}
    ).source_url == other

    invalid = (
        "http://source.example.com/easley/tree/v1.0.0",
        "ftp://source.example.com/easley/tree/v1.0.0",
        "/relative/path",
        "//source.example.com/easley",
        "https:///easley",
        "https://user:pass@source.example.com/easley",
        "https://user@source.example.com/easley",
        "https://source.example.com/easley?token=sentinel",
        "https://source.example.com/easley#fragment",
        "https://source.example.com/easley\r\nX-Test: 1",
        "https://source.example.com:99999/easley",
        "https://source.example.com:/easley",
        "https://localhost/easley",
        "https://127.0.0.1/easley",
    )
    for value in invalid:
        with pytest.raises(ConfigError, match="EASLEY_SOURCE_URL") as raised:
            load_config(None, production(EASLEY_SOURCE_URL=value))
        assert "sentinel" not in str(raised.value)
        assert value not in str(raised.value)
        with pytest.raises(ConfigError, match="EASLEY_SOURCE_URL"):
            load_config(None, {"EASLEY_SOURCE_URL": value})
        with pytest.raises(ConfigError, match="EASLEY_INSTALL_GUIDE_URL"):
            load_config(None, {"EASLEY_INSTALL_GUIDE_URL": value})
