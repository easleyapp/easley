"""Control-side browser credential transport."""

from urllib.parse import parse_qs

from fastapi import Request, Response
from sqlalchemy import update

from ..config import Config
from ..store.database import Database
from ..store.models import Session as SessionRow
from .credentials import Identity, control_session, hash_secret, new_token, utcnow

MAX_FORM = 1 << 20
SECURE_FORMS = {
    "Cache-Control": "private, no-cache, no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


class InvalidForm(ValueError):
    """The HTTP request does not contain a bounded, unambiguous form."""


async def bounded_body(request: Request, limit: int) -> bytearray:
    """Keep ingress buffers smaller than the configured limit."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise InvalidForm("The request body is too large.")
        body.extend(chunk)
    return body


async def read_form(request: Request, limit: int = MAX_FORM) -> dict[str, str]:
    """Read a URL-encoded form without an unbounded request-body buffer."""
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/x-www-form-urlencoded":
        raise InvalidForm("Expected an encoded form.")
    body = await bounded_body(request, limit)
    try:
        parsed = parse_qs(
            body.decode("utf-8"),
            encoding="utf-8",
            errors="strict",
            keep_blank_values=True,
            max_num_fields=128,
        )
    except (UnicodeError, ValueError) as exc:
        raise InvalidForm("Invalid form.") from exc
    if any(len(values) != 1 for values in parsed.values()):
        raise InvalidForm("Duplicate form field.")
    return {name: values[0] for name, values in parsed.items()}


def cookie_name(config: Config, name: str) -> str:
    return name if config.is_dev else f"__Host-{name}"


def read_cookie(config: Config, request: Request, name: str) -> str:
    return request.cookies.get(cookie_name(config, name), "")


def write_cookie(
    config: Config,
    response: Response,
    name: str,
    value: str,
    max_age: int,
    *,
    http_only: bool = True,
) -> None:
    response.set_cookie(
        cookie_name(config, name),
        value,
        max_age=max_age,
        path="/",
        secure=not config.is_dev,
        httponly=http_only,
        samesite="lax",
    )


def current_identity(db: Database, config: Config, request: Request) -> Identity | None:
    token = read_cookie(config, request, "easley_session")
    if not token:
        return None
    with db.read() as session:
        return control_session(session, token, utcnow())


def bearer_token(request: Request) -> str | None:
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        return None
    scheme, _, value = values[0].strip().partition(" ")
    token = value.strip()
    if scheme.lower() != "bearer" or not token or any(
        character.isspace() or character == "," for character in token
    ):
        return None
    return token


def csrf_for_session(
    db: Database,
    config: Config,
    request: Request,
    response: Response,
    identity: Identity,
) -> str | None:
    """Reuse an existing CSRF cookie or replace it only for the live session."""
    cookie = read_cookie(config, request, "easley_csrf")
    if cookie and hash_secret(cookie) == identity.session.csrf_hash:
        return cookie
    cookie = new_token()
    with db.write() as session:
        live = control_session(session, read_cookie(config, request, "easley_session"), utcnow())
        if live is None or live.session.id != identity.session.id:
            return None
        session.execute(
            update(SessionRow)
            .where(SessionRow.id == live.session.id)
            .values(csrf_hash=hash_secret(cookie))
        )
    write_cookie(
        config, response, "easley_csrf", cookie,
        int(config.session_ttl.total_seconds()), http_only=False,
    )
    return cookie
