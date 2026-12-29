"""Browser HTTP adapters for sign-in, signup, reset, invitations and logout.

The service modules own proofs, sessions, throttling counters and database
transactions. The routes handle cookies, CSRF checks, redirects and page
rendering. Only POST requests can consume proofs. Opening an emailed link
with GET leaves it valid.

OAuth continuations belong to the OAuth browser lane. A validated continuation
is forwarded only when it is that lane's internal ``signup_request`` resume URL;
other ``/oauth/authorize`` continuations are dropped instead of restarting the
authorization request.
"""

from __future__ import annotations

import hmac
import logging
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import delete, select
from starlette.concurrency import run_in_threadpool

from ..config import Config
from ..limits import client_ip, password_bucket
from ..mail import Message
from ..store import models
from ..store.database import Database
from ..web.context import (
    AdminLoginData,
    CheckEmailData,
    InviteData,
    LinkPageData,
    PasswordResetData,
    PasswordResetLinkData,
    SignInData,
    SignupCheckEmailData,
    SignupErrorData,
    SignupInvitationNotice,
    SignupLinkData,
    SignupSetupData,
    SignupStartData,
)
from . import credentials, invites, login, passwords, signup
from .credentials import valid_csrf
from .http import (
    MAX_FORM,
    InvalidForm,
    current_identity,
    read_cookie,
    read_form,
    write_cookie,
)

router = APIRouter()
_LOG = logging.getLogger(__name__)

_SMALL_FORM = 8 << 10
_PRE_SESSION_CSRF_TTL_SECONDS = 120 * 60
_STATUS_GRACE_SECONDS = 300
_GENERIC_PASSWORD_ERROR = "Email or password is incorrect."
_SIGN_IN_FORM_ERROR = (
    "We couldn’t verify this sign-in form. Try signing in again. "
    "If this keeps happening, check that your browser allows cookies for this site."
)
_SECURE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-Robots-Tag": "noindex, nofollow",
}

_PAGE_RENDERERS = {
    AdminLoginData: "admin_login",
    CheckEmailData: "check_email",
    InviteData: "invite",
    LinkPageData: "link_page",
    PasswordResetData: "password_reset",
    PasswordResetLinkData: "password_reset_link",
    SignInData: "sign_in",
    SignupCheckEmailData: "signup_check_email",
    SignupErrorData: "signup_error",
    SignupLinkData: "signup_link",
    SignupSetupData: "signup_setup",
    SignupStartData: "signup_start",
}


# ---------------------------------------------------------------------------
# Response and cookie helpers
# ---------------------------------------------------------------------------


def _page(request: Request, data: object, *, status: int = 200) -> HTMLResponse:
    """Render one identity page through the installed renderer."""
    if hasattr(data, "signup_enabled"):
        data.signup_enabled = request.app.state.config.public_signup_enabled
    method = _PAGE_RENDERERS[type(data)]
    body = getattr(request.app.state.renderer, method)(data)
    return HTMLResponse(body, status_code=status, headers=_SECURE_HEADERS)


def _signup_disabled(request: Request) -> bool:
    return not request.app.state.config.public_signup_enabled


def _signup_disabled_error(request: Request) -> HTMLResponse:
    return _error_page(
        request,
        403,
        "New accounts are created by invitation. Sign in or open your "
        "invitation link if someone invited you.",
    )


def _signup_disabled_redirect(request: Request, *, clear: bool = False) -> RedirectResponse:
    response = _redirect("/login")
    if clear:
        _clear_signup_cookies(request.app.state.config, response)
    return response


def _error_page(request: Request, status: int, message: str) -> HTMLResponse:
    state = request.app.state
    return HTMLResponse(
        state.renderer.error(message, state.config.base_url),
        status_code=status,
        headers=_SECURE_HEADERS,
    )


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=_SECURE_HEADERS)


def _clear_cookie(config: Config, response, name: str) -> None:
    response.delete_cookie(
        name if config.is_dev else f"__Host-{name}",
        path="/",
        secure=not config.is_dev,
        httponly=True,
        samesite="lax",
    )


def _clear_signup_cookies(config: Config, response) -> None:
    for name in (
        "easley_signup",
        "easley_signup_bind",
        "easley_signup_setup",
        "easley_signup_csrf",
        "easley_invite_bind",
    ):
        _clear_cookie(config, response, name)


def _pre_session_csrf(config: Config, request: Request) -> tuple[str, bool]:
    token = read_cookie(config, request, "easley_csrf")
    if token:
        return token, False
    return credentials.new_token(), True


def _apply_csrf(config: Config, response, token: str, created: bool) -> None:
    if created:
        write_cookie(
            config,
            response,
            "easley_csrf",
            token,
            _PRE_SESSION_CSRF_TTL_SECONDS,
            http_only=False,
        )


def _csrf_matches(config: Config, request: Request, form: dict[str, str]) -> bool:
    cookie = read_cookie(config, request, "easley_csrf")
    supplied = form.get("csrf", "")
    return bool(
        cookie
        and supplied
        and hmac.compare_digest(cookie.encode(), supplied.encode())
    )


def _bounded(value: str, limit: int = 254) -> str:
    return value if len(value) <= limit else value[:limit]


def _local_continuation(raw: str) -> str:
    """Keep only local continuations; forward the OAuth lane's resume URL."""
    if not raw:
        return ""
    try:
        target = signup.validate_return_to(raw)
    except signup.IdentityError:
        return ""
    if target.startswith("/oauth/authorize?"):
        query = parse_qs(urlsplit(target).query, keep_blank_values=True)
        if set(query) != {"signup_request"} or len(query["signup_request"]) != 1:
            return ""
        if not query["signup_request"][0]:
            return ""
    return target


def _destination(return_to: str, result) -> str:
    target = _local_continuation(return_to)
    if target:
        return target
    if result is not None and getattr(result, "created_workspace", False):
        return "/dashboard/?welcome=1"
    return "/dashboard/"


def _oauth_continuation(return_to: str) -> bool:
    return return_to.startswith("/oauth/authorize?")


def _finish_sign_in(config: Config, request: Request, signed_in: login.SignIn):
    response = _redirect(_destination(signed_in.return_to, signed_in.result))
    max_age = int(config.session_ttl.total_seconds())
    write_cookie(config, response, "easley_session", signed_in.session_token, max_age)
    write_cookie(
        config,
        response,
        "easley_csrf",
        signed_in.csrf_token,
        max_age,
        http_only=False,
    )
    pending = signed_in.login_request_id
    if pending:
        write_cookie(
            config, response, "easley_lr", pending, _STATUS_GRACE_SECONDS
        )
    elif signed_in.login_request_hash:
        existing = read_cookie(config, request, "easley_lr")
        if existing and hmac.compare_digest(
            credentials.hash_secret(existing), signed_in.login_request_hash
        ):
            write_cookie(
                config, response, "easley_lr", existing, _STATUS_GRACE_SECONDS
            )
        else:
            _clear_cookie(config, response, "easley_lr")
    else:
        _clear_cookie(config, response, "easley_lr")
    return response


async def _send(request: Request, recipient: str, subject: str, body: str) -> bool:
    """Dispatch one mail outside any open database transaction."""
    sender = getattr(request.app.state, "sender", None)
    if sender is None:
        _LOG.error("identity: mail sender is not configured")
        return False
    try:
        await run_in_threadpool(sender, Message(recipient, subject, body))
    except Exception:
        _LOG.error("identity: mail delivery failed; subject=%s", subject)
        return False
    return True


async def _form(request: Request, limit: int = MAX_FORM) -> dict[str, str] | None:
    try:
        return await read_form(request, limit)
    except InvalidForm:
        return None


def _email_allowed(request: Request, email: str) -> bool:
    return request.app.state.email_limit.allow(email.lower())


def _password_allowed(request: Request, config: Config, email: str) -> bool:
    state = request.app.state
    return state.password_ip_limit.allow(
        client_ip(request, config)
    ) and state.password_email_limit.allow(password_bucket(email))


def _member_limit_message(limit: int) -> str:
    return (
        f"This workspace has reached its member limit of {limit}. Ask the "
        "workspace owner or the Easley operator to check its capacity."
    )


# ---------------------------------------------------------------------------
# Store reads used only to render a page before a POST consumes a proof
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _RequestView:
    id: str
    email: str
    return_to: str
    consumed_at: str | None
    expires_at: str
    browser_binding_hash: str = ""


@dataclass(frozen=True, slots=True)
class _WorkspaceView:
    name: str
    kind: str
    owner_email: str


def _login_request_by_token(db: Database, token: str) -> _RequestView | None:
    with db.read() as session:
        row = session.scalar(
            select(models.LoginRequest).where(
                models.LoginRequest.token_hash == credentials.hash_secret(token)
            )
        )
        if row is None:
            return None
        return _RequestView(
            id=row.id,
            email=row.email,
            return_to=row.return_to,
            consumed_at=row.consumed_at,
            expires_at=row.expires_at,
        )


def _signup_request_by_token(db: Database, token: str) -> _RequestView | None:
    with db.read() as session:
        row = session.scalar(
            select(models.SignupRequest).where(
                models.SignupRequest.token_hash == credentials.hash_secret(token)
            )
        )
        if row is None:
            return None
        return _signup_request_view(row)


def _signup_request_by_id(db: Database, request_id: str) -> _RequestView | None:
    with db.read() as session:
        row = session.scalar(
            select(models.SignupRequest).where(
                models.SignupRequest.id == credentials.hash_secret(request_id)
            )
        )
        if row is None:
            return None
        return _signup_request_view(row)


def _signup_request_view(row: models.SignupRequest) -> _RequestView:
    return _RequestView(
        id=row.id,
        email=row.email,
        return_to=row.return_to,
        consumed_at=row.consumed_at,
        expires_at=row.expires_at,
        browser_binding_hash=row.browser_binding_hash,
    )


def _workspace_view(db: Database, workspace_id: int) -> _WorkspaceView | None:
    with db.read() as session:
        row = session.get(models.Workspace, workspace_id)
        if row is None:
            return None
        return _WorkspaceView(
            name=row.name or row.domain or "",
            kind=row.kind,
            owner_email=row.owner_email,
        )


def _delete_user_sessions(db: Database, user_id: int) -> None:
    with db.write() as session:
        session.execute(
            delete(models.Session).where(models.Session.user_id == user_id)
        )


# ---------------------------------------------------------------------------
# Page context builders
# ---------------------------------------------------------------------------


def _sign_in_data(
    csrf: str,
    *,
    email: str = "",
    return_to: str = "",
    error: str = "",
    notice: str = "",
    workspace_not_registered: bool = False,
) -> SignInData:
    return SignInData(
        csrf_token=csrf,
        email=_bounded(email),
        return_to=return_to,
        error=error,
        notice=notice,
        connector=_oauth_continuation(return_to),
        workspace_not_registered=workspace_not_registered,
    )


def _check_email_data(
    csrf: str, *, email: str, return_to: str, error: str = ""
) -> CheckEmailData:
    return CheckEmailData(
        csrf_token=csrf,
        email=email,
        return_to=return_to,
        error=error,
        connector=_oauth_continuation(return_to),
    )


def _link_page_data(
    csrf: str, token: str, state: str, *, email: str = ""
) -> LinkPageData:
    return LinkPageData(state=state, email=email, token=token, csrf_token=csrf)


def _signup_start_data(
    csrf: str,
    *,
    email: str = "",
    return_to: str = "",
    error: str = "",
    notice: str = "",
) -> SignupStartData:
    return SignupStartData(
        csrf_token=csrf,
        email=_bounded(email),
        return_to=return_to,
        error=error,
        notice=notice,
        connector=_oauth_continuation(return_to),
    )


def _signup_check_email_data(
    csrf: str, *, email: str, return_to: str, error: str = ""
) -> SignupCheckEmailData:
    return SignupCheckEmailData(
        csrf_token=csrf,
        email=email,
        return_to=return_to,
        error=error,
        connector=_oauth_continuation(return_to),
    )


def _signup_link_data(
    csrf: str,
    token: str,
    state: str,
    *,
    email: str = "",
    return_to: str = "",
) -> SignupLinkData:
    return SignupLinkData(
        state=state,
        email=email,
        token=token,
        csrf_token=csrf,
        return_to=return_to,
    )


async def _signup_setup_page(
    request: Request,
    setup: signup.SignupSetupView,
    csrf: str,
    *,
    name: str = "",
    error: str = "",
    status: int = 200,
) -> HTMLResponse:
    database = request.app.state.database
    try:
        invitations = await run_in_threadpool(signup.pending_signup_invitations, database, setup.email)
    except Exception:
        _LOG.error("identity: load signup invitations failed")
        return _error_page(request, 500, "Easley could not load this signup. Try again.")
    try:
        approval_name = await run_in_threadpool(signup.pending_approval_name, database, setup.email)
    except Exception:
        _LOG.warning("identity: load signup approval suggestion failed")
        approval_name = ""
    return _page(request, SignupSetupData(
        csrf_token=csrf,
        email=setup.email,
        name=name,
        return_to=setup.return_to,
        invitations=[_signup_invitation(item) for item in invitations],
        has_approval=bool(approval_name),
        approval_name=approval_name,
        error=error,
    ), status=status)


def _signup_invitation(item: signup.InvitationNotice) -> SignupInvitationNotice:
    return SignupInvitationNotice(
        workspace_name=item.workspace_name,
        workspace_kind=item.workspace_kind,
        expires_at=_invitation_expiry(item.expires_at),
    )


def _invitation_expiry(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _password_reset_data(
    csrf: str,
    *,
    email: str = "",
    return_to: str = "",
    error: str = "",
    sent: bool = False,
) -> PasswordResetData:
    return PasswordResetData(
        csrf_token=csrf,
        email=_bounded(email),
        return_to=return_to,
        error=error,
        sent=sent,
    )


def _password_reset_link_data(
    csrf: str,
    token: str,
    state: str,
    *,
    email: str = "",
    return_to: str = "",
    error: str = "",
    reconnect: bool = False,
) -> PasswordResetLinkData:
    return PasswordResetLinkData(
        state=state,
        token=token,
        csrf_token=csrf,
        email=email,
        return_to=return_to,
        error=error,
        reconnect=reconnect,
    )


def _invite_data(
    csrf: str,
    token: str,
    state: str,
    *,
    email: str = "",
    workspace_name: str = "",
    owner_email: str = "",
    personal: bool = False,
    error: str = "",
    notice: str = "",
    locked_email: bool = False,
) -> InviteData:
    if state == "unavailable":
        return InviteData(unavailable=True)
    return InviteData(
        email=email,
        token=token,
        csrf_token=csrf,
        error=error,
        notice=notice,
        state="code" if state == "code" else "form",
        locked_email=locked_email,
        workspace_name=workspace_name,
        owner_email=owner_email,
        personal=personal,
    )


def _admin_login_data(
    csrf: str, *, email: str = "", error: str = ""
) -> AdminLoginData:
    return AdminLoginData(csrf_token=csrf, email=_bounded(email), error=error)


# ---------------------------------------------------------------------------
# Sign-in: email link, email code and passwords
# ---------------------------------------------------------------------------


@router.get("/login")
def login_get(request: Request):
    return_to = _local_continuation(request.query_params.get("return_to", ""))
    return render_sign_in(request, return_to)


def render_sign_in(request: Request, return_to: str, *, error: str = "") -> HTMLResponse:
    config = request.app.state.config
    csrf, created = _pre_session_csrf(config, request)
    response = _page(
        request, _sign_in_data(csrf, return_to=return_to, error=error)
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/login")
async def login_start(request: Request):
    app = request.app.state
    config = app.config
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _sign_in_data(
                csrf,
                email=form.get("email", ""),
                error=_SIGN_IN_FORM_ERROR,
            ),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    raw = form.get("email", "").strip()
    return_to = _local_continuation(form.get("return_to", ""))

    def respond(data, status: int = 200):
        response = _page(request, data, status=status)
        _apply_csrf(config, response, csrf, created)
        return response

    try:
        email = signup.normalize_email(raw)
    except signup.InvalidEmail:
        return respond(_sign_in_data(csrf, email=raw, return_to=return_to, error="Enter a valid email address."))
    if not _email_allowed(request, email):
        return respond(
            _sign_in_data(csrf, email=email, return_to=return_to, error="Too many requests. Try again shortly."),
            status=429,
        )
    try:
        started = await run_in_threadpool(
            login.start_login,
            app.database,
            email,
            return_to,
            member_limit=config.workspace_member_limit,
        )
    except signup.ProofTooSoon:
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                notice="Please wait a moment before requesting another email.",
            )
        )
    except signup.PasswordRequired:
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="Use your password to sign in. Email sign-in is disabled for invited accounts.",
            )
        )
    except signup.MemberRemoved:
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="This account is no longer active.",
            ),
            status=403,
        )
    except signup.WorkspaceNotRegistered:
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="This workspace has not signed up yet.",
                workspace_not_registered=True,
            ),
            status=403,
        )
    except signup.MemberLimitReached as exc:
        return respond(
            _sign_in_data(csrf, email=email, return_to=return_to, error=_member_limit_message(exc.limit))
        )
    except Exception:
        _LOG.error("identity: start sign-in failed")
        return respond(_sign_in_data(csrf, email=email, return_to=return_to), status=500)

    link = f"{config.base_url}/login/{started.link_token}"
    minutes = int(config.login_ttl.total_seconds() // 60)
    body = (
        "Sign in to Easley.\n\n"
        'Open this link and click "Sign in":\n'
        f"{link}\n\n"
        "Or enter this code where you started signing in:\n"
        f"{started.code}\n\n"
        f"The link and code expire in {minutes} minutes."
    )
    if not await _send(request, started.email, "Your Easley sign-in link", body):
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="Could not send the sign-in email. Try again.",
            ),
            status=500,
        )
    response = _page(
        request,
        _check_email_data(csrf, email=started.email, return_to=started.return_to),
    )
    _apply_csrf(config, response, csrf, created)
    write_cookie(
        config,
        response,
        "easley_lr",
        started.request_id,
        int(config.login_ttl.total_seconds()),
    )
    return response


@router.get("/login/status")
async def login_status(request: Request):
    config = request.app.state.config
    pending = None
    plain_id = read_cookie(config, request, "easley_lr")
    if plain_id:
        try:
            pending = await run_in_threadpool(
                login.pending_login_request, request.app.state.database, plain_id
            )
        except Exception:
            _LOG.error("identity: load pending sign-in failed")
            pending = None
    if pending is not None:
        identity = await run_in_threadpool(
            current_identity, request.app.state.database, config, request
        )
        if identity is not None and identity.user.email == pending.email:
            next_url = pending.return_to or "/dashboard/"
            response = JSONResponse(
                {"state": "complete", "next": next_url},
                headers={"Cache-Control": "no-store"},
            )
            _clear_cookie(config, response, "easley_lr")
            return response
    return JSONResponse({"state": "pending"}, headers={"Cache-Control": "no-store"})


@router.post("/login/code")
async def login_code(request: Request):
    app = request.app.state
    config = app.config
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _sign_in_data(csrf, error=_SIGN_IN_FORM_ERROR),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    plain_id = read_cookie(config, request, "easley_lr")
    if not plain_id:
        response = _page(
            request,
            _sign_in_data(
                csrf, error="Your sign-in attempt expired. Start again."
            ),
        )
        _apply_csrf(config, response, csrf, created)
        return response
    try:
        signed_in = await run_in_threadpool(
            login.sign_in_with_code,
            app.database,
            plain_id,
            form.get("code", ""),
            member_limit=config.workspace_member_limit,
        )
    except Exception as exc:
        return await _login_code_error(request, csrf, created, plain_id, exc)
    return _finish_sign_in(config, request, signed_in)


async def _login_code_error(request, csrf, created, plain_id, exc):
    app = request.app.state
    config = app.config
    pending = await run_in_threadpool(
        login.pending_login_request, app.database, plain_id
    )
    email = pending.email if pending is not None else ""
    return_to = pending.return_to if pending is not None else ""

    def respond(data, status: int = 200):
        response = _page(request, data, status=status)
        _apply_csrf(config, response, csrf, created)
        return response

    if isinstance(exc, signup.PasswordRequired):
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="Use your password to sign in. Email sign-in is disabled for invited accounts.",
            )
        )
    if isinstance(exc, signup.MemberRemoved):
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="This account is no longer active.",
            ),
            status=403,
        )
    if isinstance(exc, signup.WorkspaceNotRegistered):
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="This workspace has not signed up yet.",
                workspace_not_registered=True,
            ),
            status=403,
        )
    if isinstance(exc, signup.MemberLimitReached):
        return respond(
            _sign_in_data(csrf, email=email, return_to=return_to, error=_member_limit_message(exc.limit))
        )
    if isinstance(exc, signup.CodeUsed):
        identity = await run_in_threadpool(
            current_identity, app.database, config, request
        )
        if identity is not None:
            return _redirect("/dashboard/")
        message = "This sign-in was already completed."
    elif isinstance(exc, (signup.CodeExpired, signup.CodeNotFound)):
        message = "This code expired. Send a new link."
    elif isinstance(exc, signup.CodeTooMany):
        message = "Too many attempts. Send a new link."
    elif isinstance(exc, signup.CodeMismatch):
        message = "Incorrect code."
    else:
        _LOG.error("identity: code sign-in failed")
        return respond(
            _check_email_data(csrf, email=email, return_to=return_to), status=500
        )
    return respond(
        _check_email_data(csrf, email=email, return_to=return_to, error=message)
    )


@router.post("/login/password")
async def login_password(request: Request):
    app = request.app.state
    config = app.config
    form = await _form(request, _SMALL_FORM)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _sign_in_data(csrf, error=_SIGN_IN_FORM_ERROR),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    raw_email = form.get("email", "").strip()
    return_to = _local_continuation(form.get("return_to", ""))

    def fail(status: int, message: str):
        response = _page(
            request,
            _sign_in_data(
                csrf, email=raw_email, return_to=return_to, error=message
            ),
            status=status,
        )
        _apply_csrf(config, response, csrf, created)
        return response

    if not _password_allowed(request, config, raw_email):
        return fail(429, "Too many sign-in attempts. Try again shortly.")
    try:
        signed_in = await run_in_threadpool(
            passwords.sign_in_with_member_password,
            app.database,
            raw_email,
            form.get("password", ""),
            return_to,
        )
    except passwords.PasswordLoginFailed:
        return fail(401, _GENERIC_PASSWORD_ERROR)
    except passwords.PasswordBusy:
        return fail(429, "Too many sign-in attempts. Try again shortly.")
    except Exception:
        _LOG.error("identity: member password sign-in failed")
        return fail(500, "Easley could not sign you in. Try again.")
    return _finish_sign_in(config, request, signed_in)


@router.get("/login/{token}")
async def login_link_get(request: Request, token: str):
    app = request.app.state
    config = app.config
    csrf, created = _pre_session_csrf(config, request)
    view = await run_in_threadpool(_login_request_by_token, app.database, token)
    state = "confirm"
    email = ""
    return_to = ""
    if view is None:
        state = "expired"
    elif view.consumed_at is not None:
        state = "used"
        email = view.email
    elif not credentials.is_active(view.expires_at, credentials.utcnow()):
        state = "expired"
        email = view.email
    else:
        email = view.email
        return_to = view.return_to
        try:
            await run_in_threadpool(
                login.login_eligible,
                app.database,
                view.email,
                member_limit=config.workspace_member_limit,
            )
        except signup.MemberRemoved:
            response = _page(
                request,
                _sign_in_data(
                    csrf,
                    email=email,
                    return_to=return_to,
                    error="This account is no longer active.",
                ),
                status=403,
            )
            _apply_csrf(config, response, csrf, created)
            return response
        except signup.WorkspaceNotRegistered:
            response = _page(
                request,
                _sign_in_data(
                    csrf,
                    email=email,
                    return_to=return_to,
                    error="This workspace has not signed up yet.",
                    workspace_not_registered=True,
                ),
                status=403,
            )
            _apply_csrf(config, response, csrf, created)
            return response
        except signup.MemberLimitReached as exc:
            response = _page(
                request,
                _sign_in_data(
                    csrf,
                    email=email,
                    return_to=return_to,
                    error=_member_limit_message(exc.limit),
                ),
            )
            _apply_csrf(config, response, csrf, created)
            return response
    response = _page(
        request,
        _link_page_data(csrf, token, state, email=email),
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/login/{token}")
async def login_link_post(request: Request, token: str):
    app = request.app.state
    config = app.config
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _sign_in_data(csrf, error=_SIGN_IN_FORM_ERROR),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    error: Exception | None = None
    try:
        signed_in = await run_in_threadpool(
            login.sign_in_with_link,
            app.database,
            token,
            member_limit=config.workspace_member_limit,
        )
        return _finish_sign_in(config, request, signed_in)
    except Exception as exc:
        error = exc

    def respond(data, status: int = 200):
        response = _page(request, data, status=status)
        _apply_csrf(config, response, csrf, created)
        return response

    if isinstance(error, signup.PasswordRequired):
        pending = await run_in_threadpool(
            _login_request_by_token, app.database, token
        )
        if pending is None:
            _LOG.error("identity: password-required sign-in lookup failed")
            return respond(
                _sign_in_data(csrf, error="Easley could not load this sign-in attempt. Try again."),
                status=500,
            )
        return respond(
            _sign_in_data(
                csrf,
                email=pending.email,
                return_to=pending.return_to,
                error="Use your password to sign in. Email sign-in is disabled for invited accounts.",
            )
        )
    if isinstance(error, signup.MemberRemoved):
        pending = await run_in_threadpool(
            _login_request_by_token, app.database, token
        )
        email = pending.email if pending is not None else ""
        return_to = pending.return_to if pending is not None else ""
        return respond(
            _sign_in_data(
                csrf,
                email=email,
                return_to=return_to,
                error="This account is no longer active.",
            ),
            status=403,
        )
    if isinstance(error, signup.WorkspaceNotRegistered):
        return respond(
            _sign_in_data(
                csrf, error="This workspace has not signed up yet.", workspace_not_registered=True,
            ),
            status=403,
        )
    if isinstance(error, signup.MemberLimitReached):
        pending = await run_in_threadpool(
            _login_request_by_token, app.database, token
        )
        email = pending.email if pending is not None else ""
        return_to = pending.return_to if pending is not None else ""
        return respond(
            _sign_in_data(csrf, email=email, return_to=return_to, error=_member_limit_message(error.limit))
        )
    if isinstance(error, signup.LinkUsed):
        state = "used"
    elif isinstance(error, (signup.LinkExpired, signup.LinkNotFound)):
        state = "expired"
    else:
        _LOG.error("identity: link sign-in failed")
        return respond(_sign_in_data(csrf), status=500)
    return respond(_link_page_data(csrf, token, state))


@router.get("/admin/login")
async def admin_login_get(request: Request):
    config = request.app.state.config
    identity = await run_in_threadpool(
        current_identity, request.app.state.database, config, request
    )
    if identity is not None and config.is_admin(identity.user.email):
        return _redirect("/admin")
    csrf, created = _pre_session_csrf(config, request)
    response = _page(request, _admin_login_data(csrf))
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/admin/login")
async def admin_login_post(request: Request):
    app = request.app.state
    config = app.config
    form = await _form(request, _SMALL_FORM)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _admin_login_data(csrf, error=_SIGN_IN_FORM_ERROR),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    raw_email = form.get("email", "").strip()
    try:
        email = signup.normalize_email(raw_email)
    except signup.InvalidEmail:
        email = raw_email

    def fail(status: int, message: str):
        response = _page(
            request,
            _admin_login_data(csrf, email=raw_email, error=message),
            status=status,
        )
        _apply_csrf(config, response, csrf, created)
        return response

    if not _password_allowed(request, config, raw_email):
        return fail(429, "Too many sign-in attempts. Try again shortly.")
    plain = form.get("password", "")
    if len(plain.encode("utf-8")) > passwords.MAX_BYTES:
        return fail(401, _GENERIC_PASSWORD_ERROR)
    try:
        signed_in = await run_in_threadpool(
            passwords.sign_in_with_admin_password,
            app.database,
            email,
            plain,
            is_admin=config.is_admin,
        )
    except passwords.PasswordBusy:
        return fail(429, "Too many sign-in attempts. Try again shortly.")
    except passwords.PasswordLoginFailed:
        return fail(401, _GENERIC_PASSWORD_ERROR)
    except Exception:
        _LOG.error("identity: operator password sign-in failed")
        return fail(500, "Easley could not sign you in. Please try again.")
    response = _redirect("/admin")
    max_age = int(config.session_ttl.total_seconds())
    write_cookie(config, response, "easley_session", signed_in.session_token, max_age)
    write_cookie(
        config, response, "easley_csrf", signed_in.csrf_token, max_age, http_only=False
    )
    _clear_cookie(config, response, "easley_lr")
    return response


@router.post("/logout")
async def logout(request: Request):
    app = request.app.state
    config = app.config
    identity = await run_in_threadpool(
        current_identity, app.database, config, request
    )
    if identity is None:
        return _redirect("/")
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    if not valid_csrf(
        identity,
        read_cookie(config, request, "easley_csrf"),
        form.get("csrf", ""),
    ):
        return _error_page(request, 403, "Invalid form. Reload the page and try again.")
    try:
        await run_in_threadpool(
            _delete_user_sessions, app.database, identity.user.id
        )
    except Exception:
        _LOG.error("identity: delete sessions failed")
    response = _redirect("/")
    for name in (
        "easley_session",
        "easley_csrf",
        "easley_lr",
        "easley_signup",
        "easley_signup_bind",
        "easley_signup_setup",
        "easley_signup_csrf",
    ):
        _clear_cookie(config, response, name)
    return response


# ---------------------------------------------------------------------------
# Signup proof, setup and completion
# ---------------------------------------------------------------------------


async def _live_setup(request: Request, source_request_id: str):
    app = request.app.state
    config = app.config
    setup_token = read_cookie(config, request, "easley_signup_setup")
    binding = read_cookie(config, request, "easley_signup_bind")
    if not setup_token or not binding:
        return None
    try:
        view = await run_in_threadpool(
            signup.read_signup_setup,
            app.database,
            setup_token,
            binding,
            public_signup_enabled=app.config.public_signup_enabled,
        )
    except signup.IdentityError:
        return None
    if view.completed_at is not None:
        return None
    if source_request_id and view.source_request_id != source_request_id:
        return None
    return view


@router.get("/signup")
def signup_get(request: Request):
    config = request.app.state.config
    if _signup_disabled(request):
        target = "/login"
        raw_return = request.query_params.get("return_to", "")
        if raw_return:
            try:
                local = signup.validate_return_to(raw_return)
            except signup.IdentityError:
                local = ""
            if local:
                target += "?" + urlencode({"return_to": local})
        response = _redirect(target)
        return response
    return_to = _local_continuation(request.query_params.get("return_to", ""))
    csrf, created = _pre_session_csrf(config, request)
    response = _page(
        request, _signup_start_data(csrf, return_to=return_to)
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/signup")
async def signup_start(request: Request):
    app = request.app.state
    config = app.config
    if _signup_disabled(request):
        return _signup_disabled_error(request)
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request. Reload the page and try again.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _signup_start_data(
                csrf, error="Invalid form. Reload the page and try again."
            ),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    raw = form.get("email", "").strip()
    return_to = _local_continuation(form.get("return_to", ""))

    def respond(data, status: int = 200):
        response = _page(request, data, status=status)
        _apply_csrf(config, response, csrf, created)
        return response

    try:
        email = signup.normalize_email(raw)
    except signup.InvalidEmail:
        return respond(
            _signup_start_data(
                csrf, email=raw, return_to=return_to, error="Enter a valid email address."
            ),
            status=422,
        )
    if not _email_allowed(request, email):
        return respond(
            _signup_start_data(
                csrf, email=email, return_to=return_to, error="Too many requests. Try again shortly."
            ),
            status=429,
        )
    try:
        started = await run_in_threadpool(
            signup.create_signup_request,
            app.database,
            email,
            return_to,
            public_signup_enabled=config.public_signup_enabled,
        )
    except signup.ProofTooSoon:
        return respond(
            _signup_start_data(
                csrf,
                email=email,
                return_to=return_to,
                notice="Please wait a moment before requesting another email.",
            )
        )
    except Exception:
        _LOG.error("identity: start signup failed")
        return respond(
            _signup_start_data(
                csrf,
                email=email,
                return_to=return_to,
                error="Easley could not send the signup email. Try again.",
            ),
            status=500,
        )

    max_age = int(config.login_ttl.total_seconds())
    link = f"{config.base_url}/signup/{started.link_token}"
    minutes = int(config.login_ttl.total_seconds() // 60)
    body = (
        "Create your Easley workspace.\n\n"
        "Open this link in the browser where you started signup:\n"
        f"{link}\n\n"
        "Or enter this code there:\n"
        f"{started.code}\n\n"
        f"The link and code expire in {minutes} minutes."
    )
    sent = await _send(request, started.email, "Your Easley signup link", body)
    if not sent:
        response = _page(
            request,
            _signup_check_email_data(
                csrf,
                email=started.email,
                return_to=started.return_to,
                error=(
                    "Easley could not confirm that the signup email was sent. "
                    "Check your inbox. If it does not arrive, wait a minute and "
                    "start again."
                ),
            ),
            status=502,
        )
    else:
        response = _page(
            request,
            _signup_check_email_data(
                csrf, email=started.email, return_to=started.return_to
            ),
        )
    _apply_csrf(config, response, csrf, created)
    write_cookie(config, response, "easley_signup", started.request_id, max_age)
    write_cookie(
        config, response, "easley_signup_bind", started.browser_binding, max_age
    )
    return response


@router.get("/signup/setup")
async def signup_setup_get(request: Request):
    app = request.app.state
    config = app.config
    if _signup_disabled(request):
        return _signup_disabled_redirect(request, clear=True)
    setup_token = read_cookie(config, request, "easley_signup_setup")
    binding = read_cookie(config, request, "easley_signup_bind")
    if not setup_token or not binding:
        response = _error_page(
            request,
            200,
            "Your setup session is missing or expired. Start signup again to verify your email.",
        )
        _clear_signup_cookies(config, response)
        return response
    try:
        setup = await run_in_threadpool(
            signup.read_signup_setup,
            app.database,
            setup_token,
            binding,
            public_signup_enabled=config.public_signup_enabled,
        )
    except signup.WrongBrowser:
        return _error_page(
            request,
            200,
            "Open this setup in the same browser where you started signup. Start again if you no longer have it.",
        )
    except (signup.SetupNotFound, signup.SetupExpired):
        response = _error_page(
            request,
            200,
            "Your setup session expired. Start signup again to verify your email.",
        )
        _clear_signup_cookies(config, response)
        return response
    except Exception:
        _LOG.error("identity: load signup setup failed")
        return _error_page(
            request, 500, "Easley could not load this signup. Try again."
        )
    if setup.completed_at is not None:
        response = _page(
            request,
            SignupErrorData(
                message="Your workspace has already been created. Sign in to open it.",
                return_to=setup.return_to,
            ),
        )
        _clear_signup_cookies(config, response)
        return response
    csrf = read_cookie(config, request, "easley_signup_csrf")
    if not csrf:
        response = _error_page(
            request,
            200,
            "Your setup session is missing its form token. Start signup again to verify your email.",
        )
        _clear_signup_cookies(config, response)
        return response
    return await _signup_setup_page(request, setup, csrf)


@router.post("/signup/setup")
async def signup_setup_post(request: Request):
    app = request.app.state
    config = app.config
    if _signup_disabled(request):
        return _signup_disabled_error(request)
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request. Reload the page and try again.")
    setup_token = read_cookie(config, request, "easley_signup_setup")
    binding = read_cookie(config, request, "easley_signup_bind")
    setup_csrf = read_cookie(config, request, "easley_signup_csrf")
    if not setup_token or not binding or not setup_csrf:
        response = _error_page(
            request,
            200,
            "Your setup session is missing or expired. Start signup again to verify your email.",
        )
        _clear_signup_cookies(config, response)
        return response
    if not hmac.compare_digest(
        setup_csrf.encode(), form.get("csrf", "").encode()
    ):
        return _error_page(request, 403, "Invalid form. Reload the page and try again.")
    try:
        setup = await run_in_threadpool(
            signup.read_signup_setup,
            app.database,
            setup_token,
            binding,
            public_signup_enabled=config.public_signup_enabled,
        )
    except signup.WrongBrowser:
        return _error_page(
            request,
            200,
            "Open this setup in the same browser where you started signup. Start again if you no longer have it.",
        )
    except (signup.SetupNotFound, signup.SetupExpired):
        response = _error_page(
            request,
            200,
            "Your setup session expired. Start signup again to verify your email.",
        )
        _clear_signup_cookies(config, response)
        return response
    except Exception:
        _LOG.error("identity: load signup setup failed")
        return _error_page(
            request, 500, "Easley could not load this signup. Try again."
        )

    name = form.get("workspace_name", "").strip()
    proceed = form.get("proceed", "") == "1"
    try:
        completion = await run_in_threadpool(
            signup.complete_signup,
            app.database,
            setup_token,
            binding,
            setup_csrf,
            name,
            proceed_despite_invitation=proceed,
            public_signup_enabled=config.public_signup_enabled,
        )
    except Exception as exc:
        return await _signup_setup_error(request, setup, setup_csrf, name, exc)

    if completion.already_completed:
        response = _page(
            request,
            SignupErrorData(
                message="Your workspace has already been created. Sign in to open it.",
                return_to=setup.return_to,
            ),
        )
        _clear_signup_cookies(config, response)
        return response
    response = _redirect(
        _local_continuation(completion.return_to) or "/dashboard/?welcome=1"
    )
    max_age = int(config.session_ttl.total_seconds())
    write_cookie(config, response, "easley_session", completion.session_token, max_age)
    write_cookie(
        config, response, "easley_csrf", completion.csrf_token, max_age, http_only=False
    )
    _clear_signup_cookies(config, response)
    return response


async def _signup_setup_error(request, setup, setup_csrf, name, exc):
    app = request.app.state
    config = app.config

    async def re_render(status: int, message: str):
        return await _signup_setup_page(
            request, setup, setup_csrf, name=name, error=message, status=status,
        )

    if isinstance(exc, signup.InvitationPending):
        return await re_render(
            200,
            "Confirm that you want a personal workspace before continuing. "
            "The pending invitation is not accepted automatically.",
        )
    if isinstance(exc, signup.WorkspaceNameInvalid):
        return await re_render(
            422,
            "Enter a workspace name with 4 to 60 allowed characters, including "
            "at least one letter or number.",
        )
    if isinstance(exc, signup.WorkspaceNameUnavailable):
        return await re_render(
            409, "That workspace name is already taken. Choose another name."
        )
    if isinstance(exc, signup.AccountExists):
        csrf, created = _pre_session_csrf(config, request)
        response = _page(
            request,
            _sign_in_data(
                csrf,
                email=setup.email,
                return_to=setup.return_to,
                error=(
                    "This email already has an Easley account. Sign in with your "
                    "usual method to continue."
                ),
            ),
        )
        _apply_csrf(config, response, csrf, created)
        _clear_signup_cookies(config, response)
        return response
    if isinstance(exc, signup.WrongBrowser):
        return _error_page(
            request,
            200,
            "Open this setup in the same browser where you started signup. Start again if you no longer have it.",
        )
    if isinstance(exc, (signup.SetupExpired, signup.SetupNotFound)):
        response = _error_page(
            request,
            200,
            "Your setup session expired. Start signup again to verify your email.",
        )
        _clear_signup_cookies(config, response)
        return response
    if isinstance(exc, signup.InvalidCSRF):
        return _error_page(request, 403, "Invalid form. Reload the page and try again.")
    _LOG.error("identity: complete signup failed")
    return _error_page(
        request, 500, "Easley could not create the workspace. Try again."
    )


@router.post("/signup/code")
async def signup_code(request: Request):
    app = request.app.state
    config = app.config
    if _signup_disabled(request):
        return _signup_disabled_error(request)
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request. Reload the page and try again.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _signup_start_data(
                csrf, error="Invalid form. Reload the page and try again."
            ),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    plain_id = read_cookie(config, request, "easley_signup")
    if not plain_id:
        if await _live_setup(request, ""):
            return _redirect("/signup/setup")
        response = _error_page(
            request,
            200,
            "Your signup attempt expired. Start signup again for a new link and code.",
        )
        _apply_csrf(config, response, csrf, created)
        return response
    binding = read_cookie(config, request, "easley_signup_bind")
    request_view = await run_in_threadpool(
        _signup_request_by_id, app.database, plain_id
    )
    email = request_view.email if request_view is not None else ""
    return_to = request_view.return_to if request_view is not None else ""
    if request_view is not None and await _live_setup(request, request_view.id):
        return _redirect("/signup/setup")

    def render_check(message: str, status: int = 200):
        response = _page(
            request,
            _signup_check_email_data(
                csrf, email=email, return_to=return_to, error=message
            ),
            status=status,
        )
        _apply_csrf(config, response, csrf, created)
        return response

    if not binding:
        return render_check(
            "Enter this code in the browser where you started signup."
        )
    try:
        verified = await run_in_threadpool(
            signup.verify_signup_code,
            app.database,
            plain_id,
            form.get("code", ""),
            binding,
            public_signup_enabled=config.public_signup_enabled,
        )
    except Exception as exc:
        if isinstance(exc, signup.CodeMismatch):
            return render_check("Incorrect code.")
        if isinstance(exc, signup.CodeTooMany):
            return render_check(
                "Too many attempts. Start signup again for a new code."
            )
        if isinstance(exc, (signup.CodeExpired, signup.CodeNotFound)):
            if request_view is not None and await _live_setup(request, request_view.id):
                return _redirect("/signup/setup")
            return render_check(
                "This code expired. Start signup again for a new code."
            )
        if isinstance(exc, signup.CodeUsed):
            if request_view is not None and await _live_setup(request, request_view.id):
                return _redirect("/signup/setup")
            return render_check(
                "This signup was already completed. Start signup again if you "
                "need a new one."
            )
        if isinstance(exc, signup.WrongBrowser):
            return render_check(
                "Enter this code in the browser where you started signup."
            )
        if isinstance(exc, signup.AccountExists):
            csrf, created = _pre_session_csrf(config, request)
            response = _page(
                request,
                _sign_in_data(
                    csrf,
                    email=email,
                    return_to=return_to,
                    error=(
                        "This email already has an Easley account. Sign in with "
                        "your usual method to continue."
                    ),
                ),
            )
            _apply_csrf(config, response, csrf, created)
            _clear_signup_cookies(config, response)
            return response
        _LOG.error("identity: verify signup code failed")
        return render_check("Easley could not verify this code. Try again.", status=500)
    return _signup_verified_response(
        config, verified.setup_token, verified.csrf_token, binding
    )


@router.get("/signup/{token}")
async def signup_link_get(request: Request, token: str):
    app = request.app.state
    config = app.config
    if _signup_disabled(request):
        return _signup_disabled_redirect(request)
    csrf, created = _pre_session_csrf(config, request)
    view = await run_in_threadpool(_signup_request_by_token, app.database, token)
    if view is not None and await _live_setup(request, view.id):
        return _redirect("/signup/setup")
    binding = read_cookie(config, request, "easley_signup_bind")
    authorized = bool(
        view is not None
        and binding
        and hmac.compare_digest(
            credentials.hash_secret(binding), view.browser_binding_hash
        )
    )
    email = view.email if authorized and view is not None else ""
    return_to = view.return_to if authorized and view is not None else ""
    if view is None:
        state = "expired"
    elif view.consumed_at is not None:
        state = "used"
    elif not credentials.is_active(view.expires_at, credentials.utcnow()):
        state = "expired"
    elif not authorized:
        state = "browser"
    else:
        state = "confirm"
    response = _page(
        request,
        _signup_link_data(
            csrf, token, state, email=email, return_to=return_to
        ),
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/signup/{token}")
async def signup_link_post(request: Request, token: str):
    app = request.app.state
    config = app.config
    if _signup_disabled(request):
        return _signup_disabled_error(request)
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request. Reload the page and try again.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _signup_start_data(
                csrf, error="Invalid form. Reload the page and try again."
            ),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    view = await run_in_threadpool(_signup_request_by_token, app.database, token)
    if view is not None and await _live_setup(request, view.id):
        return _redirect("/signup/setup")
    binding = read_cookie(config, request, "easley_signup_bind")
    authorized = bool(
        view is not None
        and binding
        and hmac.compare_digest(
            credentials.hash_secret(binding), view.browser_binding_hash
        )
    )

    def render_state(state: str, with_continuation: bool):
        response = _page(
            request,
            _signup_link_data(
                csrf,
                token,
                state,
                email=view.email if with_continuation and view is not None else "",
                return_to=view.return_to if with_continuation and view is not None else "",
            ),
        )
        _apply_csrf(config, response, csrf, created)
        return response

    if not binding:
        return render_state("browser", False)
    try:
        verified = await run_in_threadpool(
            signup.verify_signup_link,
            app.database,
            token,
            binding,
            public_signup_enabled=config.public_signup_enabled,
        )
    except Exception as exc:
        if isinstance(exc, signup.WrongBrowser):
            return render_state("browser", False)
        if isinstance(exc, (signup.LinkExpired, signup.LinkNotFound)):
            return render_state("expired", authorized)
        if isinstance(exc, signup.LinkUsed):
            return render_state("used", authorized)
        if isinstance(exc, signup.AccountExists):
            csrf, created = _pre_session_csrf(config, request)
            response = _page(
                request,
                _sign_in_data(
                    csrf,
                    email=view.email if view is not None else "",
                    return_to=view.return_to if view is not None else "",
                    error=(
                        "This email already has an Easley account. Sign in with "
                        "your usual method to continue."
                    ),
                ),
            )
            _apply_csrf(config, response, csrf, created)
            _clear_signup_cookies(config, response)
            return response
        _LOG.error("identity: verify signup link failed")
        return _error_page(
            request, 500, "Easley could not confirm this signup. Try again."
        )
    return _signup_verified_response(
        config, verified.setup_token, verified.csrf_token, binding
    )


def _signup_verified_response(
    config: Config, setup_token: str, csrf_token: str, binding: str
):
    response = _redirect("/signup/setup")
    max_age = int(signup.SETUP_TTL.total_seconds())
    write_cookie(config, response, "easley_signup_bind", binding, max_age)
    write_cookie(config, response, "easley_signup_setup", setup_token, max_age)
    write_cookie(config, response, "easley_signup_csrf", csrf_token, max_age)
    _clear_cookie(config, response, "easley_signup")
    return response


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------


@router.get("/password-reset")
def password_reset_get(request: Request):
    config = request.app.state.config
    return_to = _local_continuation(request.query_params.get("return_to", ""))
    csrf, created = _pre_session_csrf(config, request)
    response = _page(
        request,
        _password_reset_data(csrf, return_to=return_to),
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/password-reset")
async def password_reset_start(request: Request):
    app = request.app.state
    config = app.config
    form = await _form(request)
    if form is None:
        return _error_page(request, 400, "Bad request. Reload the page and try again.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _password_reset_data(
                csrf, error="Invalid form. Reload the page and try again."
            ),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    raw = form.get("email", "").strip()
    return_to = _local_continuation(form.get("return_to", ""))

    def render_form(status: int, message: str):
        response = _page(
            request,
            _password_reset_data(
                csrf, email=raw, return_to=return_to, error=message
            ),
            status=status,
        )
        _apply_csrf(config, response, csrf, created)
        return response

    try:
        email = signup.normalize_email(raw)
    except signup.InvalidEmail:
        return render_form(422, "Enter a valid email address.")
    if not _email_allowed(request, email):
        return render_form(429, "Too many requests. Try again shortly.")
    delivery = None
    try:
        delivery = await run_in_threadpool(
            passwords.start_password_reset, app.database, email, return_to
        )
    except signup.ProofTooSoon:
        pass
    except Exception:
        _LOG.error("identity: start password reset failed")
    if delivery is not None:
        link = f"{config.base_url}/password-reset/{delivery.token}"
        minutes = int(passwords.PASSWORD_RESET_TTL.total_seconds() // 60)
        body = (
            "Reset your Easley password.\n\n"
            "Open this link to choose a new password:\n"
            f"{link}\n\n"
            f"The link expires in {minutes} minutes and can be used once. If you "
            "did not request this, ignore this email; your password has not "
            "changed.\n\nAfter you reset your password, your other sessions are "
            "signed out and connected AI clients need to reconnect."
        )
        queue = getattr(app, "queue_password_reset", None)
        if queue is None:
            _LOG.error("identity: password-reset queue is not configured")
        else:
            queue(Message(delivery.email, "Reset your Easley password", body))
    response = _page(
        request,
        _password_reset_data(
            csrf, email=email, return_to=return_to, sent=True
        ),
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.get("/password-reset/{token}")
async def password_reset_link_get(request: Request, token: str):
    app = request.app.state
    config = app.config
    csrf, created = _pre_session_csrf(config, request)
    try:
        reset = await run_in_threadpool(
            passwords.password_reset_request, app.database, token
        )
    except passwords.PasswordResetUnavailable:
        response = _page(
            request,
            _password_reset_link_data(csrf, token, "unavailable"),
        )
        _apply_csrf(config, response, csrf, created)
        return response
    except Exception:
        _LOG.error("identity: load password reset failed")
        return _error_page(
            request, 500, "Easley could not load this password reset. Try again."
        )
    response = _page(
        request,
        _password_reset_link_data(
            csrf,
            token,
            "form",
            email=reset.email,
            return_to=reset.return_to,
        ),
    )
    _apply_csrf(config, response, csrf, created)
    return response


@router.post("/password-reset/{token}")
async def password_reset_link_post(request: Request, token: str):
    app = request.app.state
    config = app.config
    form = await _form(request, _SMALL_FORM)
    if form is None:
        return _error_page(request, 400, "Bad request. Reload the page and try again.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        response = _page(
            request,
            _password_reset_link_data(
                csrf,
                token,
                "form",
                error="Invalid form. Reload the page and try again.",
            ),
            status=403,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    try:
        reset = await run_in_threadpool(
            passwords.password_reset_request, app.database, token
        )
    except passwords.PasswordResetUnavailable:
        response = _page(
            request,
            _password_reset_link_data(csrf, token, "unavailable"),
        )
        _apply_csrf(config, response, csrf, created)
        return response
    except Exception:
        _LOG.error("identity: load password reset failed")
        return _error_page(
            request, 500, "Easley could not load this password reset. Try again."
        )

    def render_form(status: int, message: str):
        response = _page(
            request,
            _password_reset_link_data(
                csrf,
                token,
                "form",
                email=reset.email,
                return_to=reset.return_to,
                error=message,
            ),
            status=status,
        )
        _apply_csrf(config, response, csrf, created)
        return response

    plain = form.get("password", "")
    if not hmac.compare_digest(
        plain.encode("utf-8"), form.get("password_confirm", "").encode("utf-8")
    ):
        return render_form(422, "Passwords do not match.")
    identity = await run_in_threadpool(
        current_identity, app.database, config, request
    )
    try:
        result = await run_in_threadpool(
            passwords.complete_password_reset, app.database, token, plain
        )
    except passwords.PasswordLength:
        return render_form(
            422,
            "Choose a password with at least 8 characters and at most 1024 bytes.",
        )
    except passwords.PasswordBusy:
        return render_form(429, "Too many attempts. Try again shortly.")
    except passwords.PasswordResetUnavailable:
        response = _page(
            request,
            _password_reset_link_data(csrf, token, "unavailable"),
        )
        _apply_csrf(config, response, csrf, created)
        return response
    except Exception:
        _LOG.error("identity: complete password reset failed")
        return _error_page(request, 500, "Easley could not reset your password. Try again.")
    return_to = result.return_to
    reconnect = False
    if _oauth_continuation(return_to):
        return_to = ""
        reconnect = True
    same_user = identity is not None and identity.user.id == result.user_id
    response_csrf = "" if same_user else csrf
    response = _page(
        request,
        _password_reset_link_data(
            response_csrf,
            token,
            "done",
            return_to=return_to,
            reconnect=reconnect,
        ),
    )
    if same_user:
        _clear_cookie(config, response, "easley_session")
        _clear_cookie(config, response, "easley_csrf")
    else:
        _apply_csrf(config, response, csrf, created)
    return response


# ---------------------------------------------------------------------------
# Invitations
# ---------------------------------------------------------------------------


def _valid_invite_token(token: str) -> bool:
    return len(token) == 64 and all(char in "0123456789abcdef" for char in token)


def _invite_page(
    request: Request,
    token: str,
    invite,
    workspace,
    csrf: str,
    created: bool,
    *,
    state: str = "form",
    email: str = "",
    error: str = "",
    notice: str = "",
    status: int = 200,
    binding: str | None = None,
    clear_binding: bool = False,
) -> HTMLResponse:
    config = request.app.state.config
    locked = state != "code" and bool(invite.email)
    response = _page(
        request,
        _invite_data(
            csrf,
            token,
            state,
            email=email,
            workspace_name=workspace.name,
            owner_email=workspace.owner_email,
            personal=workspace.kind == "personal",
            error=error,
            notice=notice,
            locked_email=locked,
        ),
        status=status,
    )
    _apply_csrf(config, response, csrf, created)
    if binding is not None:
        write_cookie(
            config,
            response,
            "easley_invite_bind",
            binding,
            int(invites.INVITE_PROOF_TTL.total_seconds()),
        )
    elif clear_binding:
        _clear_cookie(config, response, "easley_invite_bind")
    return response


@router.get("/invite/{token}")
async def invite_get(request: Request, token: str):
    app = request.app.state
    config = app.config
    csrf, created = _pre_session_csrf(config, request)
    if not _valid_invite_token(token):
        response = _page(
            request,
            _invite_data(csrf, token, "unavailable"),
            status=410,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    try:
        invite = await run_in_threadpool(
            invites.read_beta_invite, app.database, token
        )
        workspace = await run_in_threadpool(
            _workspace_view, app.database, invite.workspace_id
        )
    except invites.InviteUnavailable:
        response = _page(
            request,
            _invite_data(csrf, token, "unavailable"),
            status=410,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    except Exception:
        _LOG.error("identity: load invitation failed")
        return _error_page(
            request, 500, "Easley could not load the invitation. Try again."
        )
    if workspace is None:
        response = _page(
            request,
            _invite_data(csrf, token, "unavailable"),
            status=410,
        )
        _apply_csrf(config, response, csrf, created)
        return response
    return _invite_page(
        request, token, invite, workspace, csrf, created,
        state="form", email=invite.email,
    )


async def _invite_start_verification(
    request: Request,
    token: str,
    invite,
    workspace,
    form: dict[str, str],
    csrf: str,
    created: bool,
):
    app = request.app.state
    raw_email = (form.get("email") or form.get("claimant_email") or "").strip()
    if not raw_email:
        raw_email = invite.email or ""
    try:
        email = invites.normalize_invite_email(raw_email)
    except (signup.InvalidEmail, signup.IdentityError):
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=raw_email, error="Enter a valid email address.", status=422,
        )
    if not _email_allowed(request, email):
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=email, error="Too many requests. Try again shortly.", status=429,
        )
    binding = credentials.new_token()
    try:
        proof = await run_in_threadpool(
            invites.start_invite_verification,
            app.database,
            token,
            email,
            binding,
        )
    except invites.InviteEmailMismatch:
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=raw_email,
            error="Enter the email address this invitation is for.",
            status=422,
        )
    except invites.InviteDomainMismatch:
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=raw_email,
            error="Enter a work email address at this workspace's admitted domain.",
            status=422,
        )
    except signup.ProofTooSoon:
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=raw_email,
            error="Please wait a moment before requesting another verification email.",
            status=429,
        )
    except signup.InvalidEmail:
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=raw_email, error="Enter a valid email address.", status=422,
        )
    except invites.InviteUnavailable:
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            email=raw_email,
            error="This invitation is no longer available for this email address.",
            status=409,
        )
    except Exception:
        _LOG.error("identity: start invitation verification failed")
        return _error_page(
            request, 500, "Easley could not send the verification code. Try again."
        )
    minutes = int(invites.INVITE_PROOF_TTL.total_seconds() // 60)
    body = (
        f"Verify your email to join the Easley workspace “{workspace.name}”.\n\n"
        "Enter this code where you opened the invitation:\n"
        f"{proof.code}\n\n"
        f"The code expires in {minutes} minutes. It only works in the browser "
        "where you opened the invitation. If you did not request this, ignore "
        "this email."
    )
    sent = await _send(
        request, proof.email, "Your Easley verification code", body
    )
    if not sent:
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            state="code", email=proof.email,
            error=(
                "Easley could not confirm that the verification email was sent. "
                "Check your inbox, or return to the invitation and try again."
            ),
            status=502,
            binding=binding,
        )
    return _invite_page(
        request, token, invite, workspace, csrf, created,
        state="code", email=proof.email,
        notice=(
            f"We sent a verification code to {proof.email}. It expires in "
            f"{minutes} minutes."
        ),
        binding=binding,
    )


async def _invite_accept(
    request: Request,
    token: str,
    invite,
    workspace,
    form: dict[str, str],
    csrf: str,
    created: bool,
):
    app = request.app.state
    config = app.config
    raw_email = (form.get("email") or form.get("claimant_email") or "").strip()
    if not raw_email:
        raw_email = invite.email or ""
    code = (
        form.get("code") or form.get("verification_code") or ""
    ).strip()
    binding = read_cookie(config, request, "easley_invite_bind")

    def fail(status: int, message: str, *, state: str = "code"):
        return _invite_page(
            request, token, invite, workspace, csrf, created,
            state=state, email=raw_email, error=message, status=status,
        )

    if not binding:
        return fail(422, "Verify your email address first.", state="form")
    try:
        email = invites.normalize_invite_email(raw_email)
    except (signup.InvalidEmail, signup.IdentityError):
        return fail(422, "Enter a valid email address.", state="form")
    if not _password_allowed(request, config, email):
        return fail(429, "Too many attempts. Try again shortly.")
    plain = form.get("password", "")
    confirmation = (
        form.get("password_confirm")
        if "password_confirm" in form
        else form.get("confirm_password", "")
    )
    if not hmac.compare_digest(
        plain.encode("utf-8"), confirmation.encode("utf-8")
    ):
        return fail(422, "Passwords do not match.")
    try:
        signed_in = await run_in_threadpool(
            invites.accept_beta_invite,
            app.database,
            token,
            plain,
            email=email,
            code=code,
            browser_binding=binding,
        )
    except passwords.PasswordLength:
        return fail(
            422,
            "Choose a password with at least 8 characters and at most 1024 bytes.",
        )
    except passwords.PasswordBusy:
        return fail(429, "Too many attempts. Try again shortly.")
    except invites.InviteCodeMismatch:
        return fail(422, "Incorrect verification code.")
    except invites.InviteCodeTooMany:
        return fail(
            429,
            "Too many attempts for this code. Return to the invitation and "
            "request a new code.",
        )
    except invites.InviteProofExpired:
        return fail(
            422,
            "This verification code expired. Send a new code.",
            state="form",
        )
    except invites.InviteProofRequired:
        return fail(422, "Verify your email address first.", state="form")
    except invites.InviteWrongBrowser:
        return fail(
            422,
            "Open this invitation in the same browser where you requested the "
            "code and try again.",
            state="form",
        )
    except invites.InviteEmailMismatch:
        return fail(
            422,
            "Enter the email address this invitation is for.",
            state="form",
        )
    except invites.InviteDomainMismatch:
        return fail(
            422,
            "Enter a work email address at this workspace's admitted domain.",
            state="form",
        )
    except signup.MembershipConflict:
        return fail(
            409,
            "That email already belongs to another workspace.",
            state="form",
        )
    except signup.MemberLimitReached as exc:
        return fail(
            409,
            f"This workspace has reached its member limit of {exc.limit}. Ask an "
            "Easley administrator to check its capacity.",
        )
    except invites.InviteUnavailable:
        return _invite_unavailable(config, request, token)
    except signup.MemberRemoved:
        return _invite_unavailable(config, request, token)
    except Exception:
        _LOG.error("identity: accept invitation failed")
        return _error_page(
            request, 500, "Easley could not create your account. Try again."
        )
    response = _finish_sign_in(config, request, signed_in)
    _clear_cookie(config, response, "easley_invite_bind")
    return response


@router.post("/invite/{token}")
@router.post("/invite/{token}/verify")
@router.post("/invite/{token}/accept")
async def invite_post(request: Request, token: str):
    app = request.app.state
    config = app.config
    if not _valid_invite_token(token):
        return _invite_unavailable(config, request, token)
    try:
        invite = await run_in_threadpool(
            invites.read_beta_invite, app.database, token
        )
        workspace = await run_in_threadpool(
            _workspace_view, app.database, invite.workspace_id
        )
    except invites.InviteUnavailable:
        return _invite_unavailable(config, request, token)
    except Exception:
        _LOG.error("identity: load invitation failed")
        return _error_page(
            request, 500, "Easley could not load the invitation. Try again."
        )
    if workspace is None:
        return _invite_unavailable(config, request, token)
    form = await _form(request, _SMALL_FORM)
    if form is None:
        return _error_page(request, 400, "Bad request.")
    csrf, created = _pre_session_csrf(config, request)
    if not _csrf_matches(config, request, form):
        accepting = (
            form.get("step") == "accept"
            or bool(form.get("code"))
            or bool(form.get("password"))
        )
        response = _invite_page(
            request, token, invite, workspace, csrf, created,
            state="code" if accepting and form.get("email") else "form",
            email=(form.get("email") or "").strip(),
            error="Invalid form. Reload the page and try again.",
            status=403,
        )
        return response
    accepting = (
        form.get("step") == "accept"
        or bool(form.get("code"))
        or bool(form.get("password"))
    )
    if accepting:
        return await _invite_accept(
            request, token, invite, workspace, form, csrf, created
        )
    return await _invite_start_verification(
        request, token, invite, workspace, form, csrf, created
    )


def _invite_unavailable(config: Config, request: Request, token: str):
    csrf, created = _pre_session_csrf(config, request)
    response = _page(
        request, _invite_data(csrf, token, "unavailable"), status=410
    )
    _apply_csrf(config, response, csrf, created)
    _clear_cookie(config, response, "easley_invite_bind")
    return response
