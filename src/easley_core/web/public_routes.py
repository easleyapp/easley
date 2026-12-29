"""Serve public pages and static assets."""

import hashlib

from fastapi import APIRouter, Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

from ..identity.browser_routes import _apply_csrf, _pre_session_csrf
from ..identity.http import current_identity
from .assets import asset
from .context import HomepageData
from .homepage import homepage_ja_chrome
from .renderer import COMPARISON_PAGE, IT_PAGE, PRICING_PAGE, WORKFLOWS_PAGE, ProductPage

router = APIRouter()
_READ = ["GET", "HEAD"]


def _signed_in(request: Request) -> bool:
    state = request.app.state
    return current_identity(state.database, state.config, request) is not None


@router.api_route("/", methods=_READ)
@router.api_route("/ja", methods=_READ)
def homepage(request: Request) -> HTMLResponse:
    state = request.app.state
    csrf, created = _pre_session_csrf(state.config, request)
    signed_in = _signed_in(request)
    if request.url.path == "/ja":
        body = state.renderer.homepage_ja(HomepageData(
            chrome=homepage_ja_chrome(state.config.base_url),
            csrf_token=csrf,
            signed_in=signed_in,
            signup_enabled=state.config.public_signup_enabled,
        ))
    else:
        body = state.renderer.marketing_home(
            state.config.base_url, csrf, signed_in,
            signup_enabled=state.config.public_signup_enabled,
        )
    response = HTMLResponse(body)
    _apply_csrf(state.config, response, csrf, created)
    return response


@router.api_route("/new/", methods=_READ)
def landing_preview(request: Request) -> HTMLResponse:
    return HTMLResponse(
        request.app.state.renderer.landing_preview(
            _signed_in(request),
            signup_enabled=request.app.state.config.public_signup_enabled,
        ),
        headers={"X-Robots-Tag": "noindex, nofollow"},
    )


def _redirect_path(request: Request, path: str) -> RedirectResponse:
    if request.url.query:
        path += "?" + request.url.query
    return RedirectResponse(path, status_code=308)


@router.api_route("/new", methods=_READ)
def old_preview_path(request: Request) -> RedirectResponse:
    return _redirect_path(request, "/new/")


def _register_product(page: ProductPage) -> None:
    def show(request: Request) -> HTMLResponse:
        state = request.app.state
        return HTMLResponse(state.renderer.product_page(
            page, state.config.base_url, _signed_in(request),
            signup_enabled=state.config.public_signup_enabled,
        ))

    def redirect(request: Request) -> RedirectResponse:
        return _redirect_path(request, page.path)

    router.add_api_route(page.path, show, methods=_READ)
    router.add_api_route(page.path + "/", redirect, methods=_READ)
    if page in (IT_PAGE, COMPARISON_PAGE):
        router.add_api_route("/new" + page.path, redirect, methods=_READ)
        router.add_api_route("/new" + page.path + "/", redirect, methods=_READ)


for product in (PRICING_PAGE, IT_PAGE, COMPARISON_PAGE, WORKFLOWS_PAGE):
    _register_product(product)


@router.api_route("/ja/", methods=_READ)
def old_japanese_path(request: Request) -> RedirectResponse:
    return _redirect_path(request, "/ja")


@router.api_route("/robots.txt", methods=_READ)
def robots(request: Request) -> PlainTextResponse:
    base_url = request.app.state.config.base_url
    return PlainTextResponse(f"User-agent: *\nAllow: /\n\nSitemap: {base_url}/sitemap.xml\n")


@router.api_route("/sitemap.xml", methods=_READ)
def sitemap(request: Request) -> Response:
    state = request.app.state
    return Response(state.renderer.sitemap(state.config.base_url), media_type="application/xml")


@router.api_route("/favicon.png", methods=_READ)
def favicon(request: Request) -> Response:
    return static_asset(request, "favicon.png")


@router.api_route("/static/{name:path}", methods=_READ)
def static_asset(request: Request, name: str) -> Response:
    if any(piece.startswith(".") for piece in name.split("/")):
        return PlainTextResponse("Not found\n", 404)
    public_asset = asset(name)
    if public_asset is None:
        return PlainTextResponse("Not found\n", 404)
    data, media_type = public_asset
    etag = f'"{hashlib.sha256(data).hexdigest()}"'
    headers = {"Cache-Control": "public, max-age=0, must-revalidate", "ETag": etag}
    validators = request.headers.get("if-none-match", "").split(",")
    if any(value.strip().removeprefix("W/") in (etag, "*") for value in validators):
        return Response(status_code=304, headers=headers)
    return Response(data, media_type=media_type, headers=headers)
