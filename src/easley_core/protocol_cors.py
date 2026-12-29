"""CORS policy for control protocol endpoints only."""

from fastapi import Request, Response
from fastapi.responses import PlainTextResponse

from .config import Config

_PATHS = {
    "/mcp",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-protected-resource/api",
    "/.well-known/oauth-authorization-server",
    "/oauth/register",
    "/oauth/token",
}
_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
_REQUEST_HEADERS = (
    "Accept", "Authorization", "Content-Type", "Last-Event-ID",
    "Mcp-Protocol-Version", "Mcp-Session-Id", "X-Request-Id",
)
_ALLOWED_HEADER_NAMES = frozenset(header.lower() for header in _REQUEST_HEADERS)
_EXPOSE = "Location, Mcp-Protocol-Version, Mcp-Session-Id, WWW-Authenticate, X-Request-Id"


async def protocol_cors(request: Request, call_next, config: Config) -> Response:
    path = request.url.path
    if path not in _PATHS and path != "/api/v1" and not path.startswith("/api/v1/"):
        return await call_next(request)
    origins = request.headers.getlist("Origin")
    origin = origins[0] if len(origins) == 1 else ""
    allowed = bool(origin) and origin in config.protocol_allowed_origins
    if request.method == "OPTIONS" and origins:
        vary = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
        if not allowed:
            return PlainTextResponse("origin not allowed\n", 403, headers={"Vary": vary})
        if request.headers.get("Access-Control-Request-Method") not in _METHODS:
            return PlainTextResponse(
                "method not allowed\n", 405, headers={"Vary": vary, "Allow": ", ".join(_METHODS)}
            )
        requested_headers = {
            name.strip().lower()
            for value in request.headers.getlist("Access-Control-Request-Headers")
            for name in value.split(",")
            if name.strip()
        }
        if not requested_headers <= _ALLOWED_HEADER_NAMES:
            return PlainTextResponse("request header not allowed\n", 403, headers={"Vary": vary})
        return Response(
            status_code=204,
            headers={
                "Vary": vary,
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Methods": ", ".join(_METHODS),
                "Access-Control-Allow-Headers": ", ".join(_REQUEST_HEADERS),
                "Access-Control-Max-Age": "600",
            },
        )
    if path == "/mcp" and origins and not (allowed or origin == config.base_url):
        return PlainTextResponse("origin not allowed\n", 403, headers={"Vary": "Origin"})
    response = await call_next(request)
    response.headers.add_vary_header("Origin")
    if allowed:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Expose-Headers"] = _EXPOSE
    return response
