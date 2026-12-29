import httpx
import pytest

from easley_core.domains import (
    Cloudflare,
    CloudflareConfig,
    Code,
    Problem,
)
from easley_core.domains.provider import RegistrationRequest


def test_cloudflare_uncertain_create_fails_closed_without_leaking_token():
    token = "private-provider-token"
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        return httpx.Response(
            200,
            content=b"not-json " + token.encode("ascii"),
        )

    config = CloudflareConfig(
        zone_id="0123456789abcdef0123456789abcdef",
        api_token=token,
        base_url="https://api.cloudflare.test/client/v4",
        transport=httpx.MockTransport(handler),
        max_attempts=3,
        sleep=lambda _: None,
    )
    provider = Cloudflare(config)
    try:
        with pytest.raises(Problem) as caught:
            provider.create(RegistrationRequest("example.com"))
    finally:
        provider.close()

    error = caught.value
    assert error.code is Code.PROVIDER_AMBIGUOUS
    assert not error.temporary
    assert calls == ["POST"]
    assert token not in str(error)
    assert token not in repr(config)
