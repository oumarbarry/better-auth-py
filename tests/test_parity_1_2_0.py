"""Core parity with better-auth v1.7.32 (1.2.0)."""

import httpx

from better_auth.config import OnAPIError
from conftest import make_client, sign_up
from test_oauth_machinery import VERIFIED, _make_account, gh_auth

# --- a refresh failure keeps its cause server side (TS 02b3578af) ----------------------


async def test_refresh_failure_keeps_the_provider_error_as_cause():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="Bad Gateway")

    for path in ("/api/auth/refresh-token", "/api/auth/get-access-token"):
        seen: list[BaseException] = []

        async def on_error(error, request):
            seen.append(error)

        auth = gh_auth(
            VERIFIED,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            on_api_error=OnAPIError(on_error=on_error),
        )
        async with make_client(auth) as client:
            signup = await sign_up(client)
            await _make_account(auth, signup["user"]["id"])
            r = await client.post(path, json={"accountId": "acc1"})
        assert r.status_code == 400, r.text
        assert seen and seen[-1].__cause__ is not None, path


# --- compact cookie cache: JSON.stringify text, verified exactly (TS 9ec7f6cf1) ---------


def _ts_compact_value(auth, name: str, **dumps_kwargs) -> str:
    """A compact cache as a TS server writes it: JSON.stringify keeps non-ASCII raw."""
    import json
    import time

    from better_auth.crypto import b64url_encode_nopad, sign_hmac_b64url
    from test_cookie_cache import _session_user

    session, user = _session_user()
    payload = json.loads(
        json.dumps(
            {"session": session, "user": {**user, "name": name}, "updatedAt": 1, "version": "1"},
            default=lambda d: d.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        )
    )
    expires_at = int(time.time() * 1000) + 60_000

    def stringify(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    signature = sign_hmac_b64url(auth.secret, stringify({**payload, "expiresAt": expires_at}))
    envelope = {"session": payload, "expiresAt": expires_at, "signature": signature}
    text = json.dumps(envelope, ensure_ascii=False, **({"separators": (",", ":")} | dumps_kwargs))
    return b64url_encode_nopad(text.encode())


async def test_compact_cache_from_ts_with_a_non_ascii_name_verifies():
    from better_auth.cookie_cache import get_cookie_cache
    from test_cookie_cache import _cached_auth, _request_with_cache

    auth = _cached_auth()
    cached = get_cookie_cache(auth, _request_with_cache(auth, _ts_compact_value(auth, "Zoë")))
    assert cached is not None and cached["user"]["name"] == "Zoë"


async def test_compact_cache_written_here_signs_the_raw_utf8_text():
    from better_auth.cookie_cache import make_cache_value
    from better_auth.crypto import b64url_decode_nopad
    from test_cookie_cache import _cached_auth, _session_user

    auth = _cached_auth()
    session, user = _session_user()
    value = make_cache_value(auth, session, {**user, "name": "Zoë"})
    assert '"name":"Zoë"' in b64url_decode_nopad(value).decode()


async def test_compact_cache_text_that_does_not_serialize_back_is_refused():
    from better_auth.cookie_cache import get_cookie_cache
    from test_cookie_cache import _cached_auth, _request_with_cache

    auth = _cached_auth()
    spaced = _ts_compact_value(auth, "Ada", separators=(", ", ": "))
    assert get_cookie_cache(auth, _request_with_cache(auth, spaced)) is None
