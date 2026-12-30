"""Security fixes of 1.1.3: holes better-auth found after 1.7.30, plus our own."""

import time
import uuid
from typing import Any

import httpx

from better_auth.oauth.verify import verify_id_token
from test_oauth_machinery import _rsa_jwks_and_signer

# --- ID tokens must carry iss/sub/aud/exp/iat (TS 876608da8) ----------------------------


async def _verify(drop: str | None = None, **overrides: Any) -> dict[str, Any] | None:
    jwks, sign = _rsa_jwks_and_signer()
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": "https://idp",
        "aud": "cid",
        "sub": "u1",
        "iat": now,
        "exp": now + 600,
    }
    claims.update(overrides)
    if drop:
        del claims[drop]
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=jwks))
    )
    return await verify_id_token(
        http,
        sign(claims),
        jwks_uri=f"https://idp/{uuid.uuid4().hex}/jwks",
        audience="cid",
        issuers=[],  # even with no issuer pinned, iss must be present
        max_age=300,
    )


async def test_id_token_without_a_required_claim_is_refused():
    assert await _verify() is not None
    for claim in ("iss", "sub", "aud", "exp", "iat"):
        assert await _verify(drop=claim) is None, claim


async def test_id_token_clock_tolerance_is_30_seconds():
    now = int(time.time())
    assert await _verify(exp=now - 20) is not None
    assert await _verify(exp=now - 40) is None
    assert await _verify(iat=now - 320) is not None  # max_age 300 + 20s skew
    assert await _verify(iat=now - 340) is None


async def test_id_token_is_refused_when_no_audience_is_configured():
    jwks, sign = _rsa_jwks_and_signer()
    now = int(time.time())
    token = sign({"iss": "https://idp", "aud": "", "sub": "u1", "iat": now, "exp": now + 600})
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=jwks))
    )
    assert (
        await verify_id_token(
            http, token, jwks_uri="https://idp/noaud/jwks", audience="", issuers=[]
        )
        is None
    )


# --- BETTER_AUTH_SECRETS errors name the position, not the secret (TS 4cdcb1c00) --------


def test_secrets_env_errors_do_not_echo_the_secret():
    import pytest

    from better_auth.crypto import parse_secrets_env

    for env, message in (
        ("1:ok,hunter2-secret", "entry at position 2"),
        ("hunter2:secret", "entry at position 1"),
    ):
        with pytest.raises(ValueError) as error:
            parse_secrets_env(env)
        assert "hunter2" not in str(error.value)
        assert message in str(error.value)
