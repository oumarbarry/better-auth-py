"""A secret or record made for one flow is useless in another (better-auth v1.7.7, #11494)."""

from datetime import timedelta

import pytest

from better_auth import VerificationOptions
from better_auth.crypto import SecretConfig, derive_purpose_key
from better_auth.plugins_ext.magic_link import MagicLinkPlugin
from better_auth.session import utcnow
from conftest import make_client
from test_oauth_flow_v17 import acme_auth, start, state_of


def _plugin(**options) -> MagicLinkPlugin:
    return MagicLinkPlugin(send_magic_link=lambda data: None, **options)


@pytest.mark.parametrize(
    ("plugin", "verification"),
    [
        (_plugin(), None),
        (_plugin(store_token="hashed"), VerificationOptions(store_identifier="hashed")),
    ],
)
async def test_oauth_state_is_not_a_magic_link(plugin, verification):
    auth = acme_auth(plugins=[plugin], verification=verification)
    async with make_client(auth) as client:
        url = await start(
            client, additionalData={"email": "victim@example.com", "type": "magic-link"}
        )
        r = await client.get("/api/auth/magic-link/verify", params={"token": state_of(url)})
        assert "error=INVALID_TOKEN" in r.headers["location"]
        assert await auth.adapter.find_many("session") == []
        assert await auth.adapter.find_many("user") == []
        # the OAuth sign-in in progress still completes
        done = await client.get(f"/api/auth/callback/acme?code=abc&state={state_of(url)}")
        assert "error" not in done.headers["location"]


async def test_colliding_record_of_another_flow_is_rejected_and_kept():
    auth = acme_auth(plugins=[_plugin(store_token={"type": "custom-hasher", "hash": str})])
    async with make_client(auth) as client:
        for value in ('{"email":"a@b.co"}', '{"type":"magic-link","email":"a@b.co","x":1}', "no"):
            await auth.internal.create_verification_value(
                {
                    "identifier": "magic-link:t",
                    "value": value,
                    "expiresAt": utcnow() + timedelta(minutes=5),
                }
            )
            r = await client.get("/api/auth/magic-link/verify", params={"token": "t"})
            assert "error=INVALID_TOKEN" in r.headers["location"]
            assert await auth.internal.find_verification_value("magic-link:t") is not None
            await auth.internal.delete_verification_by_identifier("magic-link:t")


def test_purpose_key_matches_typescript():
    # node: crypto.hkdfSync("sha256", secret, "better-auth:oauth-encryption:v1",
    #   "better-auth:oauth-proxy-profile:v1", 32)
    vector = "831fea42dcb24716c2a885e528032fc48a962914295069ed2f21c0e27ef9a23c"
    assert derive_purpose_key("better-auth-secret", "oauth-proxy-profile") == vector
    rotated = derive_purpose_key(
        SecretConfig(keys={2: "better-auth-secret"}, current_version=2, legacy_secret="old"),
        "oauth-proxy-profile",
    )
    assert isinstance(rotated, SecretConfig)
    assert rotated.keys == {2: vector}
    assert rotated.current_version == 2
    assert rotated.legacy_secret == derive_purpose_key("old", "oauth-proxy-profile")
