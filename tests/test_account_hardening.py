"""Account takeover and revocation regressions fixed in 1.1.1."""

from typing import Any

import pytest

from better_auth import EmailAndPassword, MemoryAdapter, MemorySecondaryStorage
from better_auth.adapters.base import Where
from better_auth.config import CookieCache, EmailVerification, RateLimit, SessionOptions
from better_auth.crypto import sign_email_verification_token
from better_auth.origin import matches_origin_pattern
from better_auth.plugins_ext.admin import AdminPlugin
from better_auth.plugins_ext.device_authorization import DeviceAuthorizationPlugin
from better_auth.plugins_ext.email_otp import EmailOTPPlugin
from better_auth.plugins_ext.organization import OrganizationPlugin
from better_auth.plugins_ext.phone_number import PhoneNumberPlugin
from better_auth.schema import Field
from better_auth.types import APIError
from conftest import SIGNUP, make_auth, make_client, sign_up

BASE = "/api/auth"


async def _signed_in(client: Any) -> bool:
    return (await client.get(f"{BASE}/get-session")).json() is not None


# --- secondary storage must not shelter sessions from revocation -----------------------


async def test_ban_revokes_sessions_with_secondary_storage():
    auth = make_auth(plugins=[AdminPlugin()], secondary_storage=MemorySecondaryStorage())
    async with make_client(auth) as admin, make_client(auth) as bob:
        boss = await sign_up(admin, email="boss@x.co")
        await auth.adapter.update("user", [Where("id", boss["user"]["id"])], {"role": "admin"})
        user_id = (await sign_up(bob, email="bob@x.co"))["user"]["id"]

        listed = await admin.post(f"{BASE}/admin/list-user-sessions", json={"userId": user_id})
        assert len(listed.json()["sessions"]) == 1
        assert (
            await admin.post(f"{BASE}/admin/ban-user", json={"userId": user_id})
        ).status_code == 200
        assert not await _signed_in(bob)


async def test_device_token_works_with_secondary_storage():
    auth = make_auth(
        plugins=[DeviceAuthorizationPlugin()], secondary_storage=MemorySecondaryStorage()
    )
    async with make_client(auth) as client, make_client(auth) as device:
        await sign_up(client)
        code = (await device.post(f"{BASE}/device/code", json={"client_id": "tv"})).json()
        await client.get(f"{BASE}/device", params={"user_code": code["user_code"]})
        await client.post(f"{BASE}/device/approve", json={"userCode": code["user_code"]})
        token = await device.post(
            f"{BASE}/device/token",
            json={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": code["device_code"],
                "client_id": "tv",
            },
        )
        bearer = {"authorization": f"Bearer {token.json()['access_token']}"}
        session = await device.get(f"{BASE}/get-session", headers=bearer)
        assert session.json()["user"]["email"] == SIGNUP["email"]


async def test_sensitive_routes_ignore_a_cached_session():
    auth = make_auth(session=SessionOptions(cookie_cache=CookieCache(enabled=True)))
    async with make_client(auth) as client:
        await sign_up(client)
        await auth.adapter.delete_many("session", [])
        assert await _signed_in(client)  # the cookie cache still answers
        for path, body in (
            ("change-password", {"currentPassword": SIGNUP["password"], "newPassword": "n" * 12}),
            ("change-email", {"newEmail": "new@x.co"}),
            ("revoke-sessions", {}),
        ):
            assert (await client.post(f"{BASE}/{path}", json=body)).status_code == 401, path


# --- email verification links ----------------------------------------------------------


def _mail_auth(**options: Any):
    sent: list[tuple[str, str]] = []

    async def send(user, url, token):
        sent.append((user["email"], token))

    auth = make_auth(
        email_verification=EmailVerification(
            send_verification_email=send, auto_sign_in_after_verification=True, **options
        )
    )
    return auth, sent


async def test_verification_link_signs_in_once():
    auth, sent = _mail_auth(send_on_sign_up=True)
    async with make_client(auth) as owner, make_client(auth) as a, make_client(auth) as b:
        await sign_up(owner)
        url = f"{BASE}/verify-email?token={sent[0][1]}"
        assert (await a.get(url)).status_code == 200
        assert await _signed_in(a)
        assert (await b.get(url)).json() == {"status": True, "user": None}
        assert not await _signed_in(b)


async def test_change_link_stays_with_its_account_and_opens_no_session():
    auth, _sent = _mail_auth()
    async with make_client(auth) as owner, make_client(auth) as mailbox:
        user = (await sign_up(owner))["user"]
        link = sign_email_verification_token(
            auth.secret,
            SIGNUP["email"],
            update_to="new@x.co",
            extra_payload={"requestType": "change-email-verification", "userId": user["id"]},
        )
        r = await mailbox.get(f"{BASE}/verify-email?token={link}")
        assert r.json()["user"]["email"] == "new@x.co"
        # the current address was never proven, so the new one is not either
        assert r.json()["user"]["emailVerified"] is False
        assert not await _signed_in(mailbox)

        # the address is taken over by somebody else: the old link does not follow it
        await sign_up(mailbox, email=SIGNUP["email"])
        r = await mailbox.get(f"{BASE}/verify-email?token={link}")
        assert r.json()["code"] == "INVALID_TOKEN"


# --- password reset ---------------------------------------------------------------------


async def test_refused_password_keeps_the_reset_link():
    tokens: list[str] = []

    async def send(user, url, token):
        tokens.append(token)

    auth = make_auth(email_and_password=EmailAndPassword(enabled=True, send_reset_password=send))

    async def refuse_weak(password: str, path: str) -> None:
        if password == "password-123":
            raise APIError(400, "PASSWORD_COMPROMISED", "Compromised")

    auth.password_checks.append(refuse_weak)
    async with make_client(auth) as client:
        await sign_up(client)
        await client.post(f"{BASE}/request-password-reset", json={"email": SIGNUP["email"]})

        async def reset(password: str) -> int:
            body = {"token": tokens[0], "newPassword": password}
            return (await client.post(f"{BASE}/reset-password", json=body)).status_code

        assert [
            await reset("password-123"),
            await reset("a-better-one"),
            await reset("again-1234"),
        ] == [
            400,
            200,
            400,
        ]


async def test_look_alike_email_is_not_the_account():
    class Collating(MemoryAdapter):
        """MySQL's default collation: ``\u00ed`` equals ``i``."""

        async def find_one(self, model, where, *, select=None):
            if model == "user" and where[0].field == "email":
                where = [Where("email", where[0].value.replace("\u00ed", "i"))]
            return await super().find_one(model, where, select=select)

    auth = make_auth(adapter=Collating())
    async with make_client(auth) as client:
        await sign_up(client, email="victim@x.co")
    assert await auth.internal.find_user_by_email("Victim@x.co") is not None
    assert await auth.internal.find_user_by_email("v\u00edctim@x.co") is None


# --- phone numbers and codes -------------------------------------------------------------


def _phone_auth(**options: Any):
    codes: dict[str, str] = {}

    async def send(data, ctx=None):
        codes[data["phoneNumber"]] = data["code"]

    plugin = PhoneNumberPlugin(send_otp=send, send_password_reset_otp=send, **options)
    return make_auth(plugins=[plugin]), codes


async def test_unverified_phone_number_is_not_stored_at_creation():
    auth, _codes = _phone_auth()
    user = await auth.internal.create_user(
        {"name": "a", "email": "a@x.co", "phoneNumber": "+1555", "phoneNumberVerified": False}
    )
    assert user is not None
    assert (user["phoneNumber"], user["phoneNumberVerified"]) == (None, False)


@pytest.mark.parametrize("verified", [True, False])
async def test_phone_reset_needs_a_verified_number(verified):
    auth, codes = _phone_auth(require_verification=True)
    async with make_client(auth) as client:
        user = (await sign_up(client))["user"]
        await auth.internal.update_user(
            user["id"], {"phoneNumber": "+1555", "phoneNumberVerified": verified}
        )
        body = {"phoneNumber": "+1555"}
        r = await client.post(f"{BASE}/phone-number/request-password-reset", json=body)
        assert r.json() == {"status": True}
        assert ("+1555" in codes) is verified
        if not verified:
            return
        reset = {**body, "otp": codes["+1555"], "newPassword": "short"}
        url = f"{BASE}/phone-number/reset-password"
        assert (await client.post(url, json=reset)).json()["code"] == "PASSWORD_TOO_SHORT"
        # the refused password did not burn the code
        reset["newPassword"] = "long-enough-1"
        assert (await client.post(url, json=reset)).status_code == 200
        assert (await client.post(url, json=reset)).status_code == 400


async def test_checked_email_code_stays_usable_once():
    codes: list[str] = []
    auth = make_auth(
        plugins=[EmailOTPPlugin(send_verification_otp=lambda data, ctx: codes.append(data["otp"]))]
    )
    async with make_client(auth) as client:
        await sign_up(client)
        mail = {"email": SIGNUP["email"]}
        await client.post(
            f"{BASE}/email-otp/send-verification-otp", json={**mail, "type": "sign-in"}
        )
        check = {**mail, "type": "sign-in", "otp": codes[0]}
        signin = {**mail, "otp": codes[0]}
        statuses = [
            (await client.post(f"{BASE}/email-otp/check-verification-otp", json=check)).status_code,
            (await client.post(f"{BASE}/sign-in/email-otp", json=signin)).status_code,
            (await client.post(f"{BASE}/sign-in/email-otp", json=signin)).status_code,
        ]
        assert statuses == [200, 200, 400]


# --- client-supplied fields, origins and addresses ---------------------------------------


async def test_organization_input_false_fields_are_not_writable():
    closed = {"plan": Field("string", input=False, default="free")}
    auth = make_auth(
        plugins=[
            OrganizationPlugin(
                teams={"enabled": True},
                additional_fields={"organization": closed, "team": closed, "invitation": closed},
            )
        ]
    )
    org = f"{BASE}/organization"
    paid = {"plan": "enterprise"}
    async with make_client(auth) as client:
        await sign_up(client)
        created = await client.post(f"{org}/create", json={"name": "a", "slug": "a", **paid})
        scope = {"organizationId": created.json()["id"]}
        await client.post(f"{org}/update", json={**scope, "data": {"name": "b", **paid}})
        team = await client.post(f"{org}/create-team", json={**scope, "name": "t", **paid})
        await client.post(
            f"{org}/update-team",
            json={"teamId": team.json()["id"], "data": {**scope, "memberCount": -5, **paid}},
        )
        invite = {**scope, "email": "x@x.co", "role": "member", **paid}
        assert (await client.post(f"{org}/invite-member", json=invite)).status_code == 200
    for model in ("organization", "team", "invitation"):
        rows = await auth.adapter.find_many(model)
        assert rows and {row.get("plan") for row in rows} == {"free"}, model
        assert all(row.get("memberCount") != -5 for row in rows)


@pytest.mark.parametrize(
    ("url", "pattern", "trusted"),
    [
        ("http://localhost:3000/cb", "http://localhost:*", True),
        ("http://localhost:x@evil.example/cb", "http://localhost:*", False),
        ("https://myapp-x@evil.example", "https://myapp-*", False),
        ("http://localhost:x@evil.example", "localhost:*", False),
        ("http://192.168.1.4/cb", "http://192.168.*.*", True),
        ("http://192.168.evil.com/cb", "http://192.168.*.*", False),
        ("192.168.evil.com", "192.168.*.*", False),
        ("myapp://a.dev/cb", "myapp://*.dev", True),
        ("myapp://a.dev@evil/cb", "myapp://*", False),
        ("http://[", "http://localhost:*", False),
        ("http://[", "http://localhost", False),
    ],
)
def test_wildcard_origins_name_the_real_host(url, pattern, trusted):
    assert matches_origin_pattern(url, pattern) is trusted


async def test_forged_forwarded_header_does_not_reset_the_rate_limit():
    auth = make_auth(rate_limit=RateLimit(enabled=True))
    async with make_client(auth) as client:
        statuses = []
        for i in range(8):
            headers = {"x-forwarded-for": f"1.1.1.{i}, 203.0.113.9"}
            r = await client.post(
                f"{BASE}/sign-in/email", json={"email": "a@x.co", "password": "p"}, headers=headers
            )
            statuses.append(r.status_code)
        assert statuses[-1] == 429
