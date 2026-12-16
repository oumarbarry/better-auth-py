"""Bugs of 1.1.0 found by our own audit and fixed in 1.1.1."""

import asyncio
import json
from typing import Any

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import create_async_engine

from better_auth.adapters.base import Where
from better_auth.adapters.sqlalchemy import SQLAlchemyAdapter
from better_auth.config import (
    CookieCache,
    DeleteUserOptions,
    EmailAndPassword,
    EmailVerification,
    SessionOptions,
    UserOptions,
)
from better_auth.plugins_ext.admin import AdminPlugin
from better_auth.plugins_ext.api_key import ApiKeyPlugin
from better_auth.plugins_ext.jwt import JWTPlugin
from better_auth.plugins_ext.organization import OrganizationPlugin
from better_auth.plugins_ext.username import UsernamePlugin
from better_auth.schema import Field
from better_auth.session import utcnow
from conftest import SIGNUP, make_auth, make_client, sign_up

BASE = "/api/auth"


async def sql_auth(tmp_path, **kw: Any):
    """An auth on SQLite with foreign keys enforced, as PostgreSQL does."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/t.db")

    @event.listens_for(engine.sync_engine, "connect")
    def _enforce(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")

    adapter = SQLAlchemyAdapter(engine)
    auth = make_auth(adapter=adapter, **kw)
    await adapter.create_tables()
    return auth, engine


# --- requests ---------------------------------------------------------------------------


@pytest.mark.parametrize("before", ['prefs={"theme":"dark"}; ', "flag; ", "path=/x; ", "a b=1; "])
async def test_a_neighbour_cookie_does_not_sign_the_user_out(before: str):
    auth = make_auth()
    async with make_client(auth) as client:
        await sign_up(client)
        token = next(c for c in client.cookies.jar if c.name.endswith("session_token"))
        client.cookies.clear()
        headers = {"cookie": f"{before}{token.name}={token.value}"}
        session = await client.get(f"{BASE}/get-session", headers=headers)
        assert session.json()["user"]["email"] == SIGNUP["email"]


async def test_json_announced_as_a_form_gets_the_same_url_check():
    sent = []

    async def send(user: Any, url: str, token: str) -> None:
        sent.append(url)

    auth = make_auth(
        email_and_password=EmailAndPassword(enabled=True, require_email_verification=True),
        email_verification=EmailVerification(send_verification_email=send),
    )
    async with make_client(auth) as client:
        refused = await client.post(
            f"{BASE}/sign-up/email",
            content=json.dumps({**SIGNUP, "callbackURL": "https://evil.example"}),
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert (refused.status_code, refused.json()["code"]) == (403, "INVALID_CALLBACK_URL")
        assert sent == []


async def test_callable_trusted_origins_reach_the_endpoints():
    asked = []

    async def origins(request: Any) -> list[str]:
        asked.append(request.path)
        return ["https://app.example.com"]

    async def send(user: Any, url: str, token: str) -> None: ...

    auth = make_auth(
        trusted_origins=origins,
        email_and_password=EmailAndPassword(enabled=True, send_reset_password=send),
    )
    async with make_client(auth) as client:
        await sign_up(client)
        asked.clear()
        for email in (SIGNUP["email"], "nobody@example.com"):
            body = {"email": email, "redirectTo": "https://app.example.com/reset"}
            answer = await client.post(f"{BASE}/request-password-reset", json=body)
            assert answer.status_code == 200
        assert len(asked) == 2  # once per request


@pytest.mark.parametrize("body", [b'{"email": NaN}', b'{"email": "\\ud800"}', b"[" * 100_000])
async def test_unusable_json_is_a_400(body: bytes):
    async with make_client(make_auth()) as client:
        answer = await client.post(f"{BASE}/sign-in/email", content=body)
        assert (answer.status_code, answer.json()["code"]) == (400, "INVALID_BODY")


async def test_wrong_types_are_a_400(tmp_path):
    plugins = [OrganizationPlugin(teams={"enabled": True}), ApiKeyPlugin(), UsernamePlugin()]
    auth, engine = await sql_auth(tmp_path, plugins=plugins)
    async with make_client(auth) as client:
        await sign_up(client)
        org = await client.post(f"{BASE}/organization/create", json={"name": "a", "slug": "a"})
        assert org.status_code == 200
        for path, body in (
            ("/sign-in/email", {"email": ["a"], "password": "x"}),
            ("/organization/set-active", {"organizationId": {"a": 1}}),
            ("/organization/has-permission", {"permissions": ["a"]}),
            ("/api-key/create", {"name": 7}),
            ("/api-key/create", {"expiresIn": "soon"}),
            ("/api-key/create", {"expiresIn": 10**400}),
            ("/is-username-available", {"username": True}),
        ):
            answer = await client.post(f"{BASE}{path}", json=body)
            assert answer.status_code == 400, (path, body, answer.text)
        for query in ("limit=abc", "offset=-1", "filterField=role&filterValue=x&filterOperator=zz"):
            answer = await client.get(f"{BASE}/organization/list-members?{query}")
            assert answer.status_code == 400, query
        unchanged = await client.post(f"{BASE}/organization/update", json={"data": {"unknown": 1}})
        assert unchanged.status_code == 200
    await engine.dispose()


async def test_non_ascii_signature_is_no_session():
    async with make_client(make_auth()) as client:
        cookie = "better-auth.session_token=abc." + "%C3%A9" + "a" * 42 + "="
        answer = await client.get(f"{BASE}/get-session", headers={"cookie": cookie})
        assert (answer.status_code, answer.json()) == (200, None)


async def test_trailing_newline_is_no_email_and_no_username():
    async with make_client(make_auth(plugins=[UsernamePlugin()])) as client:
        for extra in ({"email": "a@example.com\n"}, {"username": "ada_l\n"}):
            answer = await client.post(f"{BASE}/sign-up/email", json={**SIGNUP, **extra})
            assert answer.status_code == 400, extra


# --- sign-up, sessions ------------------------------------------------------------------


async def test_sign_up_stores_the_configured_fields():
    fields = {
        "company": Field("string", required=True),
        "plan": Field("string", input=False, default="free"),
    }
    auth = make_auth(user=UserOptions(additional_fields=fields))
    async with make_client(auth) as client:
        missing = await client.post(f"{BASE}/sign-up/email", json=SIGNUP)
        assert missing.status_code == 400
        body = {**SIGNUP, "company": "acme", "plan": "enterprise"}
        done = await client.post(f"{BASE}/sign-up/email", json=body)
        assert (done.json()["user"]["company"], done.json()["user"]["plan"]) == ("acme", "free")


@pytest.mark.parametrize("cached", [False, True])
async def test_a_refused_session_gives_no_cookie(cached: bool):
    async def refuse(session: Any, ctx: Any = None) -> bool:
        return False

    auth = make_auth(
        database_hooks={"session": {"create": {"before": refuse}}},
        session=SessionOptions(cookie_cache=CookieCache(enabled=cached)),
    )
    async with make_client(auth) as client:
        answer = await client.post(f"{BASE}/sign-up/email", json=SIGNUP)
        assert (answer.status_code, answer.json()["code"]) == (401, "FAILED_TO_CREATE_SESSION")
        assert "set-cookie" not in answer.headers


async def test_revoking_sessions_runs_the_hooks():
    deleted = []

    async def after(session: Any, ctx: Any = None) -> None:
        deleted.append(session["token"])

    auth = make_auth(database_hooks={"session": {"delete": {"after": after}}})
    async with make_client(auth) as client, make_client(auth) as other:
        await sign_up(client)
        await other.post(f"{BASE}/sign-in/email", json=SIGNUP)
        await client.post(f"{BASE}/revoke-other-sessions", json={})
        assert len(deleted) == 1
        await client.post(f"{BASE}/revoke-sessions", json={})
        assert len(deleted) == 2


async def test_hidden_fields_stay_hidden():
    hidden = {"riskNote": Field("string", required=False, returned=False, input=False)}
    auth = make_auth(
        plugins=[JWTPlugin()],
        session=SessionOptions(additional_fields=hidden),
        user=UserOptions(additional_fields=hidden),
    )
    async with make_client(auth) as client:
        user = (await sign_up(client))["user"]
        for model, field in (("session", "userId"), ("user", "id")):
            await auth.adapter.update(model, [Where(field, user["id"])], {"riskNote": "fraud"})
        listed = (await client.get(f"{BASE}/list-sessions")).json()
        assert "riskNote" not in listed[0]
        import jwt

        token = (await client.get(f"{BASE}/token")).json()["token"]
        assert "riskNote" not in jwt.decode(token, options={"verify_signature": False})


async def test_one_request_never_takes_the_hooks_of_another():
    fired = []

    async def after(user: Any, ctx: Any = None) -> None:
        fired.append(user["email"])

    auth = make_auth(database_hooks={"user": {"create": {"after": after}}})
    inside, leave = asyncio.Event(), asyncio.Event()

    async def failing(tx: Any) -> None:
        inside.set()
        await leave.wait()
        raise RuntimeError

    async with make_client(auth) as client:
        running = asyncio.create_task(auth.internal.transaction(failing))
        await inside.wait()
        await sign_up(client)
        leave.set()
        with pytest.raises(RuntimeError):
            await running
    assert fired == [SIGNUP["email"]]


async def test_consume_locks_do_not_pile_up():
    auth = make_auth()
    async with make_client(auth) as client:
        for i in range(20):
            body = {"newPassword": "longenough1", "token": f"unknown-{i}"}
            await client.post(f"{BASE}/reset-password", json=body)
    assert len(auth.internal._consume_locks) == 0


# --- deletes, limits, filters -----------------------------------------------------------


async def test_deletes_work_with_foreign_keys(tmp_path):
    auth, engine = await sql_auth(
        tmp_path,
        plugins=[OrganizationPlugin(teams={"enabled": True})],
        user=UserOptions(delete_user=DeleteUserOptions(enabled=True)),
    )
    async with make_client(auth) as client:
        await sign_up(client)
        new = {"name": "a", "slug": "a"}
        org = (await client.post(f"{BASE}/organization/create", json=new)).json()["id"]
        gone = await client.post(f"{BASE}/organization/delete", json={"organizationId": org})
        assert gone.status_code == 200, gone.text
        await client.post(f"{BASE}/organization/create", json=new)
        assert (await client.post(f"{BASE}/delete-user", json={})).status_code == 200
        async with engine.connect() as connection:
            for table in ("user", "session", "account", "member", "teamMember"):
                count = await connection.execute(text(f'select count(*) from "{table}"'))
                assert count.scalar() == 0, table
    await engine.dispose()


async def test_a_refused_user_delete_keeps_the_account():
    async def refuse(user: Any, ctx: Any = None) -> bool:
        return False

    auth = make_auth(database_hooks={"user": {"delete": {"before": refuse}}})
    async with make_client(auth) as client:
        user = (await sign_up(client))["user"]
        await auth.internal.delete_user(user["id"])
        assert await auth.adapter.count("user", []) == 1
        assert await auth.adapter.count("account", []) == 1


async def test_limits_above_the_default_page_hold():
    auth = make_auth(plugins=[OrganizationPlugin(organization_limit=101)])
    async with make_client(auth) as client:
        user = (await sign_up(client))["user"]["id"]
        for i in range(101):
            row = {"organizationId": f"o{i}", "userId": user, "role": "member"}
            await auth.adapter.create("member", {**row, "createdAt": utcnow()})
        new = {"name": "a", "slug": "a"}
        refused = await client.post(f"{BASE}/organization/create", json=new)
        assert refused.status_code == 403


async def test_admin_filters_on_a_boolean(tmp_path):
    auth, engine = await sql_auth(tmp_path, plugins=[AdminPlugin()])
    async with make_client(auth) as client:
        user = (await sign_up(client))["user"]["id"]
        await auth.adapter.update("user", [Where("id", user)], {"role": "admin"})
        for value, expected in (("true", 0), ("false", 1)):
            query = f"filterField=banned&filterValue={value}"
            listed = await client.get(f"{BASE}/admin/list-users?{query}")
            assert listed.json()["total"] == expected
    await engine.dispose()
