"""Internal adapter — the domain layer core calls (mirrors better-auth's ``createInternalAdapter``).

Sits between the endpoints and the raw ``BaseAdapter``. This is the single place where:

- ``databaseHooks`` run (per-model before/after create/update/delete, abort on ``False``,
  ``{"data": ...}`` merge, after-hooks queued post-transaction);
- caller-supplied ids are stripped (domain callers don't set ids — ids come from
  generation) unless ``force_allow_id`` is passed;
- secondary storage is consulted/updated for sessions.

Endpoints, ``session.py``, and the OAuth flow write through this seam (via ``ctx.internal``
/ ``auth.internal``) so ``databaseHooks`` fire on every core create/update/delete.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import json
import logging
import unicodedata
import uuid
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from weakref import WeakValueDictionary

from .adapters.base import NO_LIMIT, BaseAdapter, Where
from .crypto import b64url_encode_nopad, default_key_hasher, generate_id
from .oauth.validate_user_info import assert_valid_user_info, assert_valid_user_info_source
from .secondary_storage import SecondaryStorage
from .types import APIError, BetterAuthError

logger = logging.getLogger("better_auth")

#: one queued after-commit run, with TS's ``handled`` flag (queued with ``onError``)
AfterCommit = tuple[Callable[[], Awaitable[None]], bool]

#: ``(owner, after-hooks waiting for the commit)`` of the transaction in progress
_AFTER_QUEUE: ContextVar[tuple[object, list[AfterCommit]] | None] = ContextVar(
    "_AFTER_QUEUE", default=None
)

DAY = 60 * 60 * 24

# TS v1.7.6 db/revoke-unproven-account-access.ts:5-7 (milliseconds there).
_CLEANUP_LOCK_EXPIRES_S = 5.0
#: plugin rows that let their holder in without the email, with their owner column, in
#: delete order (an access token references its refresh token). Ours: TS strips only
#: accounts and sessions when an email proof promotes an unverified user. The two-factor
#: plugin adds its own table at init (maintainer decision 29/12).
#: ponytail: default table names only; a renamed apikey table is not stripped.
_UNPROVEN_CREDENTIALS = (
    ("passkey", "userId"),
    ("walletAddress", "userId"),
    ("apikey", "referenceId"),
    ("oauthAccessToken", "userId"),
    ("oauthRefreshToken", "userId"),
    ("oauthConsent", "userId"),
    ("deviceCode", "userId"),
)
_CLEANUP_LOCK_WAIT_S = 2.0
_CLEANUP_LOCK_POLL_S = 0.25
_ACCOUNT_KEY_SCAN_LIMIT = 1000  # TS exact-match.ts: 10 pages of 100

# Warn at most once when a single-use value is consumed without getAndDelete.
_warned_non_atomic_consume = False

# A single database-hook entry: {model: {op: {"before"|"after": callable}}}.
DatabaseHooks = dict[str, Any]


class _DeleteVetoedError(Exception):
    """A before-hook refused a user's deletion inside its transaction."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_ms() -> int:
    return int(_now().timestamp() * 1000)


def _dt_ms(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _ttl_seconds(expires_ms: float, now_ms: float) -> int:
    return max(int((expires_ms - now_ms) // 1000), 0)


def _deterministic_id_candidates(digest: bytes, generate_id: Any) -> tuple[str, str | None]:
    """The ids a derived row may live under, in the order to try (TS
    get-id-field.ts ``encodeDeterministicId``, and the reverted 9f92fda76
    ``encodeDeterministicIdCandidates``): a uuid-shaped id when ids are uuids, else
    base64url of the digest, then its first 36 characters for varchar(36) columns."""
    if generate_id == "uuid":
        b = bytearray(digest[:16])
        b[6] = (b[6] & 0x0F) | 0x50
        b[8] = (b[8] & 0x3F) | 0x80
        return str(uuid.UUID(bytes=bytes(b))), None
    full = b64url_encode_nopad(digest)
    # a serial id column never holds a derived id
    return full, (full[:36] if len(full) > 36 and generate_id != "serial" else None)


_VALUE_TOO_LONG = {"1406", "2628", "8152", "22001"}  # MySQL, SQL Server x2, SQLSTATE


def _is_value_too_long(error: BaseException) -> bool:
    """Whether a write failed because a value is longer than its column (TS
    core/db/errors.ts ``isValueTooLong``, reverted 9f92fda76). Follows SQLAlchemy's
    ``.orig`` and the exception chain."""
    seen: set[int] = set()
    todo: list[Any] = [error]
    while todo:
        err = todo.pop()
        if err is None or id(err) in seen:
            continue
        seen.add(id(err))
        codes = [getattr(err, a, None) for a in ("pgcode", "sqlstate", "code", "errno")]
        args = getattr(err, "args", ())
        if args:
            codes.append(args[0])
        if any(str(c) in _VALUE_TOO_LONG for c in codes if c is not None):
            return True
        todo += [getattr(err, "orig", None), err.__cause__, err.__context__]
    return False


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


async def _call_hook(fn: Callable[..., Any], data: Any, ctx: Any) -> Any:
    """Invoke a databaseHook, passing ``ctx`` only if it accepts a second positional arg.

    TS databaseHooks receive ``(value, context)``; Python hooks may be written with just
    ``(value)``. We adapt to the callable's arity so both spellings work.
    """
    try:
        params = inspect.signature(fn).parameters.values()
        takes_ctx = (
            any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
            or sum(
                p.kind
                in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                for p in params
            )
            >= 2
        )
    except (ValueError, TypeError):
        takes_ctx = True
    return await _maybe_await(fn(data, ctx) if takes_ctx else fn(data))


def _js_iso(dt: datetime) -> str:
    """Format a datetime the way JS ``Date.toISOString()`` does (millisecond precision, ``Z``)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class _Encoder(json.JSONEncoder):
    def default(self, o: Any) -> Any:
        if isinstance(o, datetime):
            return _js_iso(o)
        return super().default(o)


def _dumps(obj: Any) -> str:
    """Compact JSON matching ``JSON.stringify`` (no spaces, datetimes as JS ISO strings)."""
    return json.dumps(obj, cls=_Encoder, separators=(",", ":"))


_DATE_KEYS = {"expiresAt", "createdAt", "updatedAt"}


def _parse_dates(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    for key in _DATE_KEYS:
        value = out.get(key)
        if isinstance(value, str):
            out[key] = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return out


def _safe_json(raw: Any) -> Any:
    """``JSON.parse`` that returns ``None`` on failure (TS ``safeJSONParse``)."""
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None


def _expires_ms(value: Any) -> float:
    """Coerce a verification ``expiresAt`` (datetime | ISO string | epoch-ms) to ms."""
    if isinstance(value, datetime):
        return _dt_ms(value)
    if isinstance(value, str):
        return _dt_ms(datetime.fromisoformat(value.replace("Z", "+00:00")))
    return float(value)


def _get_storage_option(identifier: str, config: Any) -> Any:
    """TS ``getStorageOption`` (db/verification-token-storage.ts:28): resolve the
    per-identifier ``storeIdentifier`` option, honouring ``{default, overrides}``."""
    if not config:
        return None
    if isinstance(config, dict) and "default" in config:
        for prefix, option in (config.get("overrides") or {}).items():
            if identifier.startswith(prefix):
                return option
        return config["default"]
    return config


async def _process_identifier(identifier: str, option: Any) -> str:
    """TS ``processIdentifier`` (db/verification-token-storage.ts:12): ``plain`` (or
    unset) returns the identifier verbatim; ``hashed`` applies the default base64url-
    nopad SHA-256 hasher; ``{"hash": fn}`` calls the custom (sync or async) hasher."""
    if not option or option == "plain":
        return identifier
    if option == "hashed":
        return default_key_hasher(identifier)
    if isinstance(option, dict) and "hash" in option:
        return await _maybe_await(option["hash"](identifier))
    return identifier


def _hydrate_cached_verification(raw: Any) -> dict[str, Any] | None:
    """TS ``hydrateCachedVerification`` (db/internal-adapter.ts:1272): parse a cached
    verification and coerce ``expiresAt`` back to a datetime, dropping garbage rows."""
    candidate = _safe_json(raw) if isinstance(raw, str) else raw
    if not isinstance(candidate, dict):
        return None
    try:
        parsed = _parse_dates(candidate)
    except ValueError:
        return None
    if not isinstance(parsed.get("expiresAt"), datetime):
        return None
    return parsed


def _normalize_hooks(database_hooks: DatabaseHooks | list[Any] | None) -> list[DatabaseHooks]:
    """Accept a single hooks dict or a list of entries; return a list of hooks dicts."""
    if not database_hooks:
        return []
    if isinstance(database_hooks, dict):
        return [database_hooks]
    out: list[DatabaseHooks] = []
    for entry in database_hooks:
        # plugin entries may be {"source", "hooks"}; a bare dict is the hooks itself
        out.append(entry["hooks"] if isinstance(entry, dict) and "hooks" in entry else entry)
    return out


# A custom op body: {"fn": callable, "execute_main_fn": bool}. ``fn`` runs the side effect
# (e.g. secondary-storage write); ``execute_main_fn`` decides whether the DB op also runs.
CustomFn = dict[str, Any]


@dataclass
class VerificationOptions:
    """``options.verification`` (TS init-options.ts:1193). ``store_identifier`` is
    ``"plain"``/``"hashed"``/``{"hash": fn}`` or ``{"default": ..., "overrides": {prefix: ...}}``;
    ``store_in_database`` keeps the DB copy alongside a configured secondary store.
    ``disable_cleanup`` stops ``find_verification_value`` from deleting expired rows.
    """

    store_identifier: Any = None
    store_in_database: bool = False
    disable_cleanup: bool = False


class InternalAdapter:
    def __init__(
        self,
        adapter: BaseAdapter,
        *,
        secondary_storage: SecondaryStorage | None = None,
        database_hooks: DatabaseHooks | list[Any] | None = None,
        session_expires_in: int = 7 * DAY,
        store_session_in_database: bool = False,
        sessions_in_secondary_storage: bool = True,
        verification_store_identifier: Any = None,
        verification_store_in_database: bool = False,
        validate_user_info: Callable[..., Any] | None = None,
        verification_disable_cleanup: bool = False,
    ) -> None:
        self.adapter = adapter
        #: ``options.user.validateUserInfo``: when set, ``create_user`` gates on it
        self.validate_user_info = validate_user_info
        self.secondary_storage = secondary_storage
        self.hooks = _normalize_hooks(database_hooks)
        self.session_expires_in = session_expires_in
        self.store_session_in_database = store_session_in_database
        #: where the session methods look besides the database. ``BetterAuth`` turns it
        #: off: every request reads the session from the database, so a revocation that
        #: only reached the secondary store would leave the user signed in.
        self._session_storage = secondary_storage if sessions_in_secondary_storage else None
        #: ``options.verification.storeIdentifier`` — ``"plain"``/``"hashed"``/``{"hash": fn}``
        #: or ``{"default": ..., "overrides": {...}}``; ``None`` == plain (raw at rest).
        self.verification_store_identifier = verification_store_identifier
        #: ``options.verification.storeInDatabase`` — keep the DB copy even when a
        #: secondary store is configured (default: secondary-only).
        self.verification_store_in_database = verification_store_in_database
        #: ``options.verification.disableCleanup``
        self.verification_disable_cleanup = verification_disable_cleanup
        #: when the next expired-verification sweep may run (epoch ms), shared with
        #: transaction copies (TS ``nextVerificationCleanupAt``, b77e78341)
        self._verification_cleanup = {"next": 0.0}
        #: ``(model, owner column)`` rows :meth:`_strip_unproven_access` deletes; plugins
        #: with a configurable table name append theirs in ``init``
        self.unproven_credentials: list[tuple[str, str]] = list(_UNPROVEN_CREDENTIALS)
        #: names this adapter (and its transaction copies) in ``_AFTER_QUEUE``
        self._queue_owner: object = self
        #: per-identifier locks serializing consume_verification_value (TS consume lock);
        #: an entry lives as long as someone holds or waits for its lock
        self._consume_locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()

    @property
    def _after_queue(self) -> list[AfterCommit] | None:
        """Non-None while the current request is inside :meth:`transaction`: after-hooks
        wait for the commit. Context-local, since requests run side by side."""
        current = _AFTER_QUEUE.get()
        return current[1] if current is not None and current[0] is self._queue_owner else None

    # --- with-hooks core ---------------------------------------------------------------

    def _hook(self, model: str, op: str, phase: str) -> list[Callable[..., Any]]:
        found = []
        for hooks in self.hooks:
            fn = ((hooks.get(model) or {}).get(op) or {}).get(phase)
            if fn is not None:
                found.append(fn)
        return found

    async def _run_before(
        self, model: str, op: str, data: dict[str, Any], ctx: Any
    ) -> tuple[dict, bool]:
        """Run before hooks; return (possibly-merged data, aborted).

        Hooks receive ``(data, ctx)`` where ``ctx`` is the request context
        (``None`` for internal callers), matching TS ``databaseHooks``.
        """
        actual = data
        for fn in self._hook(model, op, "before"):
            result = await _call_hook(fn, actual, ctx)
            if result is False:
                return actual, True
            if isinstance(result, dict) and "data" in result:
                actual = {**actual, **result["data"]}
        return actual, False

    async def _after_commit(
        self, run: Callable[[], Awaitable[None]], *, handled: bool = False
    ) -> None:
        """TS ``queueAfterTransactionHook``: ``run`` once the transaction commits, or
        now outside one. ``handled`` work (TS ``onError``) still runs after an earlier
        queued hook failed."""
        queue = self._after_queue
        if queue is not None:
            queue.append((run, handled))
        else:
            await run()

    async def _queue_after(self, model: str, op: str, payload: Any, ctx: Any) -> None:
        fns = self._hook(model, op, "after")
        if not fns:
            return

        async def run() -> None:
            for fn in fns:
                await _call_hook(fn, payload, ctx)

        await self._after_commit(run)

    async def _create(
        self,
        model: str,
        data: dict[str, Any],
        *,
        force_allow_id: bool,
        custom_fn: CustomFn | None,
        ctx: Any = None,
    ) -> dict[str, Any] | None:
        if not force_allow_id:
            data = {k: v for k, v in data.items() if k != "id"}
        data, aborted = await self._run_before(model, "create", data, ctx)
        if aborted:
            return None
        created: Any = None
        if custom_fn is None or custom_fn.get("execute_main_fn", True):
            created = await self.adapter.create(model, data, force_allow_id=True)
        if custom_fn and custom_fn.get("fn"):
            created = await _maybe_await(custom_fn["fn"](created if created is not None else data))
        await self._queue_after(model, "create", created, ctx)
        return created

    async def _update(
        self,
        model: str,
        where: list[Where],
        data: dict[str, Any],
        *,
        custom_fn: CustomFn | None,
        ctx: Any = None,
        on_write: Callable[[dict[str, Any]], bool] | None = None,
        on_updated: Callable[[dict[str, Any]], Awaitable[Any]] | None = None,
    ) -> dict[str, Any] | None:
        """``on_updated`` runs after a successful update, before the after hooks (TS
        with-hooks.ts ``onUpdated``, fcd3cbf4a)."""
        data, aborted = await self._run_before(model, "update", data, ctx)
        # ``on_write`` sees the payload once every before-hook passed (TS ``validateWrite``)
        # and can still call the write off by returning False
        if aborted or (on_write is not None and not on_write(data)):
            return None
        custom_result = None
        if custom_fn and custom_fn.get("fn"):
            custom_result = await _maybe_await(custom_fn["fn"](data))
        if custom_fn is None or custom_fn.get("execute_main_fn", True):
            updated = await self.adapter.update(model, where, data)
        else:
            updated = custom_result
        if updated is None:  # TS fcd3cbf4a: nothing matched, no record for the after hooks
            return None
        # the update happened, so the after hooks are queued even when on_updated fails;
        # its error is raised once they are
        failure: Exception | None = None
        if on_updated is not None:
            try:
                await on_updated(updated)
            except Exception as exc:
                failure = exc
        await self._queue_after(model, "update", updated, ctx)
        if failure is not None:
            raise failure
        return updated

    async def _delete(
        self,
        model: str,
        where: list[Where],
        ctx: Any = None,
        on_deleted: Callable[[], Awaitable[None]] | None = None,
    ) -> bool:
        """True when a row was found and deleted (TS ``deleteWithHooks`` non-null).
        ``on_deleted`` runs once the row is gone, before the after hooks, which can
        raise (TS 47a77c0fd custom ``fn``)."""
        entity = None
        try:
            rows = await self.adapter.find_many(model, where, limit=1)
            entity = rows[0] if rows else None
        except Exception:
            entity = None
        if entity is not None:
            _, aborted = await self._run_before(model, "delete", entity, ctx)
            if aborted:
                return False
        await self.adapter.delete(model, where)
        if entity is not None and on_deleted is not None:
            await on_deleted()
        if entity is not None:
            await self._queue_after(model, "delete", entity, ctx)
        return entity is not None

    async def _delete_many(
        self,
        model: str,
        where: list[Where],
        ctx: Any = None,
        on_deleted: Callable[[], Awaitable[None]] | None = None,
    ) -> int | None:
        """Rows deleted, or None when a before-hook aborted (TS ``deleteManyWithHooks``).
        ``on_deleted`` runs once the rows are gone, before the after hooks."""
        try:
            # every row: the default page of 100 would leave the others without their hooks
            entities = await self.adapter.find_many(model, where, limit=2**31 - 1)
        except Exception:
            entities = []
        for entity in entities:
            _, aborted = await self._run_before(model, "delete", entity, ctx)
            if aborted:
                return None
        deleted = await self.adapter.delete_many(model, where)
        if on_deleted is not None:
            await on_deleted()
        for entity in entities:
            await self._queue_after(model, "delete", entity, ctx)
        return deleted

    # --- generic hook-running CRUD (the seam endpoints/session.py write through) --------
    #
    # Endpoints build the full row (id, timestamps) themselves, so ``create`` defaults to
    # ``force_allow_id=True``: behaviour-identical to a raw ``adapter.create`` when no
    # databaseHooks are configured, but runs the per-model before/after hooks with ``ctx``.

    async def create(
        self, model: str, data: dict[str, Any], *, ctx: Any = None, force_allow_id: bool = True
    ) -> dict[str, Any] | None:
        return await self._create(
            model, data, force_allow_id=force_allow_id, custom_fn=None, ctx=ctx
        )

    async def update(
        self,
        model: str,
        where: list[Where],
        data: dict[str, Any],
        *,
        ctx: Any = None,
        on_write: Callable[[dict[str, Any]], bool] | None = None,
    ) -> dict[str, Any] | None:
        return await self._update(model, where, data, custom_fn=None, ctx=ctx, on_write=on_write)

    async def delete_one(self, model: str, where: list[Where], *, ctx: Any = None) -> None:
        await self._delete(model, where, ctx)

    async def delete_many(self, model: str, where: list[Where], *, ctx: Any = None) -> int:
        return await self._delete_many(model, where, ctx) or 0

    async def transaction(self, callback: Callable[[InternalAdapter], Awaitable[Any]]) -> Any:
        """Run ``callback`` in a DB transaction, flushing after-hooks once it commits."""
        outermost = self._after_queue is None
        queue: list[AfterCommit] = []

        async def _cb(tx_adapter: BaseAdapter) -> Any:
            tx = InternalAdapter(
                tx_adapter,
                secondary_storage=self.secondary_storage,
                database_hooks=None,
                session_expires_in=self.session_expires_in,
                store_session_in_database=self.store_session_in_database,
                sessions_in_secondary_storage=self._session_storage is not None,
                verification_store_identifier=self.verification_store_identifier,
                verification_store_in_database=self.verification_store_in_database,
                verification_disable_cleanup=self.verification_disable_cleanup,
            )
            tx._verification_cleanup = self._verification_cleanup
            tx.hooks = self.hooks
            tx.validate_user_info = self.validate_user_info
            tx.unproven_credentials = self.unproven_credentials
            tx._queue_owner = self._queue_owner
            return await callback(tx)

        if not outermost:
            return await self.adapter.transaction(_cb)
        token = _AFTER_QUEUE.set((self._queue_owner, queue))
        try:
            result = await self.adapter.transaction(_cb)
        finally:
            _AFTER_QUEUE.reset(token)
        # TS transaction.ts runPendingHooks (47a77c0fd, 55513e853): a failed hook skips
        # later unhandled ones, handled ones still run; the first failure is raised and
        # the later ones logged.
        failures: list[Exception] = []
        skip_unhandled = False
        for run, handled in queue:
            if skip_unhandled and not handled:
                continue
            try:
                await run()
            except Exception as exc:
                failures.append(exc)
                skip_unhandled = skip_unhandled or not handled
        for failure in failures[1:]:
            logger.error("Failed to run an after-commit hook", exc_info=failure)
        if failures:
            raise failures[0]
        return result

    # --- user --------------------------------------------------------------------------

    async def create_user(
        self,
        user: dict[str, Any],
        *,
        source: dict[str, Any] | None = None,
        ctx: Any = None,
        force_allow_id: bool = False,
    ) -> dict[str, Any] | None:
        """``source`` names the provisioning method (``{"method": "email-password"}``);
        ``ctx`` is the endpoint context. Both are required once ``validate_user_info``
        is configured (TS v1.7.6 internal-adapter.ts:268-306)."""
        now = _now()
        data = {"createdAt": now, "updatedAt": now, **user}
        if data.get("email"):
            data["email"] = data["email"].lower()
        if self.validate_user_info is not None:
            validation_source = {**(source or {}), "action": "create-user"}
            assert_valid_user_info_source(validation_source)
            if ctx is None:
                logger.error("Unable to run validateUserInfo: missing endpoint context")
                raise APIError(
                    403,
                    "validation_context_missing",
                    "User validation requires an endpoint context",
                )
            await assert_valid_user_info(ctx, data, validation_source)
        return await self._create(
            "user", data, force_allow_id=force_allow_id, custom_fn=None, ctx=ctx
        )

    async def find_user_by_email(self, email: str) -> dict[str, Any] | None:
        """The user whose stored email is ``email`` (TS v1.7.30 ``findUserByEmail``). A
        case or accent insensitive collation (the MySQL default) also matches look-alikes
        such as ``victim`` with an accented i, so the row is compared again here."""
        email = email.lower()
        user = await self.adapter.find_one("user", [Where("email", email)])
        if user is None or _nfc(user["email"].lower()) != _nfc(email):
            return None
        return user

    async def reset_credential_password(
        self, user_id: str, password_hash: str, revoke: bool, *, verify_email: bool = False
    ) -> dict[str, Any] | None:
        """Set the credential password after a reset (TS v1.7.30 utils/password.ts
        ``resetCredentialPassword``). One transaction, sessions first: a failure never
        leaves a new password next to sessions that should be gone.

        ``verify_email`` is for a reset that proved the inbox of an unverified user: the
        same transaction strips the access it accrued before (see
        :meth:`_strip_unproven_access`, keeping the credential just set) and returns the
        updated user. TS 9488e7acc only flips ``emailVerified`` on the OTP reset."""

        async def write(tx: InternalAdapter) -> dict[str, Any] | None:
            if revoke:
                await tx.delete_user_sessions(user_id)
            account = await tx.adapter.find_one(
                "account",
                [
                    Where("userId", user_id),
                    Where("providerId", "credential"),
                    Where("accountId", user_id),
                ],
            )
            if account is None:
                created = await tx.create_account(
                    {
                        "userId": user_id,
                        "providerId": "credential",
                        "accountId": user_id,
                        "password": password_hash,
                    }
                )
                if created is None:  # a vetoed account rolls the reset back (TS 956eb2f14)
                    raise APIError(400, "FAILED_TO_UPDATE_USER", "Failed to update user")
            else:
                await tx.update_account(
                    account["id"], {"password": password_hash, "updatedAt": _now()}
                )
            if verify_email:
                return await tx._strip_unproven_access(user_id, keep_credential=True)
            return None

        return await self.transaction(write)

    async def _strip_unproven_access(
        self, user_id: str, *, keep_credential: bool = False
    ) -> dict[str, Any] | None:
        """Remove what an unverified user accrued before control of its email was proven,
        then mark the email verified and return the user. Accounts and sessions as TS
        ``revokeUnprovenAccountAccess`` does; plugin credentials and grants too (passkeys,
        SIWE wallets, API keys, OAuth provider tokens and consents, device codes, a second
        factor) and a phone number bound before the proof, which TS keeps.
        ``keep_credential`` spares the credential account a password reset has just
        written."""
        for account in await self.adapter.find_many(
            "account", [Where("userId", user_id)], limit=NO_LIMIT
        ):
            if not (keep_credential and account.get("providerId") == "credential"):
                await self.delete_account(account["id"])
        schema = self.adapter.schema
        for model, owner in self.unproven_credentials:
            if model in schema:
                await self._delete_many(model, [Where(owner, user_id)])
        await self.delete_user_sessions(user_id)
        changes: dict[str, Any] = {"emailVerified": True}
        if "phoneNumber" in schema.get("user", {}):  # a phone signs in by itself
            changes |= {"phoneNumber": None, "phoneNumberVerified": False}
        if "twoFactorEnabled" in schema.get("user", {}):  # its rows went above
            changes["twoFactorEnabled"] = False
        return await self.update_user(user_id, changes)

    async def update_user(
        self, user_id: str, data: dict[str, Any], *, ctx: Any = None
    ) -> dict[str, Any] | None:
        return await self._update("user", [Where("id", user_id)], data, custom_fn=None, ctx=ctx)

    async def delete_user(self, user_id: str, *, ctx: Any = None) -> None:
        # TS a03e4c186 + fd49908b4 (db/internal-adapter.ts:427-463, v1.7.6): deleting a
        # user owns its whole session cleanup, KV side included. The KV sessions seen
        # before the delete go only once the user row is actually gone, so a vetoing
        # before-hook keeps them and a session created by a later hook survives.
        if self._after_queue is None:  # all or nothing: a refused delete keeps the account
            with contextlib.suppress(_DeleteVetoedError):
                await self.transaction(lambda tx: tx.delete_user(user_id, ctx=ctx))
            return
        references = await self._active_session_references(user_id)
        if self._database_stores_sessions:
            await self._delete_many("session", [Where("userId", user_id)], ctx)
        await self._delete_many("account", [Where("userId", user_id)], ctx)

        async def revoke() -> None:
            await self._revoke_cached_sessions(user_id, references)

        # TS 47a77c0fd: revoke before the user delete.after hooks, which can raise
        deleted = await self._delete("user", [Where("id", user_id)], ctx, on_deleted=revoke)
        if not deleted and await self.adapter.find_one("user", [Where("id", user_id)]) is not None:
            raise _DeleteVetoedError  # roll back: the user keeps a way to sign in

    async def list_users(
        self,
        limit: int | None = None,
        offset: int | None = None,
        sort_by: dict[str, str] | None = None,
        where: list[Where] | None = None,
    ) -> list[dict[str, Any]]:
        """TS ``internalAdapter.listUsers`` (db/internal-adapter.ts:257) — a thin
        ``find_many`` over the user table. The admin ``/admin/list-users`` endpoint
        builds ``where`` from its search/filter query params and maps ``sortBy`` onto
        the adapter's ``{field, direction}`` sort surface."""
        return await self.adapter.find_many(
            "user", where, limit=limit, offset=offset, sort_by=sort_by
        )

    async def count_total_users(self, where: list[Where] | None = None) -> int:
        """TS ``internalAdapter.countTotalUsers`` (db/internal-adapter.ts:277) — the
        ``total`` in the admin list-users response, honouring the same ``where``."""
        return await self.adapter.count("user", where)

    # --- account -----------------------------------------------------------------------

    async def create_account(
        self, account: dict[str, Any], *, force_allow_id: bool = False
    ) -> dict[str, Any] | None:
        now = _now()
        data = {"createdAt": now, "updatedAt": now, **account}
        return await self._create("account", data, force_allow_id=force_allow_id, custom_fn=None)

    async def update_account(self, account_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        return await self._update("account", [Where("id", account_id)], data, custom_fn=None)

    async def delete_account(self, account_id: str) -> None:
        await self._delete("account", [Where("id", account_id)])

    async def find_account_by_key(self, provider_id: str, account_id: str) -> dict[str, Any] | None:
        """The account for the exact ``(providerId, accountId)`` key (TS
        ``findExactAccountByKey``, db/exact-match.ts, 18568e223). A case or accent
        insensitive collation also returns look-alikes such as ``VICTIM`` for
        ``victim``, so the rows are compared again here. Duplicate rows for one key
        raise instead of picking one: the owner would be ambiguous.

        ponytail: one query capped at 1000 candidates, failing closed past it; TS pages
        by id up to the same cap. Page too if a provider ever needs more look-alikes."""
        rows = await self.adapter.find_many(
            "account",
            [Where("providerId", provider_id), Where("accountId", account_id)],
            limit=_ACCOUNT_KEY_SCAN_LIMIT + 1,
        )
        if len(rows) > _ACCOUNT_KEY_SCAN_LIMIT:
            raise BetterAuthError(
                "Exceeded candidate account scan limit while resolving account key for "
                f"provider {json.dumps(provider_id)}."
            )
        exact = [r for r in rows if r["providerId"] == provider_id and r["accountId"] == account_id]
        if len(exact) > 1:
            raise BetterAuthError(
                "Multiple accounts match the same accountId for provider "
                f"{json.dumps(provider_id)}. Resolve duplicate account identities "
                "before continuing."
            )
        return exact[0] if exact else None

    async def find_account_owner_by_key(
        self, provider_id: str, account_id: str
    ) -> tuple[dict[str, Any], dict[str, Any] | None] | None:
        """``(account, user)`` for the key, ``user`` None when the row is orphaned; None
        when no account matches (TS v1.7.6 ``findAccountOwnerByKey``,
        db/internal-adapter.ts:1002, which joins the user in the same query)."""
        account = await self.find_account_by_key(provider_id, account_id)
        if account is None:
            return None
        user = await self.adapter.find_one("user", [Where("id", account["userId"])])
        return account, user if user is not None and user["id"] == account["userId"] else None

    async def update_password(self, user_id: str, password: str) -> None:
        """Set the password on a user's credential account (TS
        ``internalAdapter.updatePassword``, db/internal-adapter.ts:1023) — backs the
        admin ``/admin/set-user-password`` endpoint when a credential account exists.

        ponytail: single-row ``_update`` (there is one credential account per user);
        TS uses ``updateManyWithHooks``. Swap to a hook-running update-many only if
        multi-credential accounts ever become possible.
        """
        await self._update(
            "account",
            [Where("userId", user_id), Where("providerId", "credential")],
            {"password": password},
            custom_fn=None,
        )

    # --- verification ------------------------------------------------------------------

    async def _stored_identifier(self, identifier: str) -> tuple[Any, str]:
        """(``storeIdentifier`` option, at-rest identifier) for ``identifier`` — the
        raw value when unset/``plain``, else the hash. When no option is configured
        the stored id equals the raw id, so the DB-default path is unchanged."""
        option = _get_storage_option(identifier, self.verification_store_identifier)
        stored = await _process_identifier(identifier, option)
        return option, stored

    async def create_verification_value(
        self, data: dict[str, Any], *, force_allow_id: bool = False
    ) -> dict[str, Any] | None:
        _, stored = await self._stored_identifier(data["identifier"])
        now = _now()
        payload = {"createdAt": now, "updatedAt": now, **data, "identifier": stored}
        custom_fn: CustomFn | None = None
        if self.secondary_storage:
            ss = self.secondary_storage

            async def _fn(vdata: dict[str, Any]) -> dict[str, Any]:
                ttl = _ttl_seconds(_expires_ms(vdata["expiresAt"]), _now_ms())
                if ttl > 0:
                    await ss.set(f"verification:{stored}", _dumps(vdata), ttl)
                return vdata

            custom_fn = {"fn": _fn, "execute_main_fn": self.verification_store_in_database}
        return await self._create(
            "verification", payload, force_allow_id=force_allow_id, custom_fn=custom_fn
        )

    async def restore_verification_value(
        self, identifier: str, value: str, consumed: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Write a consumed value back, such as a code with one more failed attempt (TS
        v1.7.30 db/verification.ts ``restoreVerification``). It yields to a value issued
        after the consume, which is returned instead; None when a create hook vetoes."""
        _, stored = await self._stored_identifier(identifier)
        issued = await self.find_verification_value(identifier)
        if issued and issued["identifier"] == stored and issued["expiresAt"] > _now():
            return issued
        data = {"value": value, "identifier": identifier, "expiresAt": consumed["expiresAt"]}
        if consumed.get("createdAt"):
            data["createdAt"] = consumed["createdAt"]
        return await self.create_verification_value(data)

    async def find_verification_value(self, identifier: str) -> dict[str, Any] | None:
        option, stored = await self._stored_identifier(identifier)
        if self.secondary_storage:
            cached = await self.secondary_storage.get(f"verification:{stored}")
            if cached:
                parsed = _hydrate_cached_verification(cached)
                if parsed is not None:
                    return parsed
            if option and option != "plain":
                plain_cached = await self.secondary_storage.get(f"verification:{identifier}")
                if plain_cached:
                    parsed = _hydrate_cached_verification(plain_cached)
                    if parsed is not None:
                        return parsed
            if not self.verification_store_in_database:
                return None

        rows = await self.adapter.find_many(
            "verification",
            [Where("identifier", stored)],
            sort_by={"field": "createdAt", "direction": "desc"},
            limit=1,
        )
        if not rows and option and option != "plain":
            rows = await self.adapter.find_many(
                "verification",
                [Where("identifier", identifier)],
                sort_by={"field": "createdAt", "direction": "desc"},
                limit=1,
            )
        found = rows[0] if rows else None
        if self.verification_disable_cleanup:
            return found
        # TS b77e78341 findVerificationValue: sweep expired rows at most once a minute
        # (readers check expiresAt themselves); in between, a found expired row takes
        # every expired row of its identifier with it.
        now_ms = _now_ms()
        expired = Where("expiresAt", _now(), "lt")
        if now_ms >= self._verification_cleanup["next"]:
            self._verification_cleanup["next"] = now_ms + 60_000
            await self._delete_many("verification", [expired])
        elif found and _expires_ms(found["expiresAt"]) < now_ms:
            await self._delete_many(
                "verification", [Where("identifier", found["identifier"]), expired]
            )
        return found

    async def delete_verification_value(self, verification_id: str) -> None:
        await self._delete("verification", [Where("id", verification_id)])

    async def consume_verification_value(self, identifier: str) -> dict[str, Any] | None:
        """Atomically consume the single-use verification row(s) for ``identifier``.

        The first concurrent caller receives the *latest* row (``createdAt`` desc);
        every racer receives ``None``. Consuming invalidates the whole identifier —
        all its rows are deleted — so stale rows can never be replayed. A row past
        its ``expiresAt`` is still deleted but returns ``None``, so a non-None return
        means "valid": callers do NOT need their own expiry gate. This is the race
        gate every OTP / magic-link / one-time-token single-use guarantee rests on
        (TS ``internalAdapter.consumeVerificationValue``, db/internal-adapter.ts:1254).

        The DB path's per-identifier lock is the in-process analogue of TS
        ``withVerificationConsumeLock`` and, together with the adapter transaction,
        makes find-then-delete a single critical section under a scheduler that can
        interleave real DB awaits.

        The secondary-storage-only path (``storeInDatabase`` false) consumes through the
        store's ``get_and_delete``, which TS v1.7.6 requires (core/src/db/type.ts:330). A
        store without it keeps the TS 1.6 fallback: an in-process lock around get+delete,
        which cannot coordinate across processes, with a one-time warning.
        """
        option, stored = await self._stored_identifier(identifier)
        identifiers_to_try = [stored, identifier] if (option and option != "plain") else [stored]
        consumed: dict[str, Any] | None = None

        if self.secondary_storage and not self.verification_store_in_database:
            ss = self.secondary_storage

            async def _consume_cache_key(key: str) -> dict[str, Any] | None:
                get_and_delete = getattr(ss, "get_and_delete", None)
                if get_and_delete is not None:
                    return _hydrate_cached_verification(await get_and_delete(key))
                global _warned_non_atomic_consume
                if not _warned_non_atomic_consume:
                    _warned_non_atomic_consume = True
                    logger.warning(
                        "Secondary storage does not implement `get_and_delete`, so single-use "
                        "verification values cannot be consumed atomically across processes. "
                        "Implement `get_and_delete` or use database-backed verification storage "
                        "to guarantee single use."
                    )
                async with self._verification_consume_lock(key):
                    parsed = _hydrate_cached_verification(await ss.get(key))
                    if parsed is None:
                        return None
                    await ss.delete(key)
                    return parsed

            for stored_id in identifiers_to_try:
                cached = await _consume_cache_key(f"verification:{stored_id}")
                if cached is None:
                    continue
                for other in identifiers_to_try:
                    if other != stored_id:
                        await ss.delete(f"verification:{other}")
                consumed = cached
                break
        else:

            async def _consume_by_identifier(row_id: str) -> dict[str, Any] | None:
                async with self._verification_consume_lock(f"verification:{row_id}"):

                    async def _consume(tx: InternalAdapter) -> dict[str, Any] | None:
                        rows = await tx.adapter.find_many(
                            "verification",
                            [Where("identifier", row_id)],
                            sort_by={"field": "createdAt", "direction": "desc"},
                            limit=1,
                        )
                        latest = rows[0] if rows else None
                        if latest is None:
                            return None
                        # TS 1.6.29 db/internal-adapter.ts:1332 consumeOneWithHooks:
                        # delete.before sees the latest row, consumeOne(latest.id) is the
                        # race gate, stale rows go next, delete.after sees the consumed row.
                        _, aborted = await tx._run_before("verification", "delete", latest, None)
                        if aborted:
                            return None
                        row = await tx.adapter.consume_one(
                            "verification", [Where("id", latest["id"])]
                        )
                        if row is None:
                            return None
                        await tx.adapter.delete_many("verification", [Where("identifier", row_id)])
                        await tx._queue_after("verification", "delete", row, None)
                        return row

                    return await self.transaction(_consume)

            for stored_id in identifiers_to_try:
                consumed = await _consume_by_identifier(stored_id)
                if consumed:
                    break
            if consumed and self.secondary_storage:
                for stored_id in identifiers_to_try:
                    await self.secondary_storage.delete(f"verification:{stored_id}")

        if consumed is None or consumed["expiresAt"] < _now():
            return None
        return consumed

    def _verification_consume_lock(self, identifier: str) -> asyncio.Lock:
        lock = self._consume_locks.get(identifier)
        if lock is None:
            lock = asyncio.Lock()
            self._consume_locks[identifier] = lock
        return lock

    async def update_verification_by_identifier(
        self, identifier: str, data: dict[str, Any]
    ) -> dict[str, Any] | None:
        """TS ``updateVerificationByIdentifier`` (db/internal-adapter.ts, fcd3cbf4a): the
        updated value, or None when a ``verification.update.before`` hook vetoed it (no
        store changed) or nothing is stored for ``identifier``."""
        _, stored = await self._stored_identifier(identifier)
        key = f"verification:{stored}"
        ss = self.secondary_storage

        async def write_cache(update: dict[str, Any]) -> dict[str, Any] | None:
            cached = await ss.get(key) if ss else None
            parsed = _safe_json(cached) if cached else None
            if not ss or not parsed:
                return None
            updated = {**parsed, **update}
            expires = updated.get("expiresAt") or parsed.get("expiresAt")
            ttl = _ttl_seconds(_expires_ms(expires), _now_ms())
            if ttl > 0:
                await ss.set(key, _dumps(updated), ttl)
            return _parse_dates(updated)

        where = [Where("identifier", stored)]
        if ss and not self.verification_store_in_database:
            custom = {"fn": write_cache, "execute_main_fn": False}
            return await self._update("verification", where, data, custom_fn=custom)
        # the database decides whether the update happened; the cached copy follows it
        return await self._update(
            "verification", where, data, custom_fn=None, on_updated=write_cache if ss else None
        )

    async def delete_verification_by_identifier(self, identifier: str) -> None:
        """TS ``deleteVerificationByIdentifier`` (db/internal-adapter.ts:1207) — clears
        every row for the identifier."""
        _, stored = await self._stored_identifier(identifier)
        if self.secondary_storage:
            await self.secondary_storage.delete(f"verification:{stored}")
        if not self.secondary_storage or self.verification_store_in_database:
            await self._delete_many("verification", [Where("identifier", stored)])

    async def reserve_verification_value(
        self, identifier: str, value: str, expires_at: datetime
    ) -> bool:
        """First-writer-wins create keyed by a primary key derived from ``identifier``;
        True when this caller created the row (TS v1.7.6 ``reserveVerificationValue``,
        db/internal-adapter.ts:1530).

        The id is base64url(SHA-256("reserve:" + identifier)) without padding, so the
        primary key is the gate. A create error is confirmed as a duplicate by re-reading
        the row. The memory adapter refuses a duplicate id too, so reservations hold
        there (TS's memory adapter does not, so TS is best-effort there).
        """
        full_id, short_id = _deterministic_id_candidates(
            hashlib.sha256(("reserve:" + identifier).encode()).digest(),
            getattr(getattr(self.adapter, "advanced", None), "generate_id", True),
        )
        _, stored = await self._stored_identifier(identifier)
        if self.secondary_storage and not self.verification_store_in_database:
            raise BetterAuthError(
                "reserveVerificationValue requires database-backed verification storage. "
                "Set verification.storeInDatabase to true for flows that reserve "
                "verification values."
            )
        now = _now()

        async def create_marker(row_id: str) -> None:
            await self.adapter.create(
                "verification",
                {
                    "id": row_id,
                    "identifier": stored,
                    "value": value,
                    "expiresAt": expires_at,
                    "createdAt": now,
                    "updatedAt": now,
                },
                force_allow_id=True,
            )

        async def marker_exists(row_id: str | None) -> bool:
            return bool(row_id) and bool(
                await self.adapter.find_one("verification", [Where("id", row_id)])
            )

        # TS 9f92fda76 (reverted upstream, so v1.7.32 still fails on MySQL): the full id
        # is 43 characters and a varchar(36) id column (MySQL, SQL Server) refuses it.
        # Such a column falls back to the first 36 characters; every other database
        # keeps the full id, so markers still collide with rows earlier releases wrote.
        if await marker_exists(short_id):
            return False
        reservation_id = full_id
        try:
            await create_marker(full_id)
        except Exception as error:
            if short_id and _is_value_too_long(error):
                reservation_id = short_id
                try:
                    await create_marker(short_id)
                except Exception:
                    if await marker_exists(short_id):
                        return False
                    raise
            else:
                # a create error is ambiguous across adapters: confirm the duplicate
                # by re-reading (non-strict MySQL truncates to the short id)
                if await marker_exists(full_id) or await marker_exists(short_id):
                    return False
                raise
        if self.secondary_storage:
            ttl = _ttl_seconds(_dt_ms(expires_at), _now_ms())
            if ttl > 0:
                await self.secondary_storage.set(
                    f"verification:{stored}",
                    _dumps(
                        {
                            "id": reservation_id,
                            "identifier": stored,
                            "value": value,
                            "expiresAt": expires_at,
                        }
                    ),
                    ttl,
                )
        return True

    async def revoke_unproven_account_access(self, user_id: str) -> dict[str, Any] | None:
        """Strip every account link and session a not-yet-verified user accrued before
        control of its email was proven, flip ``emailVerified`` and return the current
        user (TS v1.7.6 ``revokeUnprovenAccountAccess``,
        db/revoke-unproven-account-access.ts:45).

        Called by email-primary proofs (magic-link verify, email-otp sign-in); callers
        mint the session from the returned user. Runs under a verification-value lock;
        a caller that loses the lock waits for the winner and returns the re-read user.
        """
        lock = f"revoke-unproven-account-access:{user_id}"
        try:
            acquired = await self.reserve_verification_value(
                lock, user_id, _now() + timedelta(seconds=_CLEANUP_LOCK_EXPIRES_S)
            )
        except BetterAuthError as error:
            if "requires database-backed verification storage" not in str(error):
                raise
            acquired = True
        if not acquired:
            await self._wait_for_cleanup_lock(lock)
            return await self.adapter.find_one("user", [Where("id", user_id)])
        try:
            # Re-read so the strip sees current state, not the caller's earlier check.
            user = await self.adapter.find_one("user", [Where("id", user_id)])
            if user is None or user.get("emailVerified"):
                return user
            return await self._strip_unproven_access(user_id)
        finally:
            with contextlib.suppress(Exception):
                await self.delete_verification_by_identifier(lock)

    async def _wait_for_cleanup_lock(self, identifier: str) -> None:
        """TS v1.7.6 revoke-unproven-account-access.ts:12 ``waitForCleanupLock``."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _CLEANUP_LOCK_WAIT_S
        while loop.time() < deadline:
            held = await self.find_verification_value(identifier)
            if held is None:
                return
            if held["expiresAt"] <= _now():
                await self.delete_verification_by_identifier(identifier)
                return
            await asyncio.sleep(_CLEANUP_LOCK_POLL_S)

    # --- session (secondary-storage aware) ---------------------------------------------

    async def create_session(
        self,
        user_id: str,
        *,
        dont_remember_me: bool = False,
        override: dict[str, Any] | None = None,
        ip_address: str = "",
        user_agent: str = "",
    ) -> dict[str, Any] | None:
        store_in_db = self.store_session_in_database
        rest = dict(override or {})
        rest.pop("id", None)  # always ignore an override id — new sessions get new ids
        session_id = generate_id() if (self._session_storage and not store_in_db) else None
        now = _now()
        expires_in = DAY if dont_remember_me else self.session_expires_in
        data: dict[str, Any] = {
            **({"id": session_id} if session_id else {}),
            "ipAddress": ip_address,
            "userAgent": user_agent,
            **rest,
            "expiresAt": now + timedelta(seconds=expires_in),
            "userId": user_id,
            "token": generate_id(32),
            "createdAt": rest.get("createdAt") or now,  # TS 6b883aca5
            "updatedAt": now,
        }
        custom_fn: CustomFn | None = None
        if self._session_storage:

            async def _fn(session_data: dict[str, Any]) -> dict[str, Any]:
                await self._store_session_kv(user_id, data, session_data)
                return session_data

            custom_fn = {"fn": _fn, "execute_main_fn": store_in_db}
        return await self._create("session", data, force_allow_id=True, custom_fn=custom_fn)

    async def _store_session_kv(
        self, user_id: str, data: dict[str, Any], session_data: dict[str, Any]
    ) -> None:
        ss = self._session_storage
        assert ss is not None
        now_ms = _now_ms()
        token = data["token"]
        expires_ms = _dt_ms(data["expiresAt"])
        list_key = f"active-sessions-{user_id}"

        current = await ss.get(list_key)
        entries: list[dict[str, Any]] = []
        if current:
            # TS internal-adapter.ts:413-414: `list = safeJSONParse(currentList) || []` —
            # a corrupt active-sessions list is treated as empty, never raised.
            entries = [
                s
                for s in (_safe_json(current) or [])
                if s["expiresAt"] > now_ms and s["token"] != token
            ]
        entries = sorted(
            [*entries, {"token": token, "expiresAt": expires_ms}], key=lambda s: s["expiresAt"]
        )
        furthest = entries[-1]["expiresAt"] if entries else expires_ms
        furthest_ttl = _ttl_seconds(furthest, now_ms)
        if furthest_ttl > 0:
            await ss.set(list_key, _dumps(entries), furthest_ttl)

        user = await self.adapter.find_one("user", [Where("id", user_id)])
        session_ttl = _ttl_seconds(expires_ms, now_ms)
        if session_ttl > 0:
            await ss.set(token, _dumps({"session": session_data, "user": user}), session_ttl)

    async def find_session(self, token: str) -> dict[str, Any] | None:
        if self._session_storage:
            raw = await self._session_storage.get(token)
            if not raw and not self.store_session_in_database:
                return None
            if raw:
                # TS internal-adapter.ts:489-493: `const s = safeJSONParse(...); if (!s)
                # return null;` — a corrupt payload is a hard miss, no DB fallback (the
                # fallback below only runs when the KV key is absent, not corrupt).
                s = _safe_json(raw)
                if s is None:
                    return None
                return {
                    "session": _parse_dates(s["session"]),
                    "user": _parse_dates(s["user"]),
                }
        session = await self.adapter.find_one("session", [Where("token", token)])
        if session is None:
            return None
        user = await self.adapter.find_one("user", [Where("id", session["userId"])])
        if user is None:
            return None
        return {"session": session, "user": user}

    async def list_sessions(self, user_id: str) -> list[dict[str, Any]]:
        if self._session_storage:
            raw = await self._session_storage.get(f"active-sessions-{user_id}")
            if not raw:
                return []
            now_ms = _now_ms()
            seen: set[str] = set()
            sessions: list[dict[str, Any]] = []
            for entry in _safe_json(raw) or []:
                token = entry["token"]
                if entry["expiresAt"] <= now_ms or token in seen:
                    continue
                seen.add(token)
                data = await self._session_storage.get(token)
                if not data:
                    continue
                # TS ea38fcac7 / db/internal-adapter.ts:247-263: a corrupt or JSON-null
                # payload is skipped, never aborting the rest of the list.
                parsed = _safe_json(data)
                if not isinstance(parsed, dict) or not parsed.get("session"):
                    continue
                sessions.append(_parse_dates(parsed["session"]))
            return sessions
        return await self.adapter.find_many("session", [Where("userId", user_id)], limit=NO_LIMIT)

    async def update_session(self, token: str, values: dict[str, Any]) -> dict[str, Any] | None:
        custom_fn: CustomFn | None = None
        if self._session_storage:

            async def _fn(data: dict[str, Any]) -> dict[str, Any] | None:
                return await self._update_session_kv(token, data)

            custom_fn = {"fn": _fn, "execute_main_fn": self.store_session_in_database}
        return await self._update("session", [Where("token", token)], values, custom_fn=custom_fn)

    async def _update_session_kv(self, token: str, data: dict[str, Any]) -> dict[str, Any] | None:
        ss = self._session_storage
        assert ss is not None
        current = await ss.get(token)
        if not current:
            return None
        # TS internal-adapter.ts:644-648: `const parsedSession = safeJSONParse(currentSession);
        # if (!parsedSession) return null;` — a corrupt payload degrades to None, not raised.
        parsed = _safe_json(current)
        if parsed is None:
            return None
        merged = _parse_dates({**parsed["session"], **data})
        now_ms = _now_ms()
        expires_ms = _dt_ms(merged["expiresAt"])
        session_ttl = _ttl_seconds(expires_ms, now_ms)
        if session_ttl > 0:
            await ss.set(token, _dumps({"session": merged, "user": parsed["user"]}), session_ttl)
            list_key = f"active-sessions-{merged['userId']}"
            raw = await ss.get(list_key)
            # TS internal-adapter.ts:683-685: `listRaw ? safeJSONParse(listRaw) || [] : []`
            entries = [
                s
                for s in (_safe_json(raw) or [])
                if s["token"] != token and s["expiresAt"] > now_ms
            ]
            entries = sorted(
                [*entries, {"token": token, "expiresAt": expires_ms}],
                key=lambda s: s["expiresAt"],
            )
            # entries always holds the just-added token, so it is never empty
            furthest = int(entries[-1]["expiresAt"])
            if furthest > now_ms:
                await ss.set(list_key, _dumps(entries), _ttl_seconds(furthest, now_ms))
            else:
                await ss.delete(list_key)
        return merged

    async def delete_session(self, token: str) -> None:
        if self._session_storage:
            raw = await self._session_storage.get(token)
            if raw:
                # TS internal-adapter.ts:722-730: `const { session } = safeJSONParse(data)
                # ?? {}; if (!session) { logger.error(...); return; }` — a corrupt payload
                # and a parsed-but-sessionless one both destructure to no session, and
                # either way TS logs and returns WITHOUT deleting the key.
                parsed = _safe_json(raw) or {}
                session = parsed.get("session") if isinstance(parsed, dict) else None
                if not session:
                    logger.error("Session not found in secondary storage")
                    return
                user_id = session["userId"]
                list_key = f"active-sessions-{user_id}"
                current = await self._session_storage.get(list_key)
                if current:
                    now_ms = _now_ms()
                    filtered = [
                        s
                        for s in (_safe_json(current) or [])
                        if s["expiresAt"] > now_ms and s["token"] != token
                    ]
                    filtered.sort(key=lambda s: s["expiresAt"])
                    furthest = filtered[-1]["expiresAt"] if filtered else None
                    if filtered and furthest and furthest > now_ms:
                        await self._session_storage.set(
                            list_key, _dumps(filtered), _ttl_seconds(furthest, now_ms)
                        )
                    else:
                        await self._session_storage.delete(list_key)
            await self._session_storage.delete(token)
            if not self.store_session_in_database:
                return
        await self._delete("session", [Where("token", token)])

    async def delete_sessions(self, tokens: list[str]) -> None:
        if self._session_storage:
            # TS e6e1b4e81 (db/internal-adapter.ts:811-815): plain parallel deletes —
            # the old get-before-delete was pure waste (deleting an absent key is a no-op).
            ss = self._session_storage
            await asyncio.gather(*(ss.delete(token) for token in tokens))
            if not self.store_session_in_database:
                return
        await self._delete_many("session", [Where("token", tokens, "in")])

    @property
    def _database_stores_sessions(self) -> bool:
        """TS ``databaseStoresSessions`` (db/internal-adapter.ts:50-51)."""
        return not self._session_storage or self.store_session_in_database

    async def delete_user_sessions(self, user_id: str) -> None:
        # fd49908b4 (db/internal-adapter.ts:943-973): same deferred KV cleanup
        references = await self._active_session_references(user_id)
        if not self._database_stores_sessions:
            await self._queue_cached_session_deletion(user_id, references)
            return

        async def revoke() -> None:
            await self._revoke_cached_sessions(user_id, references)

        # TS 47a77c0fd deleteSessionRows: revoke before the delete.after hooks, which can raise
        await self._delete_many("session", [Where("userId", user_id)], on_deleted=revoke)

    async def _revoke_cached_sessions(self, user_id: str, references: list[dict[str, Any]]) -> None:
        """TS ``revokeCachedUserSessions``: the captured sessions plus those listed now
        (one created while the before hooks ran is missing from the first read)."""
        current = await self._active_session_references(user_id)
        await self._queue_cached_session_deletion(user_id, [*references, *current])

    async def _active_session_references(self, user_id: str) -> list[dict[str, Any]]:
        """TS ``getActiveSessionReferences`` (db/internal-adapter.ts:140-148)."""
        if self._session_storage is None:
            return []
        raw = await self._session_storage.get(f"active-sessions-{user_id}")
        return (_safe_json(raw) or []) if raw else []

    async def _queue_cached_session_deletion(
        self, user_id: str, references: list[dict[str, Any]]
    ) -> None:
        """TS ``queueCachedUserSessionDeletion`` + ``deleteCachedUserSessions``
        (db/internal-adapter.ts:150-202): after the transaction commits, drop the captured
        KV sessions and rewrite the active list without them."""
        ss = self._session_storage
        if ss is None:
            return

        async def run() -> None:
            try:
                deleted = {ref["token"] for ref in references}
                for token in deleted:
                    await ss.delete(token)
                list_key = f"active-sessions-{user_id}"
                now_ms = _now_ms()
                remaining = sorted(
                    (
                        ref
                        for ref in await self._active_session_references(user_id)
                        if ref["expiresAt"] > now_ms and ref["token"] not in deleted
                    ),
                    key=lambda ref: ref["expiresAt"],
                )
                if remaining:
                    furthest = remaining[-1]["expiresAt"]
                    await ss.set(list_key, _dumps(remaining), _ttl_seconds(furthest, now_ms))
                else:
                    await ss.delete(list_key)
            except Exception:
                logger.exception("Failed to delete committed user sessions from secondary storage")

        await self._after_commit(run, handled=True)  # TS: queued with onError
