"""Database error classification (TS ``core/db/errors.ts``)."""

from __future__ import annotations

import re

#: TS ``UNIQUE_VIOLATION_CODES`` (23adcb11d): MongoDB, MySQL, SQLite, PostgreSQL, SQL
#: Server and Prisma codes for a unique or primary key violation
_UNIQUE_VIOLATION_CODES = frozenset(
    {
        "11000",
        "11001",
        "1062",
        "2067",
        "23505",
        "2601",
        "2627",
        "ER_DUP_ENTRY",
        "ER_DUP_ENTRY_WITH_KEY_NAME",
        "ER_DUP_UNIQUE",
        "P2002",
        "SQLITE_CONSTRAINT_PRIMARYKEY",
        "SQLITE_CONSTRAINT_ROWID",
        "SQLITE_CONSTRAINT_UNIQUE",
    }
)
#: ER_DUP_UNIQUE and ER_DUP_ENTRY_WITH_KEY_NAME by number: Python MySQL drivers give only
#: the errno (``args[0]``), where TS matches these names on ``code``
_MYSQL_DUPLICATE_ERRNOS = frozenset({1169, 1586})
#: SQLite primary key and rowid extended codes, matched only on ``sqlite_errorcode``:
#: MySQL uses errno 1555 for another error (TS ``NODE_SQLITE_KEY_ERRCODES``)
_SQLITE_KEY_ERRCODES = frozenset({1555, 2579})
_UNIQUE_VIOLATION_MESSAGE = re.compile(
    r"unique(?: key)? constraint|duplicate (?:entry|key)|e11000", re.IGNORECASE
)
#: codes shared by unique, check and not-null failures, so SQLite's wording decides;
#: libSQL reports PROXY_ERROR for a write a replica forwarded to the primary
_SQLITE_CONSTRAINT_MESSAGE_CODES = frozenset({"SQLITE_CONSTRAINT", "PROXY_ERROR"})
_SQLITE_UNIQUE_MESSAGE = re.compile(r"UNIQUE constraint failed")

#: where Python drivers keep the failure code: pymysql and aiomysql in ``args[0]``,
#: psycopg2 ``pgcode``, asyncpg and psycopg 3 ``sqlstate``, sqlite3 (3.11+)
#: ``sqlite_errorname``, others ``code``/``errno``/``number``
_CODE_ATTRS = ("code", "errcode", "errno", "number", "pgcode", "sqlstate", "sqlite_errorname")


def _mysql_errno(error: BaseException) -> int | None:
    args = getattr(error, "args", ())
    first = args[0] if args else None
    return first if isinstance(first, int) and not isinstance(first, bool) else None


def _codes(error: BaseException) -> list[object]:
    codes = [getattr(error, attr, None) for attr in _CODE_ATTRS]
    codes.append(_mysql_errno(error))
    return [code for code in codes if code is not None]


def _has_unique_violation(error: object, seen: set[int]) -> bool:
    if not isinstance(error, BaseException) or id(error) in seen:
        return False
    seen.add(id(error))
    codes = _codes(error)
    if any(str(code) in _UNIQUE_VIOLATION_CODES for code in codes):
        return True
    if _mysql_errno(error) in _MYSQL_DUPLICATE_ERRNOS:
        return True
    if getattr(error, "sqlite_errorcode", None) in _SQLITE_KEY_ERRCODES:
        return True
    # a wrapper (SQLAlchemy's ``.orig``, an explicit ``raise ... from``) may echo the
    # query in its message, so the driver error it carries is read instead
    cause = getattr(error, "orig", None) or error.__cause__
    if cause is not None:
        return _has_unique_violation(cause, seen)
    message = str(error)
    if any(str(code) in _SQLITE_CONSTRAINT_MESSAGE_CODES for code in codes):
        return bool(_SQLITE_UNIQUE_MESSAGE.search(message))
    if codes:  # another driver code names the failure; its message can echo user input
        return False
    return bool(_UNIQUE_VIOLATION_MESSAGE.search(message))


def is_unique_violation(error: object) -> bool:
    """Whether ``error`` is a unique or primary key violation, by the driver's code, or
    by its message only when it carries no code (TS ``isUniqueViolation``, 23adcb11d).
    Follows SQLAlchemy's ``.orig`` and ``__cause__`` to the driver error."""
    return _has_unique_violation(error, set())
