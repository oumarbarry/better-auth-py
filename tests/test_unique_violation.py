"""``is_unique_violation``: TS core/db/errors.ts ``isUniqueViolation`` (23adcb11d)."""

import sqlite3

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from better_auth.adapters.errors import is_unique_violation
from better_auth.adapters.sqlalchemy import SQLAlchemyAdapter
from better_auth.schema import CORE_SCHEMA


class DriverError(Exception):
    def __init__(self, message: str = "write failed", **fields):
        super().__init__(message)
        for key, value in fields.items():
            setattr(self, key, value)


def _wrapped(error: BaseException) -> BaseException:
    """A wrapper whose own message echoes the query, as SQLAlchemy's does."""
    try:
        raise RuntimeError("Failed query: duplicate key") from error
    except RuntimeError as wrapper:
        return wrapper


@pytest.mark.parametrize(
    "fields",
    [
        {"pgcode": "23505"},  # psycopg2
        {"sqlstate": "23505"},  # asyncpg, psycopg 3
        {"args_code": 1062},  # pymysql / aiomysql: Exception(1062, message)
        {"args_code": 1586},  # ER_DUP_ENTRY_WITH_KEY_NAME
        {"args_code": 1169},  # ER_DUP_UNIQUE
        {"number": 2627},  # SQL Server
        {"number": 2601},
        {"code": 11000},  # MongoDB
        {"code": 11001},
        {"code": "P2002"},
        {"code": "ER_DUP_ENTRY", "errno": 1062},
        {"sqlite_errorname": "SQLITE_CONSTRAINT_UNIQUE", "sqlite_errorcode": 2067},
        {"sqlite_errorname": "SQLITE_CONSTRAINT_PRIMARYKEY", "sqlite_errorcode": 1555},
        {"sqlite_errorname": "SQLITE_CONSTRAINT_ROWID", "sqlite_errorcode": 2579},
    ],
)
def test_unique_violations_are_recognized_by_code(fields):
    code = fields.pop("args_code", None)
    error = DriverError(**fields) if code is None else Exception(code, "write failed")
    assert is_unique_violation(error)
    assert is_unique_violation(_wrapped(error))


def test_another_driver_code_is_not_read_from_its_message():
    assert not is_unique_violation(
        DriverError('invalid input syntax for type uuid: "duplicate key"', pgcode="22P02")
    )
    assert not is_unique_violation(
        _wrapped(DriverError('invalid input syntax: "duplicate key"', sqlstate="22P02"))
    )
    assert not is_unique_violation(Exception(1061, "Duplicate key name 'idx'"))
    # MySQL errno 1555 is not the SQLite primary key code it shares a number with
    assert not is_unique_violation(Exception(1555, "You can't use locks with log tables."))
    assert not is_unique_violation(
        DriverError('Document failed validation: "duplicate key"', code=121)
    )
    check = "CHECK constraint failed: name != 'duplicate key'"
    assert not is_unique_violation(DriverError(check, sqlite_errorname="SQLITE_CONSTRAINT_CHECK"))
    assert not is_unique_violation(DriverError(check, sqlite_errorname="SQLITE_CONSTRAINT"))


def test_sqlite_wording_decides_for_the_base_constraint_code():
    assert is_unique_violation(
        DriverError("UNIQUE constraint failed: user.email", sqlite_errorname="SQLITE_CONSTRAINT")
    )
    proxied = "error executing a request on the primary: UNIQUE constraint failed: user.email"
    assert is_unique_violation(DriverError(proxied, code="PROXY_ERROR"))
    assert not is_unique_violation(
        DriverError("NOT NULL constraint failed: user.name", code="PROXY_ERROR")
    )


def test_an_error_without_a_code_is_read_from_its_message():
    assert is_unique_violation(sqlite3.IntegrityError("UNIQUE constraint failed: user.email"))
    planetscale = "vttablet: Duplicate entry 'a' for key 'user.email' (errno 1062)"
    assert is_unique_violation(Exception(planetscale))
    assert not is_unique_violation(Exception("connection reset"))
    assert not is_unique_violation(None)


async def test_real_sqlite_errors_through_the_sqlalchemy_adapter():
    adapter = SQLAlchemyAdapter(create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool))
    adapter.init(CORE_SCHEMA)
    await adapter.create_tables()
    row = {"name": "A", "email": "a@x.com", "emailVerified": False}
    await adapter.create("user", row)
    with pytest.raises(Exception) as duplicate:
        await adapter.create("user", row)
    assert is_unique_violation(duplicate.value)
    with pytest.raises(Exception) as not_null:
        await adapter.create("user", {"email": "b@x.com", "emailVerified": False})
    assert not is_unique_violation(not_null.value)
