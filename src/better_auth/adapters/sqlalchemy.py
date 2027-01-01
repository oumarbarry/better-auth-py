"""SQLAlchemy adapter (async). Tables are generated from the merged schema.

Install with: ``pip install better-auth-py[sqlalchemy]``.

Datetimes are stored as naive UTC (portable across SQLite/Postgres/MySQL) and always
returned timezone-aware (UTC). JSON and array fields are stored as JSON strings (matching
better-auth's ``supportsJSON:false``/``supportsArrays:false`` backends).
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    and_,
    func,
    or_,
)
from sqlalchemy import (
    inspect as sa_inspect,
)
from sqlalchemy import (
    select as sa_select,
)
from sqlalchemy.dialects import mysql
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from sqlalchemy.sql import ColumnElement

from ..config import AdvancedDatabase
from ..schema import Field, IntrospectedSchema, Schema, SchemaMismatchError, diff_schema
from .base import BaseAdapter, SortBy, Where, check_increment
from .transform import Caps

logger = logging.getLogger("better_auth")


def _col_type(name: str, spec: Field) -> Any:
    t = spec.type
    if t == "string":
        # TS db/get-migration.ts:850-925: text on PostgreSQL and SQLite; MySQL needs a
        # bounded varchar for keyed columns (ids and foreign keys 36, unique/indexed 255).
        if name == "id" or spec.references is not None:
            return Text().with_variant(String(36), "mysql", "mariadb")
        if spec.unique or spec.index:
            return Text().with_variant(String(255), "mysql", "mariadb")
        return Text()
    if t in ("text", "json", "string[]", "number[]"):
        return Text()
    if t == "number":
        return BigInteger() if spec.bigint else Integer()
    if t == "boolean":
        return Boolean()
    if t == "datetime":
        # A bare MySQL DATETIME drops the milliseconds, so rows created in the same
        # second no longer sort by time. TS get-migration.ts:903 uses timestamp(3), but
        # MariaDB (and MySQL with explicit_defaults_for_timestamp off) gives the first
        # TIMESTAMP column ON UPDATE CURRENT_TIMESTAMP: session.expiresAt would move on
        # every update. DATETIME(3) stores the same values without that.
        return DateTime().with_variant(mysql.DATETIME(fsp=3), "mysql", "mariadb")
    raise ValueError(f"Unknown field type {t!r}")


def _to_storage(value: Any) -> Any:
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _from_storage(value: Any) -> Any:
    if isinstance(value, datetime) and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


class SQLAlchemyAdapter(BaseAdapter):
    # SQLAlchemy handles booleans/dates natively; JSON/arrays are stored as JSON strings.
    CAPS = Caps(booleans=True, dates=True, json=False, arrays=False)

    def __init__(
        self,
        engine: AsyncEngine,
        metadata: MetaData | None = None,
        advanced: AdvancedDatabase | None = None,
    ):
        super().__init__(advanced)
        self.engine = engine
        self.metadata = metadata or MetaData()
        self._tables: dict[str, Table] = {}
        self._active: ContextVar[AsyncConnection | None] = ContextVar("_active", default=None)
        #: None until checked; True when clean; the kept SchemaMismatchError otherwise
        self._schema_verdict: bool | SchemaMismatchError | None = None

    def init(self, schema: Schema) -> None:
        super().init(schema)
        for model, fields in schema.items():
            if model in self._tables:
                continue
            columns: list[Column] = []
            if "id" not in fields:
                # Plugin schemas leave ``id`` implicit; every better-auth table has one.
                fields = {"id": Field("string", required=True), **fields}
            for name, spec in fields.items():
                args: list[Any] = [_col_type(name, spec)]
                if spec.references is not None:
                    ref = spec.references
                    on_delete = (ref.on_delete or "cascade").upper()  # TS get-migration.ts default
                    args.append(ForeignKey(f"{ref.model}.{ref.field}", ondelete=on_delete))
                columns.append(
                    Column(
                        name,
                        *args,
                        primary_key=name == "id",
                        nullable=not spec.required,
                        unique=spec.unique and name != "id",
                        index=spec.index,
                    )
                )
            self._tables[model] = Table(model, self.metadata, *columns)

    async def create_tables(self) -> None:
        """Create missing tables (dev convenience — use real migrations in production)."""
        async with self.engine.begin() as conn:
            await conn.run_sync(self.metadata.create_all)
        self._schema_verdict = None  # the schema changed: check again (TS migrate)

    # --- schema validation (TS v1.7.6 be0e007e2, advanced.database.validateSchema) -----

    async def check_schema(self) -> None:
        """Raise ``SchemaMismatchError`` when the database cannot hold what Better Auth
        writes. A clean or mismatched verdict is kept until ``create_tables`` runs; a
        failure to reach the database is not, so the next call asks again.

        ponytail: concurrent first calls may each introspect once; TS shares one
        promise. Harmless duplicate reads; share a task if introspection gets costly.
        """
        if self._schema_verdict is True or self.advanced.validate_schema is False:
            return
        if self._schema_verdict is None:
            async with self.engine.connect() as conn:
                actual = await conn.run_sync(self._introspect)
            findings = diff_schema(self.schema, actual)
            if not findings:
                self._schema_verdict = True
                return
            self._schema_verdict = SchemaMismatchError(findings)
            logger.error(str(self._schema_verdict))
        if isinstance(self._schema_verdict, SchemaMismatchError):
            raise self._schema_verdict

    def _introspect(self, sync_conn: Any) -> IntrospectedSchema:
        inspector = sa_inspect(sync_conn)
        schema = self.metadata.schema
        present = set(inspector.get_table_names(schema=schema))
        return {
            table: [
                {
                    "name": c["name"],
                    "nullable": c["nullable"],
                    "has_default": c.get("default") is not None or c.get("autoincrement") is True,
                }
                for c in inspector.get_columns(table, schema=schema)
            ]
            for table in self.schema
            if table in present
        }

    # --- connection sharing (item 8: transactions) ------------------------------------

    @asynccontextmanager
    async def _connection(self, write: bool):
        active = self._active.get()
        if active is not None:
            yield active
            return
        await self.check_schema()
        if write:
            async with self.engine.begin() as conn:
                yield conn
        else:
            async with self.engine.connect() as conn:
                yield conn

    async def transaction(self, callback: Callable[[BaseAdapter], Awaitable[Any]]) -> Any:
        if self._active.get() is not None:
            return await callback(self)  # already inside a transaction
        # settle the schema verdict before the transaction holds the connection
        await self.check_schema()
        async with self.engine.begin() as conn:
            token = self._active.set(conn)
            try:
                return await callback(self)
            finally:
                self._active.reset(token)

    # --- query building ---------------------------------------------------------------

    def _table(self, model: str) -> Table:
        try:
            return self._tables[model]
        except KeyError:
            raise KeyError(f"Unknown model {model!r}. Was the adapter initialized?") from None

    @staticmethod
    def _clause(table: Table, c: Where) -> ColumnElement:
        col = table.c[c.field]
        op = c.operator
        insensitive = c.mode == "insensitive"
        if op in ("in", "not_in"):
            if not isinstance(c.value, (list, tuple, set)):
                raise ValueError(f"operator {op!r} requires an array value")
            values = [_to_storage(v) for v in c.value]
            if insensitive:
                lowered = [v.lower() for v in values]
                return (
                    func.lower(col).notin_(lowered)
                    if op == "not_in"
                    else func.lower(col).in_(lowered)
                )
            return col.notin_(values) if op == "not_in" else col.in_(values)

        value = _to_storage(c.value)
        if op == "eq":
            return func.lower(col) == value.lower() if insensitive else col == value
        if op == "ne":
            return func.lower(col) != value.lower() if insensitive else col != value
        if op in ("contains", "starts_with", "ends_with"):
            # autoescape: % and _ in the value match themselves, not as LIKE wildcards
            # (TS 4b382acc5, reverted before 1.7.31).
            target, needle = (func.lower(col), value.lower()) if insensitive else (col, value)
            method = {"contains": "contains", "starts_with": "startswith"}.get(op, "endswith")
            return getattr(target, method)(needle, autoescape=True)
        if op == "gt":
            return col > value
        if op == "gte":
            return col >= value
        if op == "lt":
            return col < value
        if op == "lte":
            return col <= value
        raise ValueError(f"Unsupported operator {op!r}")

    def _condition(self, table: Table, where: list[Where] | None) -> ColumnElement | None:
        if not where:
            return None
        # TS 5ba8bb2c3 (kysely/drizzle adapters): (all AND clauses) AND (any OR clause)
        ands = [self._clause(table, c) for c in where if c.connector != "OR"]
        ors = [self._clause(table, c) for c in where if c.connector == "OR"]
        return and_(*ands, *([or_(*ors)] if ors else []))

    def _row(self, model: str, row: Any, select: list[str] | None) -> dict[str, Any]:
        native = {key: _from_storage(value) for key, value in row._mapping.items()}
        return self._out(model, native, select)

    # --- CRUD -------------------------------------------------------------------------

    async def create(
        self,
        model: str,
        data: dict[str, Any],
        *,
        select: list[str] | None = None,
        force_allow_id: bool = False,
    ) -> dict[str, Any]:
        table = self._table(model)
        row = self._in(model, data, "create")
        values = {k: _to_storage(v) for k, v in row.items()}
        async with self._connection(write=True) as conn:
            await conn.execute(table.insert().values(**values))
        return self._out(model, {k: _from_storage(v) for k, v in row.items()}, select)

    async def find_one(
        self, model: str, where: list[Where], *, select: list[str] | None = None
    ) -> dict[str, Any] | None:
        table = self._table(model)
        stmt = table.select().limit(1)
        cond = self._condition(table, where)
        if cond is not None:
            stmt = stmt.where(cond)
        async with self._connection(write=False) as conn:
            row = (await conn.execute(stmt)).first()
        return self._row(model, row, select) if row is not None else None

    async def find_many(
        self,
        model: str,
        where: list[Where] | None = None,
        *,
        limit: int | None = None,
        sort_by: SortBy | None = None,
        offset: int | None = None,
        select: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        table = self._table(model)
        stmt = table.select()
        cond = self._condition(table, where)
        if cond is not None:
            stmt = stmt.where(cond)
        if sort_by is not None:
            col = table.c[sort_by["field"]]
            stmt = stmt.order_by(col.desc() if sort_by.get("direction") == "desc" else col.asc())
        if offset is not None:
            stmt = stmt.offset(offset)
        stmt = stmt.limit(self._limit(limit))
        async with self._connection(write=False) as conn:
            rows = (await conn.execute(stmt)).all()
        return [self._row(model, r, select) for r in rows]

    async def update(
        self, model: str, where: list[Where], data: dict[str, Any]
    ) -> dict[str, Any] | None:
        if not where:  # fail-closed: bulk writes must use update_many
            return None
        table = self._table(model)
        row = self._in(model, data, "update")
        if not row:  # ``UPDATE ... SET`` with nothing after it is a syntax error
            return await self.find_one(model, where)
        values = {k: _to_storage(v) for k, v in row.items()}
        cond = self._condition(table, where)
        stmt = table.update().values(**values)
        if cond is not None:
            stmt = stmt.where(cond)
        async with self._connection(write=True) as conn:
            await conn.execute(stmt)
        return await self.find_one(model, self._refind(where, row))

    async def update_many(self, model: str, where: list[Where], data: dict[str, Any]) -> int:
        table = self._table(model)
        row = self._in(model, data, "update")
        values = {k: _to_storage(v) for k, v in row.items()}
        cond = self._condition(table, where)
        stmt = table.update().values(**values)
        if cond is not None:
            stmt = stmt.where(cond)
        async with self._connection(write=True) as conn:
            result = await conn.execute(stmt)
        return int(result.rowcount or 0)

    @staticmethod
    def _refind(where: list[Where], data: dict[str, Any]) -> list[Where]:
        # if an updated column was part of the lookup, look it up by its new value
        return [
            Where(c.field, data[c.field]) if c.operator == "eq" and c.field in data else c
            for c in where
        ]

    async def delete(self, model: str, where: list[Where]) -> None:
        if not where:  # fail-closed
            return
        table = self._table(model)
        cond = self._condition(table, where)
        # single delete: pick one primary key, then delete that row. A same-table
        # subquery (``DELETE ... WHERE id IN (SELECT id ... LIMIT 1)``) is refused by
        # MySQL and MariaDB (error 1235), which broke sign-out and every single delete.
        pk = table.c["id"]
        pick = sa_select(pk).limit(1)
        if cond is not None:
            pick = pick.where(cond)
        async with self._connection(write=True) as conn:
            row_id = (await conn.execute(pick)).scalar()
            if row_id is not None:
                await conn.execute(table.delete().where(pk == row_id))

    async def delete_many(self, model: str, where: list[Where]) -> int:
        table = self._table(model)
        cond = self._condition(table, where)
        stmt = table.delete()
        if cond is not None:
            stmt = stmt.where(cond)
        async with self._connection(write=True) as conn:
            result = await conn.execute(stmt)
        return int(result.rowcount or 0)

    async def count(self, model: str, where: list[Where] | None = None) -> int:
        table = self._table(model)
        stmt = sa_select(func.count()).select_from(table)
        cond = self._condition(table, where)
        if cond is not None:
            stmt = stmt.where(cond)
        async with self._connection(write=False) as conn:
            return int((await conn.execute(stmt)).scalar() or 0)

    # --- native atomic methods (RETURNING dialects: PostgreSQL, SQLite >= 3.35) ---------
    # One statement bound to a single row picked by `where`, with `where` re-checked on
    # the row it writes. MySQL and MariaDB (no same-table subquery in a write) lock the
    # row for increments and use the shared guarded fallback for consume.

    def _native(self, returning: bool) -> bool:
        return returning and self.engine.dialect.name in ("postgresql", "sqlite")

    def _one_row(self, table: Table, cond: ColumnElement | None) -> ColumnElement:
        pk = table.c["id"]
        pick = sa_select(pk).limit(1)
        if cond is not None:
            pick = pick.where(cond)
        bound = pk == pick.scalar_subquery()
        return and_(bound, cond) if cond is not None else bound

    async def consume_one(self, model: str, where: list[Where]) -> dict[str, Any] | None:
        if not self._native(self.engine.dialect.delete_returning):
            return await super().consume_one(model, where)
        table = self._table(model)
        stmt = (
            table.delete()
            .where(self._one_row(table, self._condition(table, where)))
            .returning(*table.c)
        )
        async with self._connection(write=True) as conn:
            row = (await conn.execute(stmt)).first()
        return self._row(model, row, None) if row is not None else None

    async def increment_one(
        self,
        model: str,
        where: list[Where],
        increment: dict[str, Any] | None = None,
        set: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        increment = check_increment(increment, set)
        locking = self.engine.dialect.name in ("mysql", "mariadb")
        if not locking and not self._native(self.engine.dialect.update_returning):
            return await super().increment_one(model, where, increment, set)
        table = self._table(model)
        values: dict[str, Any] = {
            name: func.coalesce(table.c[name], 0) + delta for name, delta in increment.items()
        }
        if set is not None:
            values.update({k: _to_storage(v) for k, v in self._in(model, set, "update").items()})
        cond = self._condition(table, where)
        if locking:
            # TS kysely-adapter.ts:931 (v1.7.6): no UPDATE ... RETURNING, so lock the row with
            # SELECT ... FOR UPDATE and update it in the same transaction. Concurrent callers
            # wait on the lock instead of exhausting the compare-and-swap retries.
            pk = table.c["id"]
            pick = sa_select(pk).limit(1).with_for_update()
            if cond is not None:
                pick = pick.where(cond)
            async with self._connection(write=True) as conn:
                row_id = (await conn.execute(pick)).scalar()
                if row_id is None:
                    return None
                guard = pk == row_id if cond is None else and_(pk == row_id, cond)
                if not (await conn.execute(table.update().where(guard).values(**values))).rowcount:
                    return None
                row = (await conn.execute(table.select().where(pk == row_id))).first()
            return self._row(model, row, None) if row is not None else None
        stmt = table.update().where(self._one_row(table, cond)).values(**values).returning(*table.c)
        async with self._connection(write=True) as conn:
            row = (await conn.execute(stmt)).first()
        return self._row(model, row, None) if row is not None else None
