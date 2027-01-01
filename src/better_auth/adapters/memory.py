"""In-memory adapter for development and tests."""

from __future__ import annotations

import copy
from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

from ..config import AdvancedDatabase
from .base import BaseAdapter, SortBy, Where, check_increment


def _lower(value: Any) -> Any:
    return value.lower() if isinstance(value, str) else value


def _eval(row: dict[str, Any], clause: Where) -> bool:
    a: Any = row.get(clause.field)
    b: Any = clause.value
    op = clause.operator
    insensitive = clause.mode == "insensitive"

    if op in ("in", "not_in"):
        if not isinstance(b, (list, tuple, set)):
            raise ValueError(f"operator {op!r} requires an array value")
        values = [_lower(v) for v in b] if insensitive else list(b)
        found = (_lower(a) if insensitive else a) in values
        return found if op == "in" else not found
    if op in ("contains", "starts_with", "ends_with"):
        if not (isinstance(a, str) and isinstance(b, str)):
            return False
        aa = a.lower() if insensitive else a
        bb = b.lower() if insensitive else b
        if op == "contains":
            return bb in aa
        if op == "starts_with":
            return aa.startswith(bb)
        return aa.endswith(bb)
    if op == "eq":
        if b is None:
            return a is None
        return _lower(a) == _lower(b) if insensitive else a == b
    if op == "ne":
        return _lower(a) != _lower(b) if insensitive else a != b
    if op == "gt":
        return a is not None and a > b
    if op == "gte":
        return a is not None and a >= b
    if op == "lt":
        return a is not None and a < b
    if op == "lte":
        return a is not None and a <= b
    raise ValueError(f"Unsupported operator {op!r}")


def _matches(row: dict[str, Any], where: list[Where] | None) -> bool:
    # TS 5ba8bb2c3 memory-adapter.ts:334: (all AND clauses) AND (any OR clause)
    ors = [c for c in where or [] if c.connector == "OR"]
    return all(_eval(row, c) for c in where or [] if c.connector != "OR") and (
        not ors or any(_eval(row, c) for c in ors)
    )


def _sort_key(value: Any) -> tuple[int, Any]:
    # None sorts first (matches TS null ordering); coerce to string for mixed types.
    if value is None:
        return (0, "")
    return (1, value)


class MemoryAdapter(BaseAdapter):
    def __init__(self, advanced: AdvancedDatabase | None = None) -> None:
        super().__init__(advanced)
        self._store: dict[str, list[dict[str, Any]]] = defaultdict(list)

    async def create(
        self,
        model: str,
        data: dict[str, Any],
        *,
        select: list[str] | None = None,
        force_allow_id: bool = False,
    ) -> dict[str, Any]:
        row = self._in(model, data, "create")
        # Act like a primary key: a duplicate id is refused. The check and the append
        # run without an await in between, so concurrent coroutines cannot both pass.
        if row.get("id") is not None and any(r.get("id") == row["id"] for r in self._store[model]):
            raise ValueError(f"duplicate id in {model}")
        self._store[model].append(dict(row))
        return self._out(model, dict(row), select)

    async def find_one(
        self, model: str, where: list[Where], *, select: list[str] | None = None
    ) -> dict[str, Any] | None:
        for r in self._store[model]:
            if _matches(r, where):
                return self._out(model, dict(r), select)
        return None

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
        rows = [dict(r) for r in self._store[model] if _matches(r, where)]
        if sort_by is not None:
            rows.sort(
                key=lambda r: _sort_key(r.get(sort_by["field"])),
                reverse=sort_by.get("direction") == "desc",
            )
        if offset is not None:
            rows = rows[offset:]
        rows = rows[: self._limit(limit)]
        return [self._out(model, r, select) for r in rows]

    async def update(
        self, model: str, where: list[Where], data: dict[str, Any]
    ) -> dict[str, Any] | None:
        if not where:  # fail-closed: bulk writes must use update_many
            return None
        row = self._in(model, data, "update")
        # every match, like an SQL UPDATE; the first one is returned
        matches = [stored for stored in self._store[model] if _matches(stored, where)]
        for stored in matches:
            stored.update(row)
        return self._out(model, dict(matches[0])) if matches else None

    async def update_many(self, model: str, where: list[Where], data: dict[str, Any]) -> int:
        row = self._in(model, data, "update")
        affected = 0
        for stored in self._store[model]:
            if _matches(stored, where):
                stored.update(row)
                affected += 1
        return affected

    async def delete(self, model: str, where: list[Where]) -> None:
        if not where:  # fail-closed
            return
        rows = self._store[model]
        for i, r in enumerate(rows):
            if _matches(r, where):
                del rows[i]
                return

    async def delete_many(self, model: str, where: list[Where]) -> int:
        rows = self._store[model]
        kept = [r for r in rows if not _matches(r, where)]
        deleted = len(rows) - len(kept)
        self._store[model] = kept
        return deleted

    async def count(self, model: str, where: list[Where] | None = None) -> int:
        return sum(1 for r in self._store[model] if _matches(r, where))

    # Native atomic methods: no await between the read and the write, so no other
    # coroutine can interleave (TS v1.7.6 memory-adapter.ts consumeOne/incrementOne).

    async def consume_one(self, model: str, where: list[Where]) -> dict[str, Any] | None:
        rows = self._store[model]
        for i, row in enumerate(rows):
            if _matches(row, where):
                del rows[i]
                return self._out(model, dict(row))
        return None

    async def increment_one(
        self,
        model: str,
        where: list[Where],
        increment: dict[str, Any] | None = None,
        set: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        increment = check_increment(increment, set)
        target = next((r for r in self._store[model] if _matches(r, where)), None)
        if target is None:
            return None
        for field_name, delta in increment.items():
            current = target.get(field_name)
            target[field_name] = (current if isinstance(current, (int, float)) else 0) + delta
        if set is not None:
            target.update(self._in(model, set, "update"))
        return self._out(model, dict(target))

    async def transaction(self, callback: Callable[[BaseAdapter], Awaitable[Any]]) -> Any:
        """Copy-on-write isolation (TS v1.7.6 memory-adapter.ts:151): the callback runs
        against a clone, invisible to concurrent operations; a failure discards the clone,
        a commit replays only the rows the transaction changed. Two writers editing the
        same row resolve last-writer-wins."""
        base = copy.deepcopy(dict(self._store))
        tx = MemoryAdapter(self.advanced)
        tx.schema = self.schema
        tx._store = defaultdict(list, copy.deepcopy(base))
        result = await callback(tx)
        _merge_transaction_into(self._store, base, tx._store)
        return result


def _merge_transaction_into(
    target: dict[str, list[dict[str, Any]]],
    base: dict[str, list[dict[str, Any]]],
    clone: dict[str, list[dict[str, Any]]],
) -> None:
    """Three-way merge of the ``base -> clone`` delta onto the live store, by row id
    (TS v1.7.6 memory-adapter.ts:58 mergeTransactionInto)."""
    for model in {*base, *clone}:
        if model not in clone:
            target.pop(model, None)
            continue
        base_by_id = {r.get("id"): r for r in base.get(model, [])}
        clone_by_id = {r.get("id"): r for r in clone[model]}
        merged: list[dict[str, Any]] = []
        placed = set()
        for live in target.get(model, []):
            row_id = live.get("id")
            before, after = base_by_id.get(row_id), clone_by_id.get(row_id)
            if before is not None and after is None:
                continue  # deleted by the transaction
            merged.append(after if after is not None and after != before else live)
            placed.add(row_id)
        merged.extend(
            r for r in clone[model] if r.get("id") not in base_by_id and r.get("id") not in placed
        )
        target[model] = merged
