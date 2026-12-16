"""The event loop the sync integrations (Flask, Django) run the async core on."""

from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import Coroutine
from typing import Any


class LoopThread:
    """One persistent loop in a daemon thread, started on the first call.

    A fork copies the loop but not its thread, so a server that loads the app before
    forking its workers (uWSGI, ``gunicorn --preload``) would wait forever on a loop
    nobody runs. Each process therefore starts its own.

    ponytail: no close()/shutdown seam, the daemon thread lives with the process; add a
    close() method if teardown ever matters.
    """

    def __init__(self, name: str) -> None:
        self._name = name
        self._lock = threading.Lock()
        self._pid: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def run(self, coro: Coroutine[Any, Any, Any]) -> Any:
        with self._lock:
            if self._loop is None or self._pid != os.getpid():
                self._loop = asyncio.new_event_loop()
                self._pid = os.getpid()
                threading.Thread(
                    target=self._loop.run_forever, name=self._name, daemon=True
                ).start()
            loop = self._loop
        return asyncio.run_coroutine_threadsafe(coro, loop).result()
