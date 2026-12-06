"""Thread-safe LRU registries and sync-to-async execution helpers for repair workflows."""

from __future__ import annotations

import asyncio
import threading
from collections import OrderedDict
from collections.abc import Coroutine
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar

from bugarena.models.bug import BugSpec
from bugarena.models.repro import ReproTestSpec
from bugarena.models.tournament import TournamentRecord

T = TypeVar("T")

MAX_REGISTRY_SIZE = 100


def run_coro_sync(coro: Coroutine[Any, Any, T]) -> T:
    """Execute *coro* from synchronous code even if an asyncio event loop is already active."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class RepairRegistry:
    """Bounded, thread-safe in-memory LRU registries for multi-step repair sessions."""

    def __init__(self, max_size: int = MAX_REGISTRY_SIZE):
        self.max_size = max(1, int(max_size))
        self.lock = threading.Lock()
        self.tournaments: OrderedDict[str, TournamentRecord] = OrderedDict()
        self.repros: OrderedDict[str, ReproTestSpec] = OrderedDict()
        self.bugs: OrderedDict[str, BugSpec] = OrderedDict()

    def store_tournament(self, t_id: str, tournament: TournamentRecord) -> None:
        with self.lock:
            self.tournaments[t_id] = tournament
            self.tournaments.move_to_end(t_id)
            while len(self.tournaments) > self.max_size:
                self.tournaments.popitem(last=False)

    def get_tournament(self, t_id: str) -> TournamentRecord | None:
        with self.lock:
            rec = self.tournaments.get(t_id)
            if rec is not None:
                self.tournaments.move_to_end(t_id)
            return rec

    @staticmethod
    def repro_key(repo_path: Path | str, test_rel_path: str) -> str:
        return f"{Path(repo_path).resolve()}::{test_rel_path}"

    def store_repro(self, repo_path: Path | str, test_rel_path: str, spec: ReproTestSpec) -> None:
        key = self.repro_key(repo_path, test_rel_path)
        with self.lock:
            self.repros[key] = spec
            self.repros.move_to_end(key)
            if len(self.repros) > self.max_size:
                self.repros.popitem(last=False)

    def lookup_repro(self, repo_path: Path | str, test_rel_path: str | None = None) -> ReproTestSpec | None:
        resolved_prefix = f"{Path(repo_path).resolve()}::"
        with self.lock:
            if test_rel_path is not None:
                key = f"{resolved_prefix}{test_rel_path}"
                spec = self.repros.get(key)
                if spec is not None:
                    self.repros.move_to_end(key)
                return spec
            for key in reversed(list(self.repros.keys())):
                if key.startswith(resolved_prefix):
                    self.repros.move_to_end(key)
                    return self.repros[key]
            return None

    def store_bug(self, bug_id: str, spec: BugSpec) -> None:
        with self.lock:
            self.bugs[bug_id] = spec
            self.bugs.move_to_end(bug_id)
            while len(self.bugs) > self.max_size:
                self.bugs.popitem(last=False)

    def get_bug(self, bug_id: str) -> BugSpec | None:
        with self.lock:
            spec = self.bugs.get(bug_id)
            if spec is not None:
                self.bugs.move_to_end(bug_id)
            return spec


DEFAULT_REPAIR_REGISTRY = RepairRegistry(max_size=MAX_REGISTRY_SIZE)
