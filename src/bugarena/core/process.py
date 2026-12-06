"""Cross-platform process-tree termination helpers."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
from typing import Any


def kill_process_tree(
    proc: subprocess.Popen[Any],
    *,
    taskkill_timeout: float = 5.0,
    wait_timeout: float | None = 3.0,
) -> None:
    """Best-effort termination of *proc* and any child processes."""
    if proc.poll() is not None:
        return

    if os.name == "nt":
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=taskkill_timeout,
                check=False,
            )
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
    else:
        killpg = getattr(os, "killpg", None)
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        killed_group = False
        if killpg is not None:
            with contextlib.suppress(OSError):
                pgid = os.getpgid(proc.pid) if hasattr(os, "getpgid") else proc.pid
                killpg(pgid, sigkill)
                killed_group = True
        if not killed_group:
            with contextlib.suppress(OSError):
                proc.kill()

    if wait_timeout is not None:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=wait_timeout)
