"""Run every module's built-in ``__main__`` self-test under pytest.

These exercise each module in isolation with hand-built inputs; the integration
suite (``tests/integration``) is what proves behaviour inside the real Hermes loop.
"""

from __future__ import annotations

import os
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULES_DIR = ROOT / "hermes_guardrails" / "modules"
NAMES = sorted(
    info.name for info in pkgutil.iter_modules([str(MODULES_DIR)]) if not info.name.startswith("_")
)


@pytest.mark.parametrize("name", NAMES)
def test_module_self_test(name, tmp_path):
    env = {**os.environ, "HERMES_HOME": str(tmp_path), "HOME": str(tmp_path)}
    proc = subprocess.run(
        [sys.executable, "-m", f"hermes_guardrails.modules.{name}"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
