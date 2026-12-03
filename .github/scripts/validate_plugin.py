"""Run Hermes's catalog admission checks (``hermes plugins validate``) on this plugin.

Calls ``hermes_cli.plugin_validate.validate_plugin_dir`` directly: the same checks as the
CLI, without the ``hermes`` launcher bootstrapping its isolated package-manager runtime
(which rebuilds every dependency from source on a cold CI cache). Exit code 1 on any failure.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path


def main() -> int:
    os.environ.setdefault("HERMES_HOME", tempfile.mkdtemp(prefix="motta-validate-"))
    import faulthandler

    faulthandler.dump_traceback_later(240, exit=False)  # show where a stalled check is waiting
    from hermes_cli.plugin_validate import validate_plugin_dir

    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[2])
    report = validate_plugin_dir(root)
    for name, ok, detail in report.checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f" - {detail}" if detail else ""))
    for warning in report.warnings:
        print(f"WARN {warning}")
    print("Validation passed." if report.ok else "Validation failed.")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
