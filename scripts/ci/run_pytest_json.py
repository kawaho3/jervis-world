"""Run pytest and emit a canonical JSON verification report."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

import pytest


class JsonReportPlugin:
    """Collect per-test outcomes into the canonical CI JSON schema."""

    def __init__(self) -> None:
        self._records: dict[str, dict[str, Any]] = {}

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        """Do not silently lose tests skipped or failed during collection."""
        if report.passed:
            return
        nodeid = f"collection::{report.nodeid}"
        self._records[nodeid] = {
            "nodeid": nodeid,
            "outcome": "skipped" if report.skipped else "failed",
            "duration": 0.0,
        }

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Record setup, call, and teardown outcomes without double-counting."""
        nodeid = report.nodeid
        current = self._records.get(nodeid)

        if report.when == "call":
            if report.passed:
                outcome = "xpassed" if hasattr(report, "wasxfail") else "passed"
            elif report.skipped:
                outcome = "xfailed" if hasattr(report, "wasxfail") else "skipped"
            else:
                outcome = "failed"
            duration = round(float(report.duration), 6)
            self._records[nodeid] = {
                "nodeid": nodeid,
                "outcome": outcome,
                "duration": duration,
            }
            return

        if report.when == "setup" and report.skipped:
            self._records[nodeid] = {
                "nodeid": nodeid,
                "outcome": "skipped",
                "duration": round(float(report.duration), 6),
            }
            return

        if report.failed:
            duration = round(float(report.duration), 6)
            if current is not None:
                duration = round(float(current["duration"]) + duration, 6)
            self._records[nodeid] = {
                "nodeid": nodeid,
                "outcome": "failed",
                "duration": duration,
            }

    def build_report(self, exit_code: int, duration_seconds: float) -> dict[str, Any]:
        """Build the canonical JSON summary dictionary."""
        tests = list(self._records.values())
        total = len(tests)
        passed = sum(1 for item in tests if item["outcome"] == "passed")
        failed = sum(1 for item in tests if item["outcome"] == "failed")
        skipped = sum(
            1 for item in tests if item["outcome"] in {"skipped", "xfailed", "xpassed"}
        )
        success = (
            exit_code == 0
            and total > 0
            and failed == 0
            and skipped == 0
            and passed == total
        )
        return {
            "success": success,
            "exit_code": int(exit_code),
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "duration_seconds": round(duration_seconds, 6),
            "tests": tests,
        }


def parse_args(argv: list[str] | None = None) -> tuple[argparse.Namespace, list[str]]:
    """Parse CLI arguments supporting both --output and --json-report."""
    parser = argparse.ArgumentParser(
        description="Run pytest and write a canonical JSON test report.",
    )
    parser.add_argument(
        "--output",
        "--json-report",
        dest="output",
        required=True,
        help="Destination path for the JSON test report.",
    )
    args, pytest_args = parser.parse_known_args(argv)
    if pytest_args and pytest_args[0] == "--":
        pytest_args = pytest_args[1:]
    return args, pytest_args


def main(argv: list[str] | None = None) -> int:
    """Execute pytest with JsonReportPlugin and persist the JSON report."""
    args, pytest_args = parse_args(argv)
    plugin = JsonReportPlugin()
    start = time.monotonic()
    exit_code = int(pytest.main(pytest_args, plugins=[plugin]))
    elapsed = time.monotonic() - start

    report = plugin.build_report(exit_code=exit_code, duration_seconds=elapsed)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return 0 if report["success"] else (exit_code or 1)


if __name__ == "__main__":
    raise SystemExit(main())
