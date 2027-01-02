"""Checks that strict pytest evidence cannot silently omit collection results."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPORTER = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "run_pytest_json.py"


@pytest.mark.parametrize(
    ("module", "returncode", "expected_success", "outcome", "nodeid"),
    [
        ("def test_pass(): pass\n", 0, True, "passed", "test_probe.py::test_pass"),
        (
            "import pytest\npytest.importorskip('jw_absent_probe_dep')\n",
            1,
            False,
            "skipped",
            "collection::test_probe.py",
        ),
        (
            "raise RuntimeError('broken collection')\n",
            2,
            False,
            "failed",
            "collection::test_probe.py",
        ),
    ],
)
def test_json_report_includes_collection_outcomes(
    tmp_path: Path,
    module: str,
    returncode: int,
    expected_success: bool,
    outcome: str,
    nodeid: str,
) -> None:
    (tmp_path / "test_probe.py").write_text(module, encoding="utf-8")
    (tmp_path / "test_good.py").write_text("def test_good(): pass\n", encoding="utf-8")
    report_file = tmp_path / "report.json"

    run = subprocess.run(
        [sys.executable, str(REPORTER), "--output", str(report_file), "--", "-q"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert run.returncode == returncode, run.stdout + run.stderr
    report = json.loads(report_file.read_text(encoding="utf-8"))
    assert report["success"] is expected_success
    assert report[outcome] == (2 if expected_success else 1)
    assert {entry["nodeid"]: entry["outcome"] for entry in report["tests"]}[
        nodeid
    ] == outcome
