"""Tests for routing native OS cases without losing verification coverage."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest


@pytest.fixture()
def router(monkeypatch):
    script_dir = Path(__file__).resolve().parents[2] / "scripts" / "ci"
    monkeypatch.syspath_prepend(str(script_dir))
    return importlib.import_module("run_platform_verification")


def test_linux_routes_only_cases_required_on_another_runner(router):
    routed = {
        arg.removeprefix("--deselect=")
        for arg in router.pytest_args("linux")
        if arg.startswith("--deselect=")
    }
    assert routed == set(router.NATIVE_CASES["windows"]) | set(
        router.NATIVE_CASES["macos"]
    )


def test_native_shard_rejects_wrong_platform(router, monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        sys, "argv", ["run", "--shard", "windows", "--output", str(tmp_path / "report")]
    )
    with pytest.raises(SystemExit, match="2"):
        router.main()


def test_native_evidence_requires_every_parameterized_case(router, tmp_path):
    report = tmp_path / "report.json"
    nodes = [
        {"nodeid": f"{case}[{i}]", "outcome": "passed"}
        for case, count in router.NATIVE_CASES["windows"].items()
        for i in range(count)
    ]
    report.write_text(json.dumps({"tests": nodes}), encoding="utf-8")
    router.require_native_evidence("windows", report)
    nodes[0]["outcome"] = "skipped"
    report.write_text(json.dumps({"tests": nodes}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unexpected number"):
        router.require_native_evidence("windows", report)
    nodes[0] = {"nodeid": "unrelated.py::test_unrelated", "outcome": "passed"}
    report.write_text(json.dumps({"tests": nodes}), encoding="utf-8")
    with pytest.raises(ValueError, match="0/1"):
        router.require_native_evidence("windows", report)
