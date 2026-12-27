"""Run one mandatory shard of the strict verification gate on its native OS."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from run_pytest_json import main as run_pytest

HARDWARE = "tests/hardware/test_hardware_profiles.py::TestTotalRamGb"
WIN_CHILD = "tests/tools/test_shell_exec.py::TestSanitizedEnvWindowsKeys"
WIN_ALIAS = (
    "tests/security/test_file_policy.py::"
    "test_windows_aliases_of_secret_files_are_blocked"
)
NATIVE_CASES = {
    "windows": {
        f"{HARDWARE}::test_total_ram_gb_windows": 1,
        WIN_ALIAS: 6,
        f"{WIN_CHILD}::test_windows_env_vars_reach_the_subprocess": 1,
        f"{WIN_CHILD}::test_real_windows_child_bootstraps_and_resolves_localhost": 1,
    },
    "macos": {f"{HARDWARE}::test_total_ram_gb_darwin": 1},
}
PLATFORMS = {"linux": "linux", "windows": "win32", "macos": "darwin"}


def pytest_args(shard: str) -> list[str]:
    if shard in NATIVE_CASES:
        return [*NATIVE_CASES[shard], "-rs"]
    routed_cases = [case for cases in NATIVE_CASES.values() for case in cases]
    if len(set(routed_cases)) != len(routed_cases):
        raise ValueError("A native test was assigned to multiple runners.")
    return [
        "tests/",
        "-m",
        "not live and not cloud and not hub",
        "-rs",
        *(f"--deselect={case}" for case in routed_cases),
    ]


def require_native_evidence(shard: str, report_path: Path) -> None:
    """Check that every routed test family ran its exact expected case count."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    cases = NATIVE_CASES[shard]
    nodeids = [
        test["nodeid"] for test in report["tests"] if test["outcome"] == "passed"
    ]
    if len(nodeids) != len(set(nodeids)) or len(nodeids) != sum(cases.values()):
        raise ValueError(f"Unexpected number of passed cases for {shard}.")
    for case, expected in cases.items():
        found = sum(node == case or node.startswith(f"{case}[") for node in nodeids)
        if found != expected:
            raise ValueError(f"{shard}: {case} passed {found}/{expected} cases.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", required=True, choices=PLATFORMS)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != PLATFORMS[args.shard]:
        parser.error(f"{args.shard} shard cannot run on {sys.platform}.")
    result = run_pytest(["--output", str(args.output), "--", *pytest_args(args.shard)])
    if result == 0 and args.shard in NATIVE_CASES:
        require_native_evidence(args.shard, args.output)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
