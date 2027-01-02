# Engineering Verification Standard

Every change merged into `main` on `kawaho3/jervis-world` must satisfy all four
verification layers below. Partial verification is treated as failure.

## Tracking Rule (`#15` / `#16`)

- Always link incremental pull requests with `Part of #15` or `Part of #16`.
- Never use closing keywords (`Closes`, `Fixes`, `Resolves`) against `#15` or
  `#16` until every acceptance criterion across all four layers is proven on
  `main`.
- The PR evidence verifier (`scripts/ci/verify-pr-evidence.mjs`) rejects any PR
  body containing closing keywords targeting `#15` or `#16`.

## 4-Layer 100% Completion Checklist

### Layer 1: Static & Policy Checks
- [ ] All workflow files contain zero `continue-on-error: true` directives.
- [ ] Added lines in `src/` and `frontend/src/` contain zero unresolved `TODO`
      or `FIXME` markers.
- [ ] Added code contains zero trust in spoofable raw identity/auth headers:
      `x-actor-roles`, `x-actor-permissions`, `x-actor-id`, `x-role`,
      `x-authenticated-tenant`.
- [ ] Added lines in `src/` contain zero FNV-1a hashes (`fnv1a`, `2166136261`,
      `0x811c9dc5`) or MD5 (`md5`).
- [ ] Code formatting and linting pass with zero warnings/errors.
- [ ] Protected paths have CODEOWNERS review from `@kawaho3`.

### Layer 2: Unit & Contract Tests
- [ ] Added or modified test files contain zero skipped or focused tests
      (`skip`, `only`, `xfail`, `xit`, `xdescribe`, `fit`, `fdescribe`).
- [ ] All CI verifier unit tests pass (`node --test`).
- [ ] All pytest suites execute through `scripts/ci/run_pytest_json.py` with
      `total > 0`, `passed == total`, `failed == 0`, `skipped == 0`, and
      `exit_code == 0`.

### Layer 3: Negative / Before-Fix Proof
- [ ] PR body documents a concrete **Negative / Before-Fix Proof** showing how
      the bug, vulnerability, or policy violation was reproduced prior to the
      change (or demonstrating that the new guard rejects invalid input).
- [ ] Regression tests assert the failure condition is blocked under the fix.

### Layer 4: PR Evidence Gate & Runtime Verification
- [ ] PR template sections (`Acceptance Evidence`, `Negative / Before-Fix Proof`,
      `Verification Commands & Results`) are completely populated with zero
      unchecked `- [ ]` boxes.
- [ ] GitHub Actions workflow `.github/workflows/jervis-world-verification-gate.yml`
      reports `success` for both `policy` and `verification_gate`.
- [ ] Runtime artifacts (JSON test report) pass `scripts/ci/verify-pr-evidence.mjs`.

## Exact Local & CI Commands

### Policy & Evidence Verifier Tests
```bash
node --test scripts/ci/verify-pr-evidence.test.mjs
```

### Validate PR Body & Diff Locally
```bash
node scripts/ci/verify-pr-evidence.mjs \
  --pr-body /path/to/pr-body.md \
  --diff /path/to/pr.diff
```

### Run Pytest with Canonical JSON Report
```bash
uv run python scripts/ci/run_pytest_json.py \
  --output /tmp/pytest-report.json \
  -- tests/
```

The script also accepts `--json-report` as an alias for `--output`:
```bash
uv run python scripts/ci/run_pytest_json.py \
  --json-report /tmp/pytest-report.json \
  -- tests/
```

### Validate JSON Test Report
```bash
node scripts/ci/verify-pr-evidence.mjs \
  --test-report /tmp/pytest-report.json
```

### Full Local Combined Check
```bash
node --test scripts/ci/verify-pr-evidence.test.mjs && \
uv run ruff check scripts/ci/run_pytest_json.py && \
uv run python scripts/ci/run_pytest_json.py --output /tmp/pytest-report.json && \
node scripts/ci/verify-pr-evidence.mjs \
  --pr-body /path/to/pr-body.md \
  --diff /path/to/pr.diff \
  --test-report /tmp/pytest-report.json
```

## Fail-Closed Policy

If any command exits non-zero, any test is skipped, or any required JSON report
field is missing or malformed, verification fails immediately. Do not suppress
failures with `continue-on-error: true`, `|| true`, or unchecked placeholders.
