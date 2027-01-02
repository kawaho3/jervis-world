# AGENTS.md — Standing Engineering Rules

These rules apply equally to human contributors and AI agents working in
`kawaho3/jervis-world`.

## Non-Negotiable Rules

1. **Fail Closed**: Never add `continue-on-error: true` to any workflow under
   `.github/workflows/`, and never mask failing tests with `|| true`, skips, or
   focused test markers (`.skip`, `.only`, `pytest.mark.skip`, `xfail`).
2. **Issue Tracking (`#15` / `#16`)**: Reference incremental PRs with
   `Part of #15` or `Part of #16`. Never write `Closes #15`, `Fixes #15`,
   `Resolves #15`, `Closes #16`, `Fixes #16`, or `Resolves #16`.
3. **Zero Spoofable Header Trust**: Never trust raw inbound headers
   `x-actor-roles`, `x-actor-permissions`, `x-actor-id`, `x-role`, or
   `x-authenticated-tenant`. Derive identity and authorization strictly from
   verified server-side credentials.
4. **No Weak Hashes in `src/`**: Never introduce FNV-1a (`fnv1a`, `2166136261`,
   `0x811c9dc5`) or MD5 (`md5`) in `src/`.
5. **No Unresolved Markers in Production Code**: Do not add `TODO` or `FIXME`
   comments in `src/` or `frontend/src/`.
6. **Complete PR Evidence**: Fill every required section in
   `.github/pull_request_template.md` (`Acceptance Evidence`,
   `Negative / Before-Fix Proof`, `Verification Commands & Results`) and check
   all 8 checklist items only after executing the commands.
7. **Protected Paths**: Changes under `.github/workflows/`, `scripts/ci/`,
   `ci/`, `docs/engineering/`, `src/openjarvis/core/platform_auth.py`,
   `AGENTS.md`, or `CONTRIBUTING.md` require `@kawaho3` review.
8. **Pinned Actions Only**: GitHub Actions workflows must pin third-party
   actions by full commit SHA, use `permissions: contents: read` unless strictly
   required, set `persist-credentials: false`, and declare explicit
   `timeout-minutes`.

## Required Verification Commands

```bash
node --test scripts/ci/verify-pr-evidence.test.mjs
uv run ruff check scripts/ci/run_pytest_json.py
uv run python scripts/ci/run_pytest_json.py --output /tmp/pytest-report.json
node scripts/ci/verify-pr-evidence.mjs --test-report /tmp/pytest-report.json
```

See `docs/engineering/verification.md`, `docs/engineering/incidents.md`, and
`docs/engineering/controls.md` for full details.
