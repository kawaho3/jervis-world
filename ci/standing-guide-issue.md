# Standing Engineering Guide: Verification Gate & Standards

This standing issue records the Phase 0 engineering standards active on
`kawaho3/jervis-world`.

## Core Rules

1. **4-Layer Verification Standard**: Every PR must satisfy static/policy
   checks, unit/contract tests, negative/before-fix proof, and the PR evidence
   gate (`policy` -> `verification_gate`). See `docs/engineering/verification.md`.
2. **Issue Tracking (`#15` / `#16`)**: Use `Part of #15` or `Part of #16` on
   incremental PRs. Do **not** use `Closes`/`Fixes`/`Resolves` on `#15` or
   `#16` until all acceptance criteria are verified on `main`.
3. **Fail-Closed CI**: Zero `continue-on-error: true` in `.github/workflows/`,
   zero skipped/focused tests, and zero empty/failing JSON test reports.
4. **Security Guardrails**: Zero spoofable raw header trust (`x-actor-roles`,
   `x-actor-permissions`, `x-actor-id`, `x-role`, `x-authenticated-tenant`),
   zero FNV-1a (`fnv1a`, `2166136261`, `0x811c9dc5`) or MD5 in `src/`, and zero
   unresolved `TODO`/`FIXME` in `src/` or `frontend/src/`.
5. **Protected Paths**: Changes to workflows, CI scripts, engineering docs,
   `/src/openjarvis/core/platform_auth.py`, `AGENTS.md`, or `CONTRIBUTING.md`
   require `@kawaho3` CODEOWNERS approval.

## Active References

- `AGENTS.md`
- `docs/engineering/verification.md`
- `docs/engineering/incidents.md` (INC-001 through INC-004)
- `docs/engineering/controls.md`
- `.github/pull_request_template.md`
- `.github/workflows/jervis-world-verification-gate.yml`
