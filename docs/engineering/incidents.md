# Engineering Incidents & Remediation Log

This log records verified engineering and security incidents driving Phase 0
standards and CI gate controls for `kawaho3/jervis-world`.

| ID | Summary | Severity | Status | Primary Control |
| --- | --- | --- | --- | --- |
| INC-001 | `continue-on-error: true` in `.github/workflows/ci.yml:110` | High | Remediated by Gate Policy | `verify-pr-evidence.mjs` workflow diff check + CODEOWNERS |
| INC-002 | Single-key `AuthMiddleware` design | High | Tracked (`Part of #15`) | Protected path `/src/openjarvis/core/platform_auth.py` + negative proof |
| INC-003 | Spoofable raw header trust | Critical | Blocked by Gate Policy | `verify-pr-evidence.mjs` raw header diff check |
| INC-004 | 7 open Dependabot PRs | Medium | Tracked (`Part of #16`) | Standing review discipline + CI verification gate |

---

## INC-001: Silent CI Failure via `continue-on-error: true`

- **Location**: `.github/workflows/ci.yml:110`
- **Issue**: A CI job step configured `continue-on-error: true`, allowing
  failing checks to report green overall status and weaken merge confidence.
- **Impact**: Broken tests or checks could merge to `main` undetected.
- **Control**:
  - `.github/workflows/jervis-world-verification-gate.yml` contains zero
    `continue-on-error: true` entries and explicitly fails `verification_gate`
    if `needs.policy.result != 'success'`.
  - `scripts/ci/verify-pr-evidence.mjs` rejects any added
    `continue-on-error: true` line inside `.github/workflows/`.
  - `/.github/workflows/` is protected in `.github/CODEOWNERS`.

## INC-002: Single-Key `AuthMiddleware`

- **Location**: `/src/openjarvis/core/platform_auth.py`
- **Issue**: `AuthMiddleware` relied on a single static key rather than scoped,
  rotatable, multi-principal authentication and key-rotation semantics.
- **Impact**: Elevated blast radius on key compromise, lack of granular
  revocation, and inability to audit per-actor credentials cleanly.
- **Control**:
  - `/src/openjarvis/core/platform_auth.py` is explicitly protected under
    `.github/CODEOWNERS` (`@kawaho3`).
  - Changes require Layer 3 negative/before-fix proof showing unauthorized or
    stale credentials are rejected.
  - Incremental remediation PRs must reference `Part of #15` (never close it
    prematurely).

## INC-003: Spoofable Raw Header Trust

- **Issue**: Trusting unverified inbound HTTP headers for identity or
  authorization enables trivial privilege escalation and cross-tenant spoofing
  by any client that can set raw headers.
- **Disallowed raw headers**:
  - `x-actor-roles`
  - `x-actor-permissions`
  - `x-actor-id`
  - `x-role`
  - `x-authenticated-tenant`
- **Impact**: Critical authentication/authorization bypass and tenant isolation
  failure.
- **Control**:
  - `scripts/ci/verify-pr-evidence.mjs` fails closed on any added line
    referencing those raw headers in non-documentation files.
  - All identity, role, permission, and tenant context must derive strictly
    from verified server-side auth tokens/sessions.

## INC-004: Backlog of 7 Open Dependabot PRs

- **Issue**: Seven Dependabot pull requests accumulated open without completing
  full verification and triage.
- **Impact**: Potential unpatched dependency vulnerabilities, stale lockfiles,
  and drift between dependency updates and CI gates.
- **Control**:
  - Tracked alongside engineering hygiene under `Part of #16`.
  - Every dependency PR must pass the read-only `policy` and
    `verification_gate` jobs without skipped tests or bypassed failures.
  - Dependabot PRs must be triaged on a regular cadence and either merged with
    full verification evidence or closed with documented rationale.
