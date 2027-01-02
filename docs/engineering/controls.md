# Engineering Controls Matrix

This document maps Phase 0 in-repo controls to their enforcement surface and
lists the host-side GitHub CLI (`gh`) commands required to activate branch
protection and standing guidance on `kawaho3/jervis-world`.

## In-Repo Controls

| Control | File | Enforcement | Incident / Rule |
| --- | --- | --- | --- |
| 4-layer verification standard | `docs/engineering/verification.md` | Policy & review baseline | All PRs, `#15` / `#16` |
| Incident log | `docs/engineering/incidents.md` | Audit trail | INC-001 to INC-004 |
| Standing agent/human rules | `AGENTS.md` | Contributor & AI agent contract | All PRs |
| PR evidence template | `.github/pull_request_template.md` | Required sections & 8-item checklist | Gate `policy` job |
| Code ownership | `.github/CODEOWNERS` | Mandatory `@kawaho3` review on sensitive paths | INC-001, INC-002 |
| CI verification gate workflow | `.github/workflows/jervis-world-verification-gate.yml` | Two-job (`policy` -> `verification_gate`) read-only PR check | INC-001, INC-003 |
| PR evidence verifier | `scripts/ci/verify-pr-evidence.mjs` | Fail-closed checks for body, diff, and JSON test report | INC-001, INC-003 |
| Verifier unit tests | `scripts/ci/verify-pr-evidence.test.mjs` | Positive & negative `node:test` coverage | Layer 2 |
| Pytest JSON runner | `scripts/ci/run_pytest_json.py` | Canonical JSON test report generation | Layer 2 & 4 |
| Branch ruleset spec | `ci/main-rules.json` | GitHub ruleset protecting `main` | Host-side |
| Protection activation script | `ci/protect-main.sh` | Applies `ci/main-rules.json` via `gh api` | Host-side |
| Standing guide issue body | `ci/standing-guide-issue.md` | Pinned tracker/guide issue content | Host-side |
| Standing guide installer | `ci/install-standing-guide.sh` | Creates/updates standing guide issue via `gh` | Host-side |

## Protected Paths (`.github/CODEOWNERS`)

- `/.github/workflows/`
- `/scripts/ci/`
- `/ci/`
- `/docs/engineering/`
- `/src/openjarvis/core/platform_auth.py`
- `/AGENTS.md`
- `/CONTRIBUTING.md`

## Host-Side Activation Commands (`gh`)

These commands require an authenticated GitHub CLI session with repository
admin permissions for `kawaho3/jervis-world`.

### 1. Preview Branch Protection Ruleset (Dry Run)
```bash
bash ci/protect-main.sh --dry-run
```

### 2. Apply Branch Protection Ruleset to `main`
```bash
bash ci/protect-main.sh
```

Equivalent direct `gh api` invocation:
```bash
gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  /repos/kawaho3/jervis-world/rulesets \
  --input ci/main-rules.json
```

### 3. Preview Standing Guide Issue (Dry Run)
```bash
bash ci/install-standing-guide.sh --dry-run
```

### 4. Create Standing Guide Issue
```bash
bash ci/install-standing-guide.sh
```

Equivalent direct `gh issue` invocation:
```bash
gh issue create \
  --repo kawaho3/jervis-world \
  --title "Standing Engineering Guide: Verification Gate & Standards" \
  --body-file ci/standing-guide-issue.md
```

### 5. Verify Active Rulesets & Status Checks
```bash
gh api \
  -H "Accept: application/vnd.github+json" \
  /repos/kawaho3/jervis-world/rulesets
```
