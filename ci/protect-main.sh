#!/usr/bin/env bash
set -euo pipefail

REPO="${REPO:-kawaho3/jervis-world}"
RULES_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/main-rules.json"
DRY_RUN=false

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--dry-run]" >&2
  exit 1
fi

if [[ ! -f "${RULES_FILE}" ]]; then
  echo "ERROR: Missing ruleset file: ${RULES_FILE}" >&2
  exit 1
fi

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] Would POST ${RULES_FILE} to /repos/${REPO}/rulesets"
  cat "${RULES_FILE}"
  exit 0
fi

gh api \
  --method POST \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/rulesets" \
  --input "${RULES_FILE}"

echo "Applied main branch ruleset to ${REPO}."
