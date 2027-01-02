#!/usr/bin/env bash
set -euo pipefail

REPO="${REPO:-kawaho3/jervis-world}"
TITLE="Standing Engineering Guide: Verification Gate & Standards"
BODY_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/standing-guide-issue.md"
DRY_RUN=false

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--dry-run]" >&2
  exit 1
fi

if [[ ! -f "${BODY_FILE}" ]]; then
  echo "ERROR: Missing standing guide body file: ${BODY_FILE}" >&2
  exit 1
fi

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] Would create issue in ${REPO}: ${TITLE}"
  echo "[dry-run] Body file: ${BODY_FILE}"
  exit 0
fi

gh issue create \
  --repo "${REPO}" \
  --title "${TITLE}" \
  --body-file "${BODY_FILE}"
