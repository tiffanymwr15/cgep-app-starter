#!/usr/bin/env bash
# AWS-free HIPAA policy evidence from synthetic Terraform plans.
# Runs opa test and scripts/policy-gate.sh, then writes evidence/<YYYY-MM-DD>/.
# manifest.json records producer metadata from GITHUB_* when set, otherwise
# local fallbacks (github_* = "local", github_sha from git when available).
# Exits non-zero when unit tests fail, the compliant plan is denied,
# or the noncompliant plan is not denied.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DATE="${EVIDENCE_DATE:-$(date -u +%Y-%m-%d)}"
COMPLIANT="tests/fixtures/plans/compliant.json"
NONCOMPLIANT="tests/fixtures/plans/noncompliant-aes256.json"

command -v opa >/dev/null 2>&1 || { echo "opa is required" >&2; exit 127; }
command -v conftest >/dev/null 2>&1 || { echo "conftest is required" >&2; exit 127; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 127; }

echo "opa test policies/ -v"
opa test policies/ -v

COMPLIANT_DIR="$(mktemp -d)"
NONCOMPLIANT_DIR="$(mktemp -d)"
trap 'rm -rf "$COMPLIANT_DIR" "$NONCOMPLIANT_DIR"' EXIT

echo "Compliant plan must pass policy-gate. Noncompliant plan must be denied."

set +e
EVIDENCE_DIR="$COMPLIANT_DIR" bash scripts/policy-gate.sh "$COMPLIANT"
COMPLIANT_RC=$?
EVIDENCE_DIR="$NONCOMPLIANT_DIR" bash scripts/policy-gate.sh "$NONCOMPLIANT"
NONCOMPLIANT_RC=$?
set -e

echo "policy-gate ${COMPLIANT} exit ${COMPLIANT_RC}"
echo "policy-gate ${NONCOMPLIANT} exit ${NONCOMPLIANT_RC}"

set +e
python3 scripts/render-policy-evidence.py \
  --date "$DATE" \
  --out "evidence/${DATE}" \
  --compliant-results "${COMPLIANT_DIR}/conftest-results.json" \
  --noncompliant-results "${NONCOMPLIANT_DIR}/conftest-results.json" \
  --compliant-exit "$COMPLIANT_RC" \
  --noncompliant-exit "$NONCOMPLIANT_RC"
RENDER_RC=$?
set -e

if [[ -f "evidence/${DATE}/SHA256SUMS" ]]; then
  (cd "evidence/${DATE}" && sha256sum -c SHA256SUMS)
fi

exit "$RENDER_RC"
