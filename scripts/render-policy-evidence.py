#!/usr/bin/env python3
"""Write dated, control-mapped policy evidence from Conftest JSON.

Citations, gaps, namespaces, and Rego filenames are the mapping in
policies/README.md. The noncompliant plan is expected to fail only
policies/hipaa_s3_kms.rego.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

COMPLIANT = "tests/fixtures/plans/compliant.json"
NONCOMPLIANT = "tests/fixtures/plans/noncompliant-aes256.json"

# One file per policy. Filenames follow 164.312-a-2-iv_s3-kms_policy-result.json.
CONTROLS = [
    {
        "namespace": "compliance.hipaa.s3_kms",
        "citation": "164.312(a)(2)(iv)",
        "filename": "164.312-a-2-iv_s3-kms_policy-result.json",
        "policy": "policies/hipaa_s3_kms.rego",
        "gap": "GAP-01",
        "deny_fixtures": {NONCOMPLIANT},
    },
    {
        "namespace": "compliance.hipaa.dynamodb_kms",
        "citation": "164.312(a)(2)(iv)",
        "filename": "164.312-a-2-iv_dynamodb-kms_policy-result.json",
        "policy": "policies/hipaa_dynamodb_kms.rego",
        "gap": "GAP-02",
        "deny_fixtures": set(),
    },
    {
        "namespace": "compliance.hipaa.s3_tls",
        "citation": "164.312(e)(1)",
        "filename": "164.312-e-1_s3-tls_policy-result.json",
        "policy": "policies/hipaa_s3_tls.rego",
        "gap": "GAP-03",
        "deny_fixtures": set(),
    },
    {
        "namespace": "compliance.hipaa.s3_versioning",
        "citation": "164.308(a)(7)",
        "filename": "164.308-a-7_s3-versioning_policy-result.json",
        "policy": "policies/hipaa_s3_versioning.rego",
        "gap": "GAP-04",
        "deny_fixtures": set(),
    },
    {
        "namespace": "compliance.hipaa.lambda_vpc",
        "citation": "164.312(e)(1)",
        "filename": "164.312-e-1_lambda-vpc_policy-result.json",
        "policy": "policies/hipaa_lambda_vpc.rego",
        "gap": "GAP-05",
        "deny_fixtures": set(),
    },
    {
        "namespace": "compliance.hipaa.least_privilege",
        "citation": "164.312(a)(1)",
        "filename": "164.312-a-1_least-privilege_policy-result.json",
        "policy": "policies/hipaa_least_privilege.rego",
        "gap": "GAP-07",
        "deny_fixtures": set(),
    },
]


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--compliant-results", required=True, type=Path)
    parser.add_argument("--noncompliant-results", required=True, type=Path)
    parser.add_argument("--compliant-exit", required=True, type=int)
    parser.add_argument("--noncompliant-exit", required=True, type=int)
    return parser.parse_args()


def load_by_namespace(path):
    data = json.loads(path.read_text())
    if not isinstance(data, list):
        raise SystemExit(f"{path}: expected a JSON array from policy-gate.sh")
    found = {}
    for group in data:
        results = group if isinstance(group, list) else [group]
        for result in results:
            namespace = result.get("namespace")
            if not namespace:
                raise SystemExit(f"{path}: conftest result is missing namespace")
            found[namespace] = result
    return found


def outcome(result):
    failures = result.get("failures") or []
    return ("deny" if failures else "pass"), failures


def write_json(path, payload):
    path.write_text(json.dumps(payload, indent=2) + "\n")


def write_checksums(directory):
    lines = []
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        if not path.is_file() or path.name == "SHA256SUMS":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.name}")
    (directory / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def env_or_local(name):
    value = os.environ.get(name, "").strip()
    return value if value else "local"


def git_sha_or_local():
    sha = os.environ.get("GITHUB_SHA", "").strip()
    if sha:
        return sha
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return "local"
    value = (completed.stdout or "").strip()
    return value if completed.returncode == 0 and value else "local"


def command_output(argv):
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return ""
    return ((completed.stdout or "") + "\n" + (completed.stderr or "")).strip()


def opa_version():
    text = command_output(["opa", "version"])
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("version:"):
            return stripped.split(":", 1)[1].strip() or "unknown"
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    return first or "unknown"


def conftest_version():
    text = command_output(["conftest", "--version"])
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    return first or "unknown"


def producer_metadata():
    return {
        "github_run_id": env_or_local("GITHUB_RUN_ID"),
        "github_sha": git_sha_or_local(),
        "github_workflow": env_or_local("GITHUB_WORKFLOW"),
        "github_ref": env_or_local("GITHUB_REF"),
        "opa_version": opa_version(),
        "conftest_version": conftest_version(),
    }


def main():
    args = parse_args()
    by_fixture = {
        COMPLIANT: load_by_namespace(args.compliant_results),
        NONCOMPLIANT: load_by_namespace(args.noncompliant_results),
    }
    errors = []
    entries = []
    per_policy = {}

    for control in CONTROLS:
        results = []
        for fixture, parsed in by_fixture.items():
            raw = parsed.get(control["namespace"])
            if raw is None:
                errors.append(f"missing {control['namespace']} for {fixture}")
                actual, failures = "missing", []
            else:
                actual, failures = outcome(raw)
            expected = "deny" if fixture in control["deny_fixtures"] else "pass"
            if actual != expected:
                errors.append(
                    f"{control['policy']} on {fixture}: expected {expected}, got {actual}"
                )
            messages = "\n".join(str(item.get("msg", "")) for item in failures)
            if expected == "deny" and (
                control["citation"] not in messages or control["gap"] not in messages
            ):
                errors.append(
                    f"{control['policy']} on {fixture}: deny did not cite "
                    f"{control['citation']} and {control['gap']}"
                )
            results.append(
                {
                    "fixture": fixture,
                    "expected": expected,
                    "actual": actual,
                    "failures": failures,
                }
            )
            entries.append(
                {
                    "file": control["filename"],
                    "hipaa_citation": control["citation"],
                    "rego_policy": control["policy"],
                    "fixture": fixture,
                    "expected": expected,
                    "actual": actual,
                }
            )
        per_policy[control["filename"]] = {
            "hipaa_citation": control["citation"],
            "rego_policy": control["policy"],
            "namespace": control["namespace"],
            "gap": control["gap"],
            "results": results,
        }

    plans = [
        {
            "fixture": COMPLIANT,
            "expected": "pass",
            "actual": "pass" if args.compliant_exit == 0 else "deny",
            "policy_gate_exit_code": args.compliant_exit,
        },
        {
            "fixture": NONCOMPLIANT,
            "expected": "deny",
            "actual": "deny" if args.noncompliant_exit != 0 else "pass",
            "policy_gate_exit_code": args.noncompliant_exit,
        },
    ]
    for plan in plans:
        if plan["actual"] != plan["expected"]:
            errors.append(
                f"{plan['fixture']}: expected policy-gate {plan['expected']}, "
                f"got {plan['actual']} (exit {plan['policy_gate_exit_code']})"
            )

    out = args.out
    if out.exists():
        for child in out.iterdir():
            if child.is_file():
                child.unlink()
    out.mkdir(parents=True, exist_ok=True)

    for filename, payload in per_policy.items():
        write_json(out / filename, payload)

    manifest = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "evidence_date": args.date,
        "description": (
            "Conftest results for synthetic Terraform plans. "
            "Policy evidence on those plans, not live AWS evidence."
        ),
        "producer": producer_metadata(),
        "plans": plans,
        "entries": entries,
    }
    write_json(out / "manifest.json", manifest)
    write_checksums(out)

    for path in sorted(out.iterdir(), key=lambda item: item.name):
        print(path.as_posix())
    if errors:
        for error in errors:
            print(f"evidence check failed: {error}", file=sys.stderr)
        print("policy evidence: FAIL", file=sys.stderr)
        return 1
    print("policy evidence: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
