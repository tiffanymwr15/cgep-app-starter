"""Weekly policy evidence records the matching OSCAL implemented-requirement UUID."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RENDER = ROOT / "scripts" / "render-policy-evidence.py"
COMPONENT = ROOT / "oscal" / "components" / "acme-health-intake.json"

EXPECTED = {
    "policies/hipaa_s3_kms.rego": {
        "filename": "164.312-a-2-iv_s3-kms_policy-result.json",
        "uuid": "8183a40c-9be8-4dc1-96ce-c56048849c4e",
        "gap": "GAP-01",
        "citation": "164.312(a)(2)(iv)",
        "namespace": "compliance.hipaa.s3_kms",
    },
    "policies/hipaa_dynamodb_kms.rego": {
        "filename": "164.312-a-2-iv_dynamodb-kms_policy-result.json",
        "uuid": "99b88f4e-a2ab-44ce-90ca-e4c215bb2395",
        "gap": "GAP-02",
        "citation": "164.312(a)(2)(iv)",
        "namespace": "compliance.hipaa.dynamodb_kms",
    },
    "policies/hipaa_s3_tls.rego": {
        "filename": "164.312-e-1_s3-tls_policy-result.json",
        "uuid": "f2f53ab0-5b77-4f15-a2b5-5ea318c2a20e",
        "gap": "GAP-03",
        "citation": "164.312(e)(1)",
        "namespace": "compliance.hipaa.s3_tls",
    },
    "policies/hipaa_s3_versioning.rego": {
        "filename": "164.308-a-7_s3-versioning_policy-result.json",
        "uuid": "2c4bc8ee-9287-4ec5-afcf-c0036d1fa05e",
        "gap": "GAP-04",
        "citation": "164.308(a)(7)",
        "namespace": "compliance.hipaa.s3_versioning",
    },
    "policies/hipaa_lambda_vpc.rego": {
        "filename": "164.312-e-1_lambda-vpc_policy-result.json",
        "uuid": "fc2faf53-3123-4429-b042-f387e91b5c5a",
        "gap": "GAP-05",
        "citation": "164.312(e)(1)",
        "namespace": "compliance.hipaa.lambda_vpc",
    },
    "policies/hipaa_least_privilege.rego": {
        "filename": "164.312-a-1_least-privilege_policy-result.json",
        "uuid": "eed93107-ff67-4a5f-b38c-1776ae6cacb1",
        "gap": "GAP-07",
        "citation": "164.312(a)(1)",
        "namespace": "compliance.hipaa.least_privilege",
    },
}


def load_renderer():
    spec = importlib.util.spec_from_file_location("render_policy_evidence", RENDER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def conftest_results(*, deny_s3_kms: bool) -> list[dict]:
    results = []
    for mapping in EXPECTED.values():
        failures = []
        if deny_s3_kms and mapping["namespace"] == "compliance.hipaa.s3_kms":
            failures = [
                {
                    "msg": (
                        f"{mapping['citation']} {mapping['gap']}: "
                        "uploads bucket must use SSE-KMS"
                    )
                }
            ]
        results.append({"namespace": mapping["namespace"], "failures": failures})
    return results


def test_component_maps_each_policy_to_expected_uuid():
    renderer = load_renderer()
    by_policy = renderer.load_requirement_uuids(COMPONENT)
    for policy, expected in EXPECTED.items():
        mapped = by_policy[policy]
        assert mapped["uuid"] == expected["uuid"]
        assert mapped["gap"] == expected["gap"]
        assert mapped["citation"] == expected["citation"]


def test_rendered_weekly_results_include_oscal_uuids(tmp_path):
    compliant = tmp_path / "compliant.json"
    noncompliant = tmp_path / "noncompliant.json"
    compliant.write_text(json.dumps(conftest_results(deny_s3_kms=False)))
    noncompliant.write_text(json.dumps(conftest_results(deny_s3_kms=True)))
    out = tmp_path / "evidence"

    completed = subprocess.run(
        [
            sys.executable,
            str(RENDER),
            "--date",
            "2026-12-23",
            "--out",
            str(out),
            "--compliant-results",
            str(compliant),
            "--noncompliant-results",
            str(noncompliant),
            "--compliant-exit",
            "0",
            "--noncompliant-exit",
            "1",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr

    manifest = json.loads((out / "manifest.json").read_text())
    checksums = (out / "SHA256SUMS").read_text()

    for expected in EXPECTED.values():
        path = out / expected["filename"]
        payload = json.loads(path.read_text())
        assert payload["oscal_implemented_requirement_uuid"] == expected["uuid"]
        assert payload["rego_policy"] in EXPECTED
        assert EXPECTED[payload["rego_policy"]]["uuid"] == expected["uuid"]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert f"{digest}  {expected['filename']}" in checksums

        matching_entries = [
            entry for entry in manifest["entries"] if entry["file"] == expected["filename"]
        ]
        assert matching_entries
        for entry in matching_entries:
            assert entry["oscal_implemented_requirement_uuid"] == expected["uuid"]


def test_missing_rego_policy_fails_uuid_lookup(tmp_path):
    renderer = load_renderer()
    payload = json.loads(COMPONENT.read_text())
    requirements = payload["component-definition"]["components"][0][
        "control-implementations"
    ][0]["implemented-requirements"]
    for requirement in requirements:
        props = requirement.get("props") or []
        requirement["props"] = [
            prop for prop in props if prop.get("name") != "rego-policy"
        ]
    drifted = tmp_path / "component.json"
    drifted.write_text(json.dumps(payload))

    by_policy = renderer.load_requirement_uuids(drifted)
    errors: list[str] = []
    uuid = renderer.requirement_uuid_for(renderer.CONTROLS[0], by_policy, errors)
    assert uuid == ""
    assert errors
    assert "rego-policy" in errors[0]


@pytest.mark.parametrize("policy", list(EXPECTED))
def test_gap_mismatch_is_reported(policy):
    renderer = load_renderer()
    by_policy = renderer.load_requirement_uuids(COMPONENT)
    control = next(item for item in renderer.CONTROLS if item["policy"] == policy)
    drifted = dict(control)
    drifted["gap"] = "GAP-99"
    errors: list[str] = []
    renderer.requirement_uuid_for(drifted, by_policy, errors)
    assert any("gap-id" in error for error in errors)
