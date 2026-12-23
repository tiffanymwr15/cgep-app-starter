#!/usr/bin/env python3
"""Check OSCAL mirror copies and Rego-to-OSCAL HIPAA control mapping.

Fails when a file under oscal/ differs from its Trestle workspace copy, or when
a Rego policy's HIPAA control ID is missing from an implemented requirement in
the acme-health-intake component definition.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MIRRORS = (
    (
        ROOT / "oscal/catalogs/hipaa-security-rule-catalog.json",
        ROOT / "catalogs/hipaa-security-rule/catalog.json",
    ),
    (
        ROOT / "oscal/components/acme-health-intake.json",
        ROOT / "component-definitions/acme-health-intake/component-definition.json",
    ),
    (
        ROOT / "oscal/profiles/hipaa-minimum.json",
        ROOT / "profiles/hipaa-minimum/profile.json",
    ),
)

COMPONENT = ROOT / "oscal/components/acme-health-intake.json"
POLICIES_DIR = ROOT / "policies"
CONTROL_RE = re.compile(r'^\s*#\s+-\s+"([^"]+)"\s*$')


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def check_mirrors() -> list[str]:
    errors: list[str] = []
    for source, mirror in MIRRORS:
        if not source.is_file():
            errors.append(f"missing OSCAL file: {rel(source)}")
            continue
        if not mirror.is_file():
            errors.append(f"missing Trestle copy: {rel(mirror)}")
            continue
        if source.read_bytes() != mirror.read_bytes():
            errors.append(f"OSCAL drift: {rel(source)} differs from {rel(mirror)}")
    return errors


def policy_controls(path: Path) -> list[str]:
    controls: list[str] = []
    in_controls = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^\s*#\s+controls:\s*$", line):
            in_controls = True
            continue
        if not in_controls:
            continue
        match = CONTROL_RE.match(line)
        if match:
            controls.append(match.group(1))
            continue
        if line.startswith("#"):
            break
        break
    return controls


def prop_values(requirement: dict, name: str) -> list[str]:
    values: list[str] = []
    for prop in requirement.get("props") or []:
        if prop.get("name") == name and "value" in prop:
            values.append(str(prop["value"]))
    return values


def implemented_requirements(component_def: dict) -> list[dict]:
    requirements: list[dict] = []
    for component in component_def.get("components") or []:
        for implementation in component.get("control-implementations") or []:
            requirements.extend(implementation.get("implemented-requirements") or [])
    return requirements


def check_mapping() -> list[str]:
    errors: list[str] = []
    policies = sorted(POLICIES_DIR.glob("*.rego"))
    if not policies:
        return [f"no Rego policies found under {rel(POLICIES_DIR)}/"]

    try:
        payload = json.loads(COMPONENT.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot read {rel(COMPONENT)}: {exc}"]

    component_def = payload.get("component-definition")
    if not isinstance(component_def, dict):
        return [f"{rel(COMPONENT)} is missing component-definition"]

    requirements = implemented_requirements(component_def)

    for policy in policies:
        policy_path = rel(policy)
        controls = policy_controls(policy)
        if not controls:
            errors.append(f"{policy_path}: no HIPAA control ID in METADATA")
            continue
        for control in controls:
            matched = False
            for requirement in requirements:
                if policy_path not in prop_values(requirement, "rego-policy"):
                    continue
                if control not in prop_values(requirement, "hipaa-control"):
                    continue
                if "implemented" not in prop_values(requirement, "implementation-status"):
                    continue
                matched = True
                break
            if not matched:
                errors.append(
                    f"{policy_path}: HIPAA {control} has no implemented-requirement "
                    f"with matching rego-policy and hipaa-control props"
                )
    return errors


def main() -> int:
    errors = check_mirrors() + check_mapping()
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("OSCAL copies match the Trestle workspace directories.")
    print("Each Rego policy maps to an implemented HIPAA requirement.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
