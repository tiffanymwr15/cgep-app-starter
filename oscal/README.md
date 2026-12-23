Machine-readable control traceability for the Acme Health capstone. Primary framework: **HIPAA Security Rule**.

NIST does not publish an official OSCAL catalog for HIPAA or for [NIST SP 800-66 Rev 2](https://csrc.nist.gov/publications/detail/sp/800-66/rev-2/final). Per [FRAMEWORKS.md](../FRAMEWORKS.md), this repo provides a **capstone-authored HIPAA catalog** (`catalogs/hipaa-security-rule-catalog.json`) whose metadata cites SP 800-66 as implementation guidance. Component `control-id` values are 164.x safeguards; each `implemented-requirement` carries the full CFR citation in `hipaa-section` / `hipaa-control` props (matching Rego policy metadata).

## Artifacts

| File | Purpose |
|---|---|
| [catalogs/hipaa-security-rule-catalog.json](catalogs/hipaa-security-rule-catalog.json) | HIPAA 164.x catalog (800-66 aligned) |
| [components/acme-health-intake.json](components/acme-health-intake.json) | Governed system implementations |
| [profiles/hipaa-minimum.json](profiles/hipaa-minimum.json) | Control selection profile |

## Evidence

Pipeline bundle from main merge (run [27923873028](https://github.com/tiffanymwr15/cgep-app-starter/actions/runs/27923873028)):

```
s3://acme-health-intake-grc-evidence-vault-f88cc5df/runs/27923873028/evidence-27923873028-bf5834ae793038b3f1379ac9dec8bef02ea878ae.tar.gz
```

Verify chain of custody:

```bash
bash scripts/verify-evidence.sh 27923873028 \
  --vault acme-health-intake-grc-evidence-vault-f88cc5df \
  --profile capstone-deploy-user
```

## Validate

Compliance Trestle checks that the catalog, profile, and component definition match the OSCAL schema. That check covers document structure. Control effectiveness and live AWS state are evaluated by the Rego policies and the evidence pipeline.

The repository includes `.trestle/config.ini`, so a fresh clone is already a Trestle workspace. The same catalog, profile, and component definition are stored under `oscal/` and under the Trestle directories `catalogs/`, `profiles/`, and `component-definitions/`. `scripts/check-oscal.py` fails if those copies differ, and it fails if a Rego policy's HIPAA control ID is missing from an implemented requirement in the component definition.

Install Compliance Trestle 5.2.2, then run the checks from the repository root:

```bash
python3 -m pip install "compliance-trestle==5.2.2"
trestle validate -t catalog -n hipaa-security-rule
trestle validate -t component-definition -n acme-health-intake
trestle validate -t profile -n hipaa-minimum
python3 scripts/check-oscal.py
```

`make validate-oscal` runs the mapping check and the three `trestle validate` commands.

`.github/workflows/policy-tests.yml` repeats these checks on every pull request and push to `main`. [`docs/trestle-validate.txt`](../docs/trestle-validate.txt) is a saved validation result from an earlier run.

The `evidence/` directory is gitignored because a local `plan.json` can contain resource ARNs.
