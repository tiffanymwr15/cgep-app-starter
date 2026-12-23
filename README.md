# cgep-app-starter

## My capstone

I inherited the deliberately non-compliant Acme Health patient intake workload and wrapped it with the four CGE-P layers: a Terraform GRC baseline, six HIPAA Rego policies with unit tests, a GitHub Actions pipeline (plan, Conftest gate, apply, Cosign sign, vault upload), and an OSCAL component. HIPAA Security Rule is the primary framework.

The first three controls I test, and the evidence each one emits, are in [GOVERNANCE.md](GOVERNANCE.md). Architecture and trade-offs are in [WRITEUP.md](WRITEUP.md). The policy map is [policies/README.md](policies/README.md), with fixtures in [policies/tests/](policies/tests/). Framework context is in [FRAMEWORKS.md](FRAMEWORKS.md).

Recorded runs: [main pipeline run 27923873028](https://github.com/tiffanymwr15/cgep-app-starter/actions/runs/27923873028) completed plan, policy check, apply, Cosign sign, and vault upload. [PR #1](https://github.com/tiffanymwr15/cgep-app-starter/pull/1) passed the plan-and-policy gate. [PR #2](https://github.com/tiffanymwr15/cgep-app-starter/pull/2) failed that gate and was closed without merge; the only change set uploads SSE from `aws:kms` to `AES256`, which [`hipaa_s3_kms.rego`](policies/hipaa_s3_kms.rego) denies.

A full pipeline run uses the sandbox account through the GitHub OIDC role. The Rego unit tests (`make test-policies`) and the policy gate on a saved plan (`bash scripts/policy-gate.sh <plan.json>`) run locally without AWS.

`.github/workflows/evidence-weekly.yml` runs weekly, and also on pull request and manual dispatch, with no AWS credentials: it runs the Rego unit tests and Conftest against synthetic Terraform plans and uploads dated policy results mapped to the six HIPAA controls. Each result records the matching OSCAL `implemented-requirement` UUID from [`oscal/components/acme-health-intake.json`](oscal/components/acme-health-intake.json). The job packs `evidence/<date>/` as `policy-evidence-<date>.tar.gz` and attests that tarball with GitHub artifact attestations. After downloading the tarball, a reviewer with the GitHub CLI and read access can run `gh attestation verify policy-evidence-<date>.tar.gz --repo tiffanymwr15/cgep-app-starter` (or `make verify-evidence BUNDLE=policy-evidence-<date>.tar.gz`). Chain of custody, the evidence cadence, and the separate live-gate S3/Cosign vault path are in [GOVERNANCE.md](GOVERNANCE.md).

## Evidence Architecture

Each HIPAA control is collected by an OPA/Conftest check, written as a dated JSON or OSCAL-linked artifact, then verified and stored. The weekly AWS-free path and the live AWS gate path stay separate.

```mermaid
flowchart TB
  HIPAA["HIPAA Security Rule control"]

  subgraph weekly["Weekly AWS-free path: evidence-weekly.yml"]
    WPlans["Synthetic Terraform plans"]
    WOPA["OPA unit tests and Conftest"]
    WJSON["Dated per-control JSON, manifest.json, SHA256SUMS"]
    WUUID["OSCAL implemented-requirement UUID"]
    WTar["policy-evidence-date.tar.gz"]
    WAttest["GitHub actions/attest-build-provenance"]
    WVerify["gh attestation verify"]
    WPlans --> WOPA --> WJSON
    WJSON --> WUUID
    WJSON --> WTar --> WAttest --> WVerify
  end

  subgraph live["Live AWS gate path: grc-gate.yml"]
    LPlan["Terraform plan of the sandbox"]
    LGate["Conftest policy gate"]
    LApply["terraform apply on main"]
    LSign["Cosign keyless signature"]
    LVault["S3 Object Lock vault"]
    LVerify["scripts/verify-evidence.sh"]
    LPlan --> LGate --> LApply --> LSign --> LVault --> LVerify
  end

  HIPAA --> WOPA
  HIPAA --> LGate
```

**Weekly AWS-free path (`evidence-weekly.yml`).** Synthetic Terraform plans go through OPA unit tests and Conftest. The collector writes one dated JSON file per HIPAA control, plus `manifest.json` and `SHA256SUMS`. Each per-control file includes `oscal_implemented_requirement_uuid`, read from the matching `implemented-requirement` in the OSCAL component. The workflow packs that directory as `policy-evidence-<date>.tar.gz`, attests the tarball with GitHub `actions/attest-build-provenance`, and a reviewer verifies it with `gh attestation verify`. This path records policy evidence on those synthetic plans.

**Live AWS gate path (`grc-gate.yml`).** Terraform plans the sandbox workload, Conftest runs the policy gate, and on `main` the job applies, Cosign-signs the evidence bundle with a keyless signature, and uploads it to the S3 Object Lock vault. `scripts/verify-evidence.sh` checks SHA-256 integrity, the Cosign/Rekor signature, and Object Lock retention. The last recorded vault bundle is [main pipeline run 27923873028](https://github.com/tiffanymwr15/cgep-app-starter/actions/runs/27923873028).

Sample weekly result from `make evidence-local` (`164.312-a-2-iv_s3-kms_policy-result.json`):

```json
{
  "hipaa_citation": "164.312(a)(2)(iv)",
  "oscal_implemented_requirement_uuid": "8183a40c-9be8-4dc1-96ce-c56048849c4e",
  "rego_policy": "policies/hipaa_s3_kms.rego",
  "namespace": "compliance.hipaa.s3_kms",
  "gap": "GAP-01",
  "results": [
    {
      "fixture": "tests/fixtures/plans/compliant.json",
      "expected": "pass",
      "actual": "pass",
      "failures": []
    },
    {
      "fixture": "tests/fixtures/plans/noncompliant-aes256.json",
      "expected": "deny",
      "actual": "deny",
      "failures": [
        {
          "msg": "[164.312(a)(2)(iv)] aws_s3_bucket.uploads: uploads bucket must use SSE-KMS with a customer CMK (GAP-01). Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = aws:kms."
        }
      ]
    }
  ]
}
```

The starter application is the GRC Engineering Club's. Their original instructions follow.

---

## Original starter instructions (GRC Engineering Club)

> Patient Intake API for "Acme Health". The deliberately-flawed workload your **CGE-P capstone** wraps with GRC controls.

## What this is

A minimal AWS workload: VPC, Lambda, API Gateway, DynamoDB, S3. It ingests patient intake submissions over HTTPS. Think of it as a system you have just inherited from an engineering team and been asked to make audit-defensible.

This repository ships **non-compliant on purpose**. Your job in the capstone is not to rewrite this app. Your job is to wrap it with the four CGE-P layers (Terraform GRC baseline, Rego policies, GitHub Actions evidence pipeline, OSCAL component) so the same workload becomes audit-defensible against HIPAA, SOC 2, and CMMC L2.

## The deploy gate

If you cannot deploy this starter, you cannot pass the capstone. Real GRC engineers inherit working systems. Step zero is making the system run.

```bash
git clone https://github.com/GRCEngClub/cgep-app-starter
cd cgep-app-starter

# Confirm you're authenticated to the right account:
bash scripts/deploy.sh <your-sandbox-profile>   # or: make creds AWS_PROFILE=<profile>

# Deploy (pick one):
bash scripts/deploy.sh <your-sandbox-profile>     # no GNU make required (Windows)
make deploy AWS_PROFILE=<your-sandbox-profile>    # if make is installed

bash scripts/test-api.sh <your-sandbox-profile>  # or: make test AWS_PROFILE=<profile>
```

> **AWS SSO note:** if your profile is SSO-based, Terraform's AWS provider can fail to read it directly with `failed to find SSO session section`. The Makefile's `eval $(aws configure export-credentials)` pattern handles this. If you're running `terraform` commands by hand, do the same export first.

Expected output of `make test`:

```json
{
    "submission_id": "f1e3...",
    "status": "received"
}
```

When you're done exploring: `make destroy`.

## What you build on top

Fork the repo into your own `cgep-capstone` and add:

1. **Layer 1 — GRC baseline (Terraform).** KMS keys, an S3 evidence vault with Object Lock, a CloudTrail trail. Bring this starter's data stores under your CMK.
2. **Layer 2 — OPA policy suite (Rego).** Five or more policies that catch the named gaps in [GAPS.md](GAPS.md). Each policy maps to at least one control from the framework you choose.
3. **Layer 3 — GitHub Actions pipeline.** Plan → Conftest gate → apply → Cosign sign → upload to vault.
4. **Layer 4 — OSCAL component.** A `component-definition.json` describing how your governed system implements its controls.

Full brief: `docs/labs/07_01_capstone_brief.md` in the course content repo.

## Framework mapping is required

Your capstone must declare a primary framework: **HIPAA Security Rule**, **SOC 2 Trust Services Criteria**, or **CMMC Level 2**. Every policy carries at least one control ID from your chosen framework. Your OSCAL component's `control-implementations` reference your framework's catalog.

A starter mapping is in [FRAMEWORKS.md](FRAMEWORKS.md). It is not the only valid mapping. You're expected to defend yours.

## Cost

Roughly $0 if destroyed within an hour. Lambda + API Gateway + DynamoDB + S3 are all pay-per-use, and an empty deployment generates no traffic. CloudTrail (which you add) costs cents.

## Layout

```
cgep-app-starter/
├── README.md            # this file
├── GOVERNANCE.md        # first three controls and the evidence each emits
├── WRITEUP.md           # capstone narrative (architecture, pipeline, OSCAL)
├── WORKLOAD.md          # what the API does
├── GAPS.md              # the named flaws your policies must catch
├── FRAMEWORKS.md        # HIPAA / SOC 2 / CMMC mapping primer
├── Makefile             # make deploy | test | test-monitoring | test-policies | check-oscal | validate-oscal | evidence-local | verify-evidence | destroy
├── docs/                # MONITORING.md, setup notes
├── monitoring/          # Layer 1b drift detector + fixture tests
├── oscal/               # Layer 4 OSCAL artifacts
├── policies/            # Layer 2 HIPAA Rego suite
├── scripts/             # policy-gate.sh, collect-policy-evidence.sh, render-policy-evidence.py, verify-evidence.sh (live-gate vault)
├── tests/               # synthetic plan fixtures and weekly evidence UUID tests
├── .github/workflows/   # Layer 3 grc-gate.yml
├── terraform/
│   ├── main.tf
│   ├── grc_*.tf         # GRC baseline
│   ├── backend.tf       # remote state
│   └── lambda/handler.py
└── test/
    └── intake.sh
```

## License

MIT. Fork freely. Submissions remain learners' own work.
