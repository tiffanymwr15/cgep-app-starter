# Governance

First three controls I test on the inherited Acme Health patient intake workload. HIPAA Security Rule is the primary framework. Each one is a gap from [GAPS.md](GAPS.md), closed in Terraform, denied by a Rego policy if it comes back, and recorded as an `implemented-requirement` in the OSCAL component.

**Owner:** Tiffany Walker-Roper (this fork).

## Evidence cadence

| Cadence | Workflow | What it records |
|---|---|---|
| Every pull request to `main` | [`grc-gate.yml`](.github/workflows/grc-gate.yml) `plan-and-policy` | Terraform plan of the sandbox workload, then Conftest against the six HIPAA namespaces. Apply, Cosign, and vault upload do not run. |
| Every pull request and push to `main` | [`policy-tests.yml`](.github/workflows/policy-tests.yml) | `opa test` of the Rego allow and deny fixtures, plus OSCAL mirror and Trestle validation. |
| Monday 06:17 UTC, pull request, and manual dispatch | [`evidence-weekly.yml`](.github/workflows/evidence-weekly.yml) | Dated Conftest results on synthetic Terraform plans, `manifest.json`, `SHA256SUMS`, and a GitHub-attested `policy-evidence-<date>.tar.gz`. No AWS credentials. |

The weekly job is policy evidence on those synthetic plans. The live gate in `grc-gate.yml` is the path that plans the sandbox, and on `main` applies, Cosign-signs, and uploads to the S3 vault.

**Verify without AWS:**

```bash
opa test ./policies -v
bash scripts/policy-gate.sh path/to/plan.json
```

`opa test` replays the deny and allow fixtures under [policies/tests/](policies/tests/). `scripts/policy-gate.sh` runs Conftest for every HIPAA namespace (including these three) and writes `evidence/conftest-results.json`. It exits non-zero when any namespace reports a failure. The script’s default plan path is `terraform/plan.json`.

## The three controls

| Control | Gap | HIPAA | Terraform | Policy | Unit tests |
|---|---|---|---|---|---|
| Uploads SSE-KMS | [GAP-01](GAPS.md) | 164.312(a)(2)(iv) | [`terraform/grc_gap_overrides.tf`](terraform/grc_gap_overrides.tf) (`aws_s3_bucket_server_side_encryption_configuration.uploads`); CMK in [`terraform/grc_kms.tf`](terraform/grc_kms.tf) | [`policies/hipaa_s3_kms.rego`](policies/hipaa_s3_kms.rego) | [`policies/tests/hipaa_s3_kms_test.rego`](policies/tests/hipaa_s3_kms_test.rego) |
| TLS-only uploads | [GAP-03](GAPS.md) | 164.312(e)(1) | [`terraform/grc_gap_overrides.tf`](terraform/grc_gap_overrides.tf) (`aws_s3_bucket_policy.uploads`) | [`policies/hipaa_s3_tls.rego`](policies/hipaa_s3_tls.rego) | [`policies/tests/hipaa_s3_tls_test.rego`](policies/tests/hipaa_s3_tls_test.rego) |
| Uploads versioning | [GAP-04](GAPS.md) | 164.308(a)(7) | [`terraform/grc_gap_overrides.tf`](terraform/grc_gap_overrides.tf) (`aws_s3_bucket_versioning.uploads`) | [`policies/hipaa_s3_versioning.rego`](policies/hipaa_s3_versioning.rego) | [`policies/tests/hipaa_s3_versioning_test.rego`](policies/tests/hipaa_s3_versioning_test.rego) |

These three are the uploads-bucket controls in the GRC override file. Each test file has an allow fixture and a deny fixture. The deny messages include the HIPAA citation and the gap ID.

The other three policies (DynamoDB CMK, Lambda VPC, least privilege) are implemented and gated the same way. They are not in this first set. See [policies/README.md](policies/README.md) and [WRITEUP.md](WRITEUP.md).

## What the gate emits

One plan run covers all three. [`.github/workflows/grc-gate.yml`](.github/workflows/grc-gate.yml) calls `bash scripts/policy-gate.sh` in the **2. Policy check** step. The script tests these namespaces:

- `compliance.hipaa.s3_kms`
- `compliance.hipaa.s3_tls`
- `compliance.hipaa.s3_versioning`

(and the other three HIPAA namespaces in the same loop).

**Pull request** (`plan-and-policy`): Terraform plan writes `plan.json` and `plan.txt`. The workflow copies both into `evidence/`, and the gate adds `evidence/conftest-results.json`. The job uploads that directory as artifact `grc-evidence-pr-<run id>` (14-day retention). Apply, Cosign, and the vault upload do not run. A policy failure fails the job.

**Push to `main`** (`plan-apply-sign-upload`): the same plan and policy check, then `terraform apply`, then Cosign (`cosign sign-blob --bundle`) on a tar of `evidence/`. The workflow uploads these objects under `runs/<run id>/` in the bucket from `vars.EVIDENCE_VAULT`:

- `evidence-<run id>-<commit>.tar.gz` (the evidence directory: `plan.json`, `plan.txt`, `conftest-results.json`)
- `evidence-<run id>-<commit>.tar.gz.sha256`
- `evidence-<run id>-<commit>.tar.gz.sig.bundle`
- `receipt.json` (run id, vault, bundle key, S3 version id, sha256, commit)

The vault itself is [`terraform/grc_vault.tf`](terraform/grc_vault.tf): Object Lock enabled at bucket creation, versioning on, default retention from `evidence_lock_mode` (default `COMPLIANCE`) and `evidence_retention_days` (default 30). The same job also uploads the `evidence/` directory as artifact `grc-evidence-<run id>` (90-day retention).

OSCAL entries for these three controls are the `implemented-requirement` objects with `gap-id` GAP-01, GAP-03, and GAP-04 in [`oscal/components/acme-health-intake.json`](oscal/components/acme-health-intake.json). The same document is at [`component-definitions/acme-health-intake/component-definition.json`](component-definitions/acme-health-intake/component-definition.json). Each entry links the signed bundle recorded for main run 27923873028.

### Recorded runs

| Run | Result |
|---|---|
| [27923873028](https://github.com/tiffanymwr15/cgep-app-starter/actions/runs/27923873028) on `main` | `plan-apply-sign-upload` succeeded: Plan, Policy check, Apply, Sign + Upload to vault, and the evidence artifact upload. `plan-and-policy` was skipped, which is what the workflow does on a push. |
| [PR #1](https://github.com/tiffanymwr15/cgep-app-starter/pull/1), [run 27923814905](https://github.com/tiffanymwr15/cgep-app-starter/actions/runs/27923814905) | `plan-and-policy` succeeded. `plan-apply-sign-upload` was skipped. Merged. |
| [PR #2](https://github.com/tiffanymwr15/cgep-app-starter/pull/2), [run 27924444511](https://github.com/tiffanymwr15/cgep-app-starter/actions/runs/27924444511) | `plan-and-policy` failed. Closed without merge. The only change set `sse_algorithm` on the uploads encryption resource from `aws:kms` to `AES256`. That is the deny condition in `hipaa_s3_kms.rego`. |

[WRITEUP.md](WRITEUP.md) and the OSCAL evidence links record the vault key for run 27923873028 as `s3://acme-health-intake-grc-evidence-vault-f88cc5df/runs/27923873028/`. [`scripts/verify-evidence.sh`](scripts/verify-evidence.sh) checks the sha256 sidecar, the Cosign bundle, and Object Lock retention for that live-gate vault path. Cosign accepts only a signature whose certificate identity is `https://github.com/tiffanymwr15/cgep-app-starter/.github/workflows/grc-gate.yml@refs/heads/main`. The script needs AWS access to that bucket. It does not verify the weekly synthetic-plan tarball. I have not re-run it for this file.

## Chain of custody

Two evidence paths exist. Keep them separate.

**Weekly synthetic-plan bundle** (`evidence-weekly.yml`, AWS-free):

1. `scripts/collect-policy-evidence.sh` writes `evidence/<date>/` with one JSON result per HIPAA control, `manifest.json`, and `SHA256SUMS`. Each result records `oscal_implemented_requirement_uuid` from the matching `implemented-requirement` in [`oscal/components/acme-health-intake.json`](oscal/components/acme-health-intake.json). `SHA256SUMS` is the SHA-256 of every other file in that directory, including `manifest.json`.
2. `manifest.json` records the producer: `github_run_id`, `github_sha`, `github_workflow`, `github_ref`, `opa_version`, and `conftest_version`. Local `make evidence-local` writes `"local"` for unset GitHub fields and uses `git rev-parse HEAD` for the SHA when GitHub did not set it.
3. The workflow packs that directory as `policy-evidence-<date>.tar.gz` and attests the tarball with `actions/attest-build-provenance`. The attestation is keyless (GitHub OIDC). It binds the tarball digest to this repository, workflow run, and commit. It does not show that live AWS resources were checked.
4. The job uploads the dated directory and the tarball as separate artifacts (90-day retention).

Reviewer check: download artifact `policy-evidence-tarball-<run id>`, unzip it to get `policy-evidence-<date>.tar.gz`, then run the command below. Needs the GitHub CLI and a login with read access to this repository:

```bash
gh attestation verify policy-evidence-<date>.tar.gz --repo tiffanymwr15/cgep-app-starter
```

Or:

```bash
make verify-evidence BUNDLE=policy-evidence-<date>.tar.gz
```

A modified copy of the tarball fails that check.

**Live-gate vault bundle** (`grc-gate.yml` on `main`): Cosign signs `evidence-<run id>-<commit>.tar.gz` and the job uploads it to the S3 vault. Verify with `scripts/verify-evidence.sh <run_id> --vault <bucket>`. That script is the vault path, not the weekly tarball path.

The plan job on the pull request that added this file still reached that sandbox. These three namespaces had no Conftest failures on that plan. The job failed in `compliance.hipaa.dynamodb_kms`: it denied `aws_dynamodb_table.alert_dedup` because that table has no customer KMS key. The table is the detection dedup table in [`terraform/grc_detection.tf`](terraform/grc_detection.tf). That policy matches every `aws_dynamodb_table` in the plan.

The Actions log for the PR #2 job is no longer downloadable (the API returns 410). The check conclusion, the one-line diff, the policy, [WRITEUP.md](WRITEUP.md), and the OSCAL link on the GAP-01 requirement are what still show the failure.

## GAP-01 — Uploads SSE-KMS

**Risk.** [GAP-01](GAPS.md): the uploads bucket would otherwise keep AWS-managed SSE-S3, so PHI object keys are not under a customer-managed key. HIPAA **164.312(a)(2)(iv)** (encryption and decryption).

**Implementation.** `aws_s3_bucket_server_side_encryption_configuration.uploads` in [`terraform/grc_gap_overrides.tf`](terraform/grc_gap_overrides.tf) sets `sse_algorithm = "aws:kms"` and `kms_master_key_id` to `aws_kms_key.phi.arn`. The key is `aws_kms_key.phi` in [`terraform/grc_kms.tf`](terraform/grc_kms.tf), with rotation enabled.

**Policy and gate.** [`policies/hipaa_s3_kms.rego`](policies/hipaa_s3_kms.rego) (`compliance.hipaa.s3_kms`) denies `aws_s3_bucket.uploads` unless the encryption configuration uses `aws:kms` and a non-empty KMS key id. The gate namespace is `compliance.hipaa.s3_kms`.

**Tests.** [`policies/tests/hipaa_s3_kms_test.rego`](policies/tests/hipaa_s3_kms_test.rego): a compliant plan produces no deny; AES256 and a missing encryption configuration deny, and the message contains `164.312(a)(2)(iv)` (the AES256 case also contains `GAP-01`).

**How to verify.** `opa test ./policies -v`. On a saved plan, `bash scripts/policy-gate.sh <plan.json>`.

## GAP-03 — TLS-only uploads

**Risk.** [GAP-03](GAPS.md): the uploads bucket has no policy denying non-TLS requests. HIPAA **164.312(e)(1)** (transmission security).

**Implementation.** `aws_s3_bucket_policy.uploads` in [`terraform/grc_gap_overrides.tf`](terraform/grc_gap_overrides.tf) denies `s3:*` when `aws:SecureTransport` is `false` (statement `DenyInsecureTransport`) on the bucket and its objects.

**Policy and gate.** [`policies/hipaa_s3_tls.rego`](policies/hipaa_s3_tls.rego) (`compliance.hipaa.s3_tls`) denies `aws_s3_bucket.uploads` unless a bucket policy on that bucket has a Deny whose condition is `aws:SecureTransport` = `false`. The gate namespace is `compliance.hipaa.s3_tls`.

**Tests.** [`policies/tests/hipaa_s3_tls_test.rego`](policies/tests/hipaa_s3_tls_test.rego): the allow fixture produces no deny; the missing-policy fixture denies, and the message contains `164.312(e)(1)` and `GAP-03`.

**How to verify.** `opa test ./policies -v`. On a saved plan, `bash scripts/policy-gate.sh <plan.json>`.

## GAP-04 — Uploads versioning

**Risk.** [GAP-04](GAPS.md): the uploads bucket has no versioning, so a PHI overwrite is not recoverable from S3 versions. HIPAA **164.308(a)(7)** (contingency plan).

**Implementation.** `aws_s3_bucket_versioning.uploads` in [`terraform/grc_gap_overrides.tf`](terraform/grc_gap_overrides.tf) sets `status = "Enabled"`.

**Policy and gate.** [`policies/hipaa_s3_versioning.rego`](policies/hipaa_s3_versioning.rego) (`compliance.hipaa.s3_versioning`) denies `aws_s3_bucket.uploads` unless versioning status is `Enabled`. The gate namespace is `compliance.hipaa.s3_versioning`.

**Tests.** [`policies/tests/hipaa_s3_versioning_test.rego`](policies/tests/hipaa_s3_versioning_test.rego): the allow fixture produces no deny; the missing-versioning fixture denies, and the message contains `164.308(a)(7)` and `GAP-04`.

**How to verify.** `opa test ./policies -v`. On a saved plan, `bash scripts/policy-gate.sh <plan.json>`.
