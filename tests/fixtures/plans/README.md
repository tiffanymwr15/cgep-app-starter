# Synthetic Terraform plans

`compliant.json` and `noncompliant-aes256.json` are `terraform show -json` documents with fake account `111122223333` and synthetic resource names. They are the input for the AWS-free evidence job. They are not plans from the sandbox account.

`compliant.json` is written so all six policies in [policies/README.md](../../../policies/README.md) allow it. `noncompliant-aes256.json` is that plan with uploads SSE `sse_algorithm` set to `AES256` instead of `aws:kms`. [policies/hipaa_s3_kms.rego](../../../policies/hipaa_s3_kms.rego) denies that plan under HIPAA 164.312(a)(2)(iv) (GAP-01).

`aws_dynamodb_table.alert_dedup` is not in these plans. On the live Terraform plan that table has no customer KMS key, and `compliance.hipaa.dynamodb_kms` denies it. The live gate in `.github/workflows/grc-gate.yml` is unchanged.
