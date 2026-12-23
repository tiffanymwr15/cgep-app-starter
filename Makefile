.PHONY: deploy plan test destroy fmt creds test-monitoring test-policies evidence-local check-oscal validate-oscal

# Set AWS_PROFILE in your shell before running, or pass on the command line:
#   make deploy AWS_PROFILE=my-sandbox
AWS_PROFILE ?= default

# If your profile is AWS SSO-based, the Terraform provider can't always
# read the profile directly. Export credentials into env vars first.
CREDS = eval "$$(aws configure export-credentials --profile $(AWS_PROFILE) --format env)"

deploy: ## Deploy the starter (terraform init + apply)
	@$(CREDS) && cd terraform && terraform init -input=false && terraform apply -auto-approve

plan: ## Show what deploy would do
	@$(CREDS) && cd terraform && terraform init -input=false && terraform plan

test: ## Smoke test the deployed API
	@$(CREDS) && cd terraform && API_URL=$$(terraform output -raw api_url) && \
		echo "POST $$API_URL" && \
		curl -sS -X POST "$$API_URL" \
			-H 'content-type: application/json' \
			-d '{"patient_id":"P-0001","fields":{"reason":"smoke-test"}}' \
		| python3 -m json.tool

test-monitoring: ## Run HIPAA detection unit tests (fixture replay)
	python -m pytest monitoring/tests -v

test-policies: ## Run Rego policy unit tests
	opa test policies/ -v

check-oscal: ## Check OSCAL mirror copies and Rego-to-OSCAL mapping
	python3 scripts/check-oscal.py

validate-oscal: check-oscal ## Validate HIPAA OSCAL models with Compliance Trestle
	trestle validate -t catalog -n hipaa-security-rule
	trestle validate -t component-definition -n acme-health-intake
	trestle validate -t profile -n hipaa-minimum

evidence-local: ## Collect dated HIPAA policy evidence from synthetic plans (no AWS)
	bash scripts/collect-policy-evidence.sh

destroy: ## Tear it all down
	@$(CREDS) && cd terraform && terraform destroy -auto-approve

fmt:
	cd terraform && terraform fmt -recursive

creds: ## Print the active AWS identity (sanity check)
	@$(CREDS) && aws sts get-caller-identity
