# Plan of Action & Milestones (POA&M)

Known gaps and accepted risks. Each Checkov skip in the Terraform code points here.

| ID | Weakness | Risk | Why accepted in the lab | Production remediation | Status |
|---|---|---|---|---|---|
| P-01 | Lambdas are not VPC-attached (CKV_AWS_117) | Medium | No VPC data path exists; adds NAT/endpoint cost and slow teardown | Private subnets + S3 gateway endpoint + `aws:SourceVpce` bucket conditions | Open |
| P-02 | Cognito MFA is OFF | High | CLI demo needs non-interactive sign-in | `mfa_configuration = "ON"` with TOTP; use an OAuth client-credentials flow for machine clients | Open |
| P-03 | No Lambda code signing (CKV_AWS_272) | Low | Requires AWS Signer profile and signed artifacts in CI | Signer profile + `code_signing_config_arn` | Open |
| P-04 | No reserved concurrency (CKV_AWS_115) | Low | New accounts have a 10-concurrency quota | Raise quota, then reserve concurrency per function | Open |
| P-05 | No cross-region replication (CKV_AWS_144) | Medium | Doubles storage cost | CRR to a second approved region for raw and log buckets | Open |
| P-06 | Account-level GuardDuty, not org-wide (CKV2_AWS_3) | Medium | Single workload account in scope | Delegated admin in a Security account, auto-enable for all members | Open |
| P-07 | Org CloudTrail not sent to CloudWatch Logs (CKV2_AWS_10) | Low | Cost; data trail + EventBridge covers PHI detection | CloudWatch Logs + metric filters for CIS alarms | Open |
| P-08 | Config bucket uses SSE-S3 not CMK | Low | Config history is not PHI | CMK with Config service-linked role grant | Accepted |
| P-09 | Honeytoken rule ignores IAM-user callers without session context | Low | No IAM users exist; SCP and policy forbid them | Add an `$or` branch for `userIdentity.type = IAMUser` | Open |
| P-10 | Object Lock retention is 1 day (GOVERNANCE) | Medium | Lets the lab be torn down | COMPLIANCE mode, 6+ years for audit logs | Accepted (lab) |
| P-11 | Re-posting the same patient creates a duplicate de-identified record | Low | Random pseudonyms by design | Keep a secured token map in a separate, access-restricted store | Open |
