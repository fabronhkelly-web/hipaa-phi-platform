# Plan of Action & Milestones (POA&M)

Known gaps and accepted risks. Each Checkov skip in the Terraform code points here.

| ID | Weakness | Risk | Why accepted in the lab | Production remediation | Status |
|---|---|---|---|---|---|
| P-01 | Lambdas are not VPC-attached (CKV_AWS_117) | Medium | No VPC data path exists; adds NAT/endpoint cost and slow teardown | Private subnets + S3 gateway endpoint + `aws:SourceVpce` bucket conditions | Open |
| P-02 | Cognito MFA is OFF | High | CLI demo needs non-interactive sign-in | `mfa_configuration = "ON"` with TOTP; use an OAuth client-credentials flow for machine clients | Open |
| P-03 | No Lambda code signing (CKV_AWS_272) | Low | Requires AWS Signer profile and signed artifacts in CI | Signer profile + `code_signing_config_arn` | Open |
| P-04 | No reserved concurrency (CKV_AWS_115) | Low | New accounts have a 10-concurrency quota | Raise quota, then reserve concurrency per function | Open |
| P-05 | Forensics bucket not replicated (6 of 7 buckets now replicate to us-west-2) | Low | Object Lock evidence needs a locked replica bucket; 1-day lab retention | Replicate to an Object Lock bucket in the DR region | Partially closed (2026-12-03) |
| P-06 | Account-level GuardDuty, not org-wide (CKV2_AWS_3) | Medium | Single workload account in scope | Delegated admin in a Security account, auto-enable for all members | Open |
| P-07 | Org CloudTrail not sent to CloudWatch Logs (CKV2_AWS_10) | Low | - | Done: both trails deliver to CloudWatch Logs; next step is CIS metric filters/alarms | Closed (2026-12-03) |
| P-08 | Config bucket uses SSE-S3 not CMK | Low | Config history is not PHI | CMK with Config service-linked role grant | Accepted |
| P-09 | Honeytoken rule ignores IAM-user callers without session context | Low | No IAM users exist; SCP and policy forbid them | Add an `$or` branch for `userIdentity.type = IAMUser` | Open |
| P-10 | Object Lock retention is 1 day (GOVERNANCE) | Medium | Lets the lab be torn down | COMPLIANCE mode, 6+ years for audit logs | Accepted (lab) |
| P-11 | Re-posting the same patient creates a duplicate de-identified record | Low | Random pseudonyms by design | Keep a secured token map in a separate, access-restricted store | Open |
| P-12 | Roles use inline policies (Config `iam-no-inline-policy-check`, 7 roles) | Low | Each policy is scoped to one role; the IR playbook also adds an inline deny when it quarantines | Done: 9 role policies are customer-managed. The IR playbook's quarantine policy stays inline on purpose (incident-scoped) and is removed by `reset_breach_demo.py` | Closed (2026-12-03) |
| P-13 | S3 data events only on the raw PHI bucket (`cloudtrail-s3-dataevents-enabled`) | Low | Logging the trail's own log bucket creates a log-the-logs loop; other buckets hold no PHI | Org-level data-event trail that excludes the log buckets | Accepted (lab) |
| P-14 | Object Lock only on log and evidence buckets (`s3-bucket-default-lock-enabled`) | Low | Data buckets need deletes (lifecycle, teardown) | Object Lock on raw PHI with a records-retention policy | Accepted |
| P-15 | Access-log bucket has no access logging and uses SSE-S3 (`s3-bucket-logging-enabled`, `s3-default-encryption-kms`) | Low | A log bucket can't log to itself; S3 server access logging requires SSE-S3 on the target | Organization-level log bucket in the Log Archive account | Accepted |
| P-16 | CloudTrail trails not sent to CloudWatch Logs (`cloud-trail-cloud-watch-logs-enabled`, data trail included) | Low | Same as P-07; EventBridge already drives detection | Done (see P-07) | Closed (2026-12-03) |
| P-17 | Macie sensitive-data discovery results repository not configured | Low | Lab keeps findings for 90 days | Configure a KMS-encrypted results bucket | Open |
| P-18 | Bucket policies don't reject unencrypted uploads (Macie: "Encryption required by bucket policy: No") | Low | Default SSE-KMS encrypts every object anyway | Deny `PutObject` without `aws:kms` | Open |
| P-19 | Six buckets fail `s3-event-notifications-enabled` even with EventBridge notifications on | Low | The rule only counts SNS/SQS/Lambda targets; an SNS target per bucket would email on every write | SNS topic per bucket class feeding a SIEM, not email | Open |
| P-20 | Breach-demo role `phi-batch-export` allows `guardduty:*` (`iam-policy-no-statements-with-full-access`, FSBP IAM.21) | Low | Deliberate: shows the SCP blocking what IAM allows | Remove the role outside the demo | Accepted (demo) |
| P-21 | Remaining FSBP failures: Account.1 (security contact), Cognito.1/4/5/6 (threat protection, MFA - see P-02), GuardDuty.7/11/12/13 (EKS/ECS/runtime plans; none of those services are used), EC2.172/182, CloudFormation.4, S3.9, SSM.6 | Low | Not applicable to this workload, cost, or tied to P-02 | Enable per service as the workload adopts it; set an alternate security contact | Open |
