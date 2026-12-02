# HIPAA Security Rule control map

How each technical safeguard in 45 CFR 164.312 (and related administrative safeguards) is met by this platform. "Evidence" is where an assessor would look.

| HIPAA citation | Requirement | How this platform meets it | Evidence |
|---|---|---|---|
| 164.312(a)(1) | Access control | Cognito-authenticated API; least-privilege IAM roles per function; analyst role explicitly denied raw PHI and the PHI KMS key | `terraform/03-workload/api.tf`, `analytics.tf`; `run_athena_query.py --try-raw` output |
| 164.312(a)(2)(i) | Unique user identification | Cognito users are individual; API access log records each caller's Cognito `sub` | API Gateway access log |
| 164.312(a)(2)(ii) | Emergency access procedure | `OrganizationAccountAccessRole` is the documented break-glass role, exempt from SCPs and protected from IR quarantine | `01-organization/scps.tf`, `lambdas.tf` deny statement |
| 164.312(a)(2)(iii) | Automatic logoff | Cognito tokens expire after 60 minutes; role sessions max 1 hour | `api.tf` token validity, `max_session_duration` |
| 164.312(a)(2)(iv) | Encryption and decryption | SSE-KMS with customer-managed keys (rotation on) for all PHI; separate analytics key | `kms.tf`, bucket encryption config |
| 164.312(b) | Audit controls | Organization CloudTrail (all accounts, all regions) to Object Lock bucket; S3 data events on PHI; S3 server access logs; API and WAF logs | `02-log-archive`, `detection.tf` |
| 164.312(c)(1) | Integrity | S3 versioning, Object Lock (WORM) for logs and evidence, CloudTrail log file validation | `modules/secure-bucket`, trail config |
| 164.312(c)(2) | Mechanism to authenticate ePHI | CloudTrail digest files (log file validation); KMS-authenticated encryption | `AWSLogs/.../CloudTrail-Digest/` objects in the log archive bucket |
| 164.312(d) | Person or entity authentication | Cognito password policy (15+ chars, 4 classes); IAM Identity Center for admins | `api.tf` |
| 164.312(e)(1) | Transmission security | TLS-only bucket policies (deny TLS < 1.2), HTTPS-only API, HSTS header | `modules/secure-bucket/main.tf`, ingest handler |
| 164.308(a)(1)(ii)(D) | Information system activity review | Security Hub, GuardDuty, Macie findings; Config conformance pack | Security Hub screenshots |
| 164.308(a)(6) | Security incident procedures | Automated IR playbook + written runbook; evidence preserved to WORM storage | `incident_response.tf`, `docs/incident-response-runbook.md` |
| 164.308(a)(7) | Contingency plan | Versioning and lifecycle; cross-region replication is a POA&M item | `docs/poam.md` |
| 164.514(b) | De-identification (Safe Harbor) | Allow-list de-identification Lambda: drops the 18 identifiers, years only, 90+ grouping, ZIP3 with restricted areas set to 000, random pseudonyms | `lambdas/deidentify/handler.py`, `tests/test_deidentify.py` |

**Note:** Using AWS for real PHI also requires signing the AWS Business Associate Addendum (BAA) in AWS Artifact and using only HIPAA-eligible services. This lab uses synthetic data only.
