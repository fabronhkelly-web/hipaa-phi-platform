# HIPAA-Ready Healthcare Data Platform on AWS

Multi-account AWS platform that ingests **synthetic** patient records (FHIR), protects them as PHI, de-identifies them for analytics using HIPAA Safe Harbor, detects PHI where it should not be, and **automatically contains a simulated breach in about 13 seconds**. Everything is Terraform, tested in CI and scanned with Checkov.

> All patient data in this project is randomly generated. No real PHI is used.

## Architecture

```mermaid
flowchart LR
  subgraph MGMT[Management account]
    ORG[AWS Organizations + 4 SCPs]
    TRAIL[Organization CloudTrail]
  end
  subgraph LOG[Log Archive account]
    LOGB[(S3 Object Lock + KMS)]
  end
  subgraph WL[PHI Workload account]
    COG[Cognito] --> WAF[AWS WAF] --> API[API Gateway REST]
    API --> ING[Lambda: ingest]
    ING --> RAW[(S3 raw PHI - KMS phi key)]
    RAW -- ObjectCreated --> DEID[Lambda: Safe Harbor de-identify]
    DEID --> DEIDB[(S3 de-identified - KMS analytics key)]
    DEIDB --> ATH[Glue + Athena]
    ANALYST([Analyst role]) --> ATH
    MACIE[Macie] -. scans .-> RAW & DEIDB
    RAW -- data events --> DTRAIL[CloudTrail data events]
    DTRAIL --> EB{EventBridge}
    GD[GuardDuty] --> EB
    MACIE --> EB
    EB --> SFN[Step Functions IR playbook]
    SFN --> CONTAIN[Quarantine IAM role]
    SFN --> FOR[(S3 forensics - Object Lock)]
    SFN --> SNS[SNS email]
    CFG[AWS Config + HIPAA conformance pack] --> SH[Security Hub]
  end
  TRAIL --> LOGB
```

## What it demonstrates

| Area | Implementation |
|---|---|
| Multi-account governance | Organizations, 2 OUs, 3 accounts, 4 SCPs (deny leaving org, root use, disabling security services, opening S3/destroying keys, unapproved regions) |
| Identity & access | Cognito (no self sign-up, 15-char passwords), least-privilege Lambda roles, analyst role with explicit deny on raw PHI and the PHI key |
| Encryption | Two customer-managed KMS keys with rotation (PHI vs analytics blast radius), TLS 1.2+ enforced on every bucket |
| Data protection | HIPAA Safe Harbor de-identification (allow-list design), Macie with a custom MRN identifier, Object Lock on logs and evidence |
| Perimeter | AWS WAF (Common, Known Bad Inputs/Log4j, rate limit), API throttling, request validation, no PHI in any log |
| Detection | GuardDuty (S3 protection), Macie, Security Hub (FSBP), IAM Access Analyzer, org CloudTrail + S3 data events |
| Incident response | Honeytoken + GuardDuty -> EventBridge -> Step Functions: revoke sessions, block re-assume, preserve evidence, notify |
| Compliance evidence | AWS Config HIPAA Security conformance pack, [HIPAA control map](docs/hipaa-control-map.md), [POA&M](docs/poam.md) |
| DevSecOps | GitHub Actions: terraform fmt/validate, Checkov (0 unaccepted findings), 26 pytest unit tests |

## Results

Built and tested 2026-12-02/03. Account numbers, access keys, IP addresses and emails are blacked out in every screenshot.

| Metric | Result |
|---|---|
| Breach containment (honeytoken read -> attacker locked out) | **About 13 seconds**: detected in 7.6 s, playbook finished 5.3 s later ([timing](docs/evidence/18b-ir-timing.png)) |
| HIPAA conformance pack compliance | **73.10% -> 90.62%** (46 -> 18 failing rule/resource pairs; re-scored by Config the next morning) |
| AWS FSBP (Security Hub, live findings) | **58%** on day 1 (74 controls evaluated so far) -> **96%** after a full evaluation (344 of 359 controls passed) |
| DR replication to us-west-2 | Test object arrived as `REPLICA`, re-encrypted with the DR key, within 60 s |
| Macie findings in the de-identified bucket | **0** of 25 (all 25 in the raw bucket, as expected) |
| Macie catching a "PHI in the wrong place" leak | **1 finding** on `LEAKED-raw-copy.json` (the alert rule targets findings outside the raw bucket) |
| Analyst access to raw PHI | **AccessDenied** (explicit deny on the raw bucket and PHI key) |
| Unauthenticated API call | **HTTP 401** |
| PHI in Lambda logs | **None**: counts and opaque IDs only |
| Checkov | 888 passed, 0 failed, 68 skipped with documented justification |
| Unit tests | 26 passed (local and CI) |

### The breach simulation

| Time | Event | Control |
|---|---|---|
| 06:59:57 | Attacker assumes the stolen `phi-batch-export` role | - |
| 07:00:00 | Tries to change GuardDuty: **AccessDeniedException** | SCP `phi-protect-security-services` (the role's own policy allows `guardduty:*`) |
| 07:00:01 | Downloads 3 patient bundles, then the decoy `archive/2019/full-patient-export.json` | Honeytoken |
| 07:00:08.6 | Step Functions playbook starts (CloudTrail data event -> EventBridge) | Detection |
| 07:00:13.9 | Playbook done: sessions revoked, trust policy Deny added, evidence written to Object Lock, email sent | Containment |
| 07:00:22 | Attacker's next read: **AccessDenied**; new AssumeRole: **AccessDenied** | Revocation + trust-policy deny |

The script polls every 20 seconds, so it reported "0.3 minutes"; the Step Functions timestamps show the real time.

### Findings worth knowing about

- **Terraform trips its own honeytoken.** Every `terraform plan`/`apply` on the workload stack refreshes the decoy object with a `HeadObject`, which the trap treats as a read. The playbook sees `OrganizationAccountAccessRole` (a protected role), so it only notifies and preserves evidence; it never quarantines the admin role. I kept the rule as it is (an admin reading the decoy *should* be an incident) and use `-refresh=false` for routine plans ([evidence](docs/evidence/07b-honeytoken-tripped-by-terraform.png)).
- **A deleted trail still fails rules until Config re-records it.** `cloud-trail-encryption-enabled` failed only on the landing-zone project's `org-trail`, which had already been torn down.

### Raising the HIPAA score (Part 9)

The "before" score was **73.10%**: 46 failing rule/resource pairs across 16 rules. Everything was fixed in Terraform or documented; no rules were removed from the pack.

| Change | Rules it addresses | Where |
|---|---|---|
| Account password policy, EBS encryption by default | `iam-password-policy`, `ec2-ebs-encryption-by-default` | [hardening.tf](terraform/03-workload/hardening.tf) |
| EventBridge notifications on 6 buckets | `s3-event-notifications-enabled` | [hardening.tf](terraform/03-workload/hardening.tf) |
| Deleted the unused default VPC | 5 rules (IGW, route table, subnets, default SG, flow logs) | CLI, see Issues |
| CloudTrail -> CloudWatch Logs for the data trail and the org trail | `cloud-trail-cloud-watch-logs-enabled` | [monitoring_extras.tf](terraform/03-workload/monitoring_extras.tf), [cloudwatch.tf](terraform/02-log-archive/cloudwatch.tf) |
| Cross-region replication of 6 of 7 buckets to us-west-2 (own CMK, hardened replica buckets) | `s3-bucket-replication-enabled`; HIPAA 164.308(a)(7) contingency plan | [dr.tf](terraform/03-workload/dr.tf) |
| 9 inline role policies converted to customer-managed policies (same permissions) | `iam-no-inline-policy-check` | analytics, lambdas, incident_response, breach_simulation, dr, monitoring_extras |
| Amazon Inspector (Lambda + Lambda code scanning), SSM public-document sharing blocked | Security Hub Inspector.1-4, SSM.7 (both now pass) | [monitoring_extras.tf](terraform/03-workload/monitoring_extras.tf) |

After converting the policies, a regression test confirmed nothing broke: the analyst could still query (25 records), was still denied raw PHI, and a new upload went through ingest and de-identification (26 records) ([evidence](docs/evidence/27-regression-after-managed-policies.png)).

**Result: 73.10% -> 90.62%.** One fix didn't count: the 6 buckets were re-evaluated *after* their EventBridge notifications were turned on and still failed, so `s3-event-notifications-enabled` only accepts SNS, SQS or Lambda targets. That accounts for the gap between my ~93% estimate and the measured score (POA&M P-19).

The remaining 18 pairs: Object Lock on data buckets (6), event notifications (6), KMS on the Config and access-log buckets (2), access-log bucket logging (1), forensics replication (1), the deliberately over-privileged breach-demo role (`iam-policy-no-statements-with-full-access`, 1) and S3 data events on all buckets (1).

What still fails, and why, is in the [POA&M](docs/poam.md): Object Lock on data buckets (it would force bucket replacement and block teardown), replication of the Object Lock forensics bucket, the access-log bucket (S3 server access logs need an SSE-S3 target, which conflicts with `s3-default-encryption-kms`), and S3 data events on every bucket (a log-the-logs loop).

## Issues hit and fixes

| Issue | Cause | Fix |
|---|---|---|
| OU name clash before the first deploy | The landing-zone project in the same org already has an OU named `Security`; OU names must be unique under a parent | Renamed this project's OU to `Security-PHI` |
| Security Hub standard subscription can time out | Large standards stay PENDING longer than the AWS provider's 3-minute default (hit in the landing-zone project) | Added `timeouts { create = "20m", delete = "20m" }` to the FSBP subscription |
| `checkov` failed to start in Git Bash | With `MSYS_NO_PATHCONV=1`, Git Bash mangles the path of the venv's script launcher | Run it as `python .venv/Scripts/checkov ...` |
| Checkov crashed with `UnicodeDecodeError` | Python on Windows defaults to cp1252; some .tf comments contain box-drawing characters | `export PYTHONUTF8=1` |
| Guide's Object Lock and S3 commands failed with `InvalidArgument` | `--max-items 1 --output text` prints an extra `None` (pagination token), so the key came back as two lines; the first key was also a folder marker | Dropped `--max-items` and selected a real `.json.gz` with `Contents[?ends_with(Key, '.json.gz')]` |
| `[200~` pasted in front of commands | Bracketed-paste escape codes in the terminal | `bind 'set enable-bracketed-paste off'` |
| SSO token expired mid-apply | IAM Identity Center session hit its limit; Terraform stopped before creating anything | `aws sso login`, confirmed an empty state, re-planned |
| HIPAA score didn't move after the fixes | Config only re-scores on its own schedule; `start-config-rules-evaluation` hit `LimitExceededException` (a few on-demand runs at a time) and `ValidationException` (periodic-only rules can't be triggered) | Triggered rules one at a time with a pause, confirmed fresh results by `ResultRecordedTime`, and took the final score the next morning |
| Test file "does not exist" for `aws s3 cp /tmp/...` | Git Bash's `/tmp` isn't the Windows path `aws.exe` sees (and `MSYS_NO_PATHCONV=1` stops translation) | Used a relative path inside the (git-ignored) project folder |
| Checkov flagged the first DR buckets | A `for_each` over raw bucket resources hid the related settings from Checkov's graph | Rebuilt the replicas with the project's own `secure-bucket` module; `moved` blocks kept the existing buckets |
| `empty_buckets.py` failed at teardown with `InvalidArgument` | It sent `BypassGovernanceRetention` to every bucket, and S3 rejects that header on buckets without Object Lock | Check each bucket's Object Lock configuration and send the bypass only to the Object Lock buckets (forensics, log archive) |

## Evidence

| # | Screenshot |
|---|---|
| 01 | [Checkov: 0 failed](docs/evidence/01-checkov-clean.png) |
| 02b / 02c | [Org plan](docs/evidence/02b-org-plan.png) / [apply](docs/evidence/02c-org-apply.png) |
| 03 / 03b | [Org hierarchy](docs/evidence/03-org-hierarchy.png) / [both projects' OUs](docs/evidence/03b-org-hierarchy-full.png) |
| 04 | [The 4 phi- SCPs](docs/evidence/04-scps.png) |
| 05 / 05a | [Org trail](docs/evidence/05-org-trail.png) / [logging, multi-region, validation](docs/evidence/05a-org-trail-cli.png) |
| 06 | [Object Lock blocks deleting a log](docs/evidence/06-object-lock-denied.png) |
| 07 / 07b | [IR playbook graph](docs/evidence/07-ir-playbook-graph.png) / [Terraform tripped the honeytoken](docs/evidence/07b-honeytoken-tripped-by-terraform.png) |
| 08 / 08b | [WAF](docs/evidence/08-waf.png) / [its 3 rules](docs/evidence/08b-waf-rules.png) |
| 09 / 09b | [KMS keys](docs/evidence/09-kms-keys.png) / [rotation](docs/evidence/09b-kms-rotation.png) |
| 10 / 10a | [Raw bucket SSE-KMS](docs/evidence/10-raw-bucket.png) / [versioning](docs/evidence/10a-raw-bucket-versioning.png) |
| 11a / 11 / 11b | [401 without a token](docs/evidence/11a-api-401.png) / [25 uploads](docs/evidence/11-api-upload.png) / [stored with the PHI key](docs/evidence/11b-raw-encrypted.png) |
| 12 | [No PHI in logs](docs/evidence/12-logs-no-phi.png) |
| 13a | [A de-identified record](docs/evidence/13a-deid-record.png) |
| 14 / 15 | [Analyst query](docs/evidence/14-athena-analyst.png) / [analyst denied raw PHI](docs/evidence/15-analyst-denied.png) |
| 16 / 16a / 16b / 16c | [Macie finding](docs/evidence/16-macie-raw-findings.png) / [scan](docs/evidence/16a-macie-scan-cli.png) / [25 raw, 0 deid](docs/evidence/16b-macie-findings-by-bucket.png) / [what it found](docs/evidence/16c-macie-sensitive-data.png) |
| 17 | [Leak caught in the deid bucket](docs/evidence/17-macie-leak-detected.png) |
| 18 / 18b | [Breach simulation](docs/evidence/18-breach-simulation.png) / [playbook timing](docs/evidence/18b-ir-timing.png) |
| 19 | [Incident email](docs/evidence/19-ir-email.png) |
| 21 / 21b | [Quarantined role trust policy](docs/evidence/21-quarantined-role.png) / [evidence under Object Lock](docs/evidence/21b-evidence-locked.png) |
| 22 | [HIPAA score before: 73.10%](docs/evidence/22-hipaa-score-before.png) |
| 24 | [FSBP score from live findings](docs/evidence/24-security-hub-fsbp.png) |
| 25 / 26 | [Upgrades enabled](docs/evidence/25-upgrades-enabled.png) / [DR replica in us-west-2](docs/evidence/26-dr-replication.png) |
| 27 | [Regression test after the policy change](docs/evidence/27-regression-after-managed-policies.png) |
| 23 | [HIPAA score after: 90.62%](docs/evidence/23-hipaa-score-after.png) |
| 24b | [FSBP final: 96%](docs/evidence/24b-security-hub-fsbp-final.png) |

## Repository layout

```
terraform/01-organization   OUs, member accounts, SCPs (management account)
terraform/02-log-archive    Org CloudTrail -> WORM log bucket in the log archive account
terraform/03-workload       PHI platform (workload account), incl. hardening.tf, dr.tf, monitoring_extras.tf
terraform/modules/secure-bucket   Reusable hardened S3 bucket
lambdas/                    ingest, deidentify, ir_playbook
scripts/                    data generator, loader, Athena, Macie, breach simulation, cleanup
tests/                      pytest unit tests
docs/                       control map, POA&M, IR runbook, evidence
```

## Deploy / teardown

Follow the step-by-step build guide. Teardown order: `03-workload` -> `02-log-archive` -> `01-organization`.

## Cost

About $5-15 for a weekend build if you tear it down afterwards (GuardDuty, Macie and Security Hub start with free trials). AWS Config conformance-pack evaluations and Macie scans are the main costs.
