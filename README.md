# HIPAA-Ready Healthcare Data Platform on AWS

Multi-account AWS platform that ingests **synthetic** patient records (FHIR), protects them as PHI, de-identifies them for analytics using HIPAA Safe Harbor, detects PHI where it should not be, and **automatically contains a simulated breach in minutes**. Everything is Terraform, tested in CI and scanned with Checkov.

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

| Metric | Result |
|---|---|
| Breach containment (honeytoken read -> attacker locked out) | _fill in_ minutes |
| HIPAA conformance pack compliance | _before_% -> _after_% |
| Macie findings in de-identified bucket | _fill in_ (target: 0) |
| Checkov | 622 passed, 0 failed, 56 skipped with documented justification |

Screenshots: [docs/evidence](docs/evidence)

## Repository layout

```
terraform/01-organization   OUs, member accounts, SCPs (management account)
terraform/02-log-archive    Org CloudTrail -> WORM log bucket in the log archive account
terraform/03-workload       PHI platform (workload account)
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
