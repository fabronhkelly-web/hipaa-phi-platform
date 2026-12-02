# Incident response runbook: suspected PHI exfiltration

## Automated (no human needed, about 2-6 minutes)

1. **Detect** - a read of the honeytoken object, or a GuardDuty finding with severity 7+, reaches EventBridge.
2. **Parse** - the playbook identifies the IAM role, access key and source IP. Protected roles (admin, SSO, service-linked) are never quarantined; they get "notify only".
3. **Contain** - an inline deny-all policy revokes every session issued before containment, and a Deny is added to the role's trust policy so no new session can be created.
4. **Preserve** - the incident record, the original event and the session's recent management events are written to the Object Lock forensics bucket.
5. **Notify** - an email goes to the security alert topic with the incident ID and the evidence location.

## Human follow-up

1. Open the Step Functions execution and the evidence file: `s3://<forensics-bucket>/evidence/<incident-id>/evidence.json`.
2. Scope the access: query the data-event trail for every `GetObject` by the same `accessKeyId`.
3. Decide whether this is a reportable breach (HIPAA Breach Notification Rule, 45 CFR 164.400-414: notify individuals without unreasonable delay and no later than 60 days after discovery).
4. Fix the root cause (here: the over-privileged `phi-batch-export` role).
5. Restore the role only after the fix: `python scripts/reset_breach_demo.py --profile phi-workload`.
6. Record lessons learned and update the POA&M.
