"""Incident-response playbook steps, run in order by Step Functions.

parse    -> turn an EventBridge event (honeytoken read or GuardDuty finding)
            into a small incident record and decide whether to contain
contain  -> quarantine the IAM role: revoke every session issued before now
            and block anyone from assuming the role again
preserve -> write the evidence to the Object Lock (WORM) forensics bucket

Each function takes the previous step's output and returns it enriched,
so the final SNS message carries the whole incident story.
"""

import datetime
import json
import logging
import os
import uuid

import boto3
from botocore.exceptions import ClientError

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

QUARANTINE_POLICY_NAME = "IR-Quarantine-RevokeSessions"
TRUST_DENY_SID = "IRQuarantineDenyAssumeRole"


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _protected_roles():
    return {r.strip() for r in os.environ.get("PROTECTED_ROLES", "").split(",") if r.strip()}


def is_protected(role_name):
    if not role_name:
        return True
    return (
        role_name in _protected_roles()
        or role_name.startswith("AWSServiceRoleFor")
        or role_name.startswith("AWSReservedSSO_")
    )


# ---------------------------------------------------------------------------
# Step 1: parse
# ---------------------------------------------------------------------------
def parse(event, context=None):
    detail_type = event.get("detail-type", "")
    detail = event.get("detail") or {}
    now = _now()

    incident = {
        "incident_id": f"IR-{now:%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}",
        "detected_at": now.isoformat(),
        "event_time": event.get("time"),
        "account": event.get("account"),
        "region": event.get("region"),
        "detection": detail_type or "unknown",
        "role_name": None,
        "principal_arn": None,
        "access_key_id": None,
        "source_ip": None,
        "reason": None,
        "action": "notify_only",
    }

    if detail_type == "AWS API Call via CloudTrail":
        ui = detail.get("userIdentity") or {}
        issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
        req = detail.get("requestParameters") or {}
        incident.update({
            "role_name": issuer.get("userName") if ui.get("type") == "AssumedRole" else None,
            "principal_arn": ui.get("arn"),
            "access_key_id": ui.get("accessKeyId"),
            "source_ip": detail.get("sourceIPAddress"),
            "reason": f"Honeytoken {detail.get('eventName')} on s3://{req.get('bucketName')}/{req.get('key')}",
        })

    elif detail_type == "GuardDuty Finding":
        resource = detail.get("resource") or {}
        key = resource.get("accessKeyDetails") or {}
        action = ((detail.get("service") or {}).get("action") or {}).get("awsApiCallAction") or {}
        remote_ip = ((action.get("remoteIpDetails") or {}).get("ipAddressV4"))
        is_sample = bool(((detail.get("service") or {}).get("additionalInfo") or {}).get("sample"))
        incident.update({
            "role_name": key.get("userName") if key.get("userType") == "AssumedRole" else None,
            "principal_arn": key.get("principalId"),
            "access_key_id": key.get("accessKeyId"),
            "source_ip": remote_ip,
            "reason": f"GuardDuty {detail.get('type')} severity {detail.get('severity')}"
                      + (" (SAMPLE finding)" if is_sample else ""),
        })

    if incident["role_name"] and not is_protected(incident["role_name"]):
        incident["action"] = "contain"
    elif incident["role_name"]:
        incident["reason"] = (incident["reason"] or "") + " | principal is protected, notify only"

    # Keep the original event for the evidence file.
    incident["original_event"] = event
    LOG.info(json.dumps({"step": "parse", "incident_id": incident["incident_id"], "action": incident["action"]}))
    return incident


# ---------------------------------------------------------------------------
# Step 2: contain
# ---------------------------------------------------------------------------
def revoke_sessions_policy(issued_before_iso):
    """Deny everything for sessions issued before the given time.

    This is the same pattern as the console's "Revoke active sessions" button.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RevokeOlderSessions",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": issued_before_iso}},
        }],
    }


def add_trust_deny(trust_policy):
    """Return a copy of the trust policy with a Deny on assuming the role.

    Revoking old sessions is not enough on its own: the attacker could call
    sts:AssumeRole again and get a NEW session. This closes that door.
    """
    policy = json.loads(json.dumps(trust_policy))  # deep copy
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not any(s.get("Sid") == TRUST_DENY_SID for s in statements):
        statements.append({
            "Sid": TRUST_DENY_SID,
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        })
    policy["Statement"] = statements
    return policy


def contain(incident, context=None):
    iam = boto3.client("iam")
    role_name = incident["role_name"]
    now_iso = _now().strftime("%Y-%m-%dT%H:%M:%SZ")

    if is_protected(role_name):
        incident["containment"] = {"status": "skipped", "why": "protected role"}
        return incident

    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchEntity":
            incident["containment"] = {"status": "not_found", "why": f"role {role_name} does not exist"}
            return incident
        raise

    original_trust = role["AssumeRolePolicyDocument"]

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=QUARANTINE_POLICY_NAME,
        PolicyDocument=json.dumps(revoke_sessions_policy(now_iso)),
    )
    iam.update_assume_role_policy(
        RoleName=role_name,
        PolicyDocument=json.dumps(add_trust_deny(original_trust)),
    )
    iam.tag_role(
        RoleName=role_name,
        Tags=[
            {"Key": "ir-status", "Value": "quarantined"},
            {"Key": "ir-incident", "Value": incident["incident_id"]},
        ],
    )

    incident["containment"] = {
        "status": "contained",
        "sessions_revoked_before": now_iso,
        "inline_policy": QUARANTINE_POLICY_NAME,
        "trust_policy_deny_sid": TRUST_DENY_SID,
        "original_trust_policy": original_trust,
    }
    LOG.info(json.dumps({"step": "contain", "incident_id": incident["incident_id"], "role": role_name}))
    return incident


# ---------------------------------------------------------------------------
# Step 3: preserve evidence
# ---------------------------------------------------------------------------
def preserve(incident, context=None):
    s3 = boto3.client("s3")
    evidence = {"incident": incident, "collected_at": _now().isoformat()}

    if incident.get("access_key_id"):
        try:
            trail = boto3.client("cloudtrail")
            events = trail.lookup_events(
                LookupAttributes=[{"AttributeKey": "AccessKeyId", "AttributeValue": incident["access_key_id"]}],
                StartTime=_now() - datetime.timedelta(hours=2),
                EndTime=_now(),
                MaxResults=50,
            )["Events"]
            evidence["management_events_by_same_session"] = [
                {"time": e["EventTime"].isoformat(), "name": e["EventName"], "source": e.get("EventSource")}
                for e in events
            ]
        except ClientError as err:
            evidence["management_events_error"] = str(err)

    key = f"evidence/{incident['incident_id']}/evidence.json"
    s3.put_object(
        Bucket=os.environ["FORENSICS_BUCKET"],
        Key=key,
        Body=json.dumps(evidence, indent=2, default=str).encode("utf-8"),
        ContentType="application/json",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=os.environ["KMS_KEY_ARN"],
        # S3 requires an integrity checksum on uploads to Object Lock buckets.
        ChecksumAlgorithm="SHA256",
    )

    # Drop the bulky original event so the SNS email stays readable.
    incident.pop("original_event", None)
    if "containment" in incident:
        incident["containment"].pop("original_trust_policy", None)
    incident["evidence"] = f"s3://{os.environ['FORENSICS_BUCKET']}/{key}"
    LOG.info(json.dumps({"step": "preserve", "incident_id": incident["incident_id"], "evidence": key}))
    return incident
