"""Ingest Lambda: validate a FHIR Bundle and store it in the raw PHI bucket.

Called by API Gateway (Lambda proxy integration) after Cognito has
authenticated the caller and WAF has inspected the request.

Rules this function follows because it handles PHI:
  * Never log request bodies or any patient field. Logs hold only counts,
    request IDs and the caller's Cognito subject.
  * Validate before storing: only well-formed Bundles with exactly one
    Patient (plus optional Conditions) are accepted.
  * Encrypt with the customer-managed PHI key on every write.
"""

import base64
import json
import logging
import os
import re

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

MAX_BODY_BYTES = 64 * 1024
ID_PATTERN = re.compile(r"^[A-Za-z0-9\-.]{1,64}$")
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ALLOWED_RESOURCES = {"Patient", "Condition"}

_s3 = None


def _s3_client():
    # Created lazily so unit tests can import this module without AWS access.
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


def _response(status, body):
    return {
        "statusCode": status,
        "headers": {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        },
        "body": json.dumps(body),
    }


def validate_bundle(bundle):
    """Return (patient_id, errors). errors is an empty list when valid."""
    errors = []

    if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
        return None, ["resourceType must be 'Bundle'"]

    entries = bundle.get("entry")
    if not isinstance(entries, list) or not entries:
        return None, ["entry must be a non-empty list"]

    resources = []
    for i, entry in enumerate(entries):
        resource = entry.get("resource") if isinstance(entry, dict) else None
        if not isinstance(resource, dict):
            errors.append(f"entry[{i}].resource is missing")
            continue
        rtype = resource.get("resourceType")
        if rtype not in ALLOWED_RESOURCES:
            errors.append(f"entry[{i}] resourceType '{rtype}' is not allowed")
            continue
        resources.append(resource)

    patients = [r for r in resources if r.get("resourceType") == "Patient"]
    if len(patients) != 1:
        errors.append("bundle must contain exactly one Patient")
        return None, errors

    patient = patients[0]
    patient_id = patient.get("id")
    if not isinstance(patient_id, str) or not ID_PATTERN.match(patient_id):
        errors.append("Patient.id must be 1-64 letters, digits, '-' or '.'")

    if not patient.get("name"):
        errors.append("Patient.name is required")

    birth_date = patient.get("birthDate")
    if not isinstance(birth_date, str) or not DATE_PATTERN.match(birth_date):
        errors.append("Patient.birthDate must be YYYY-MM-DD")

    for cond in (r for r in resources if r.get("resourceType") == "Condition"):
        subject = (cond.get("subject") or {}).get("reference")
        if subject != f"Patient/{patient_id}":
            errors.append("Condition.subject must reference the bundle's Patient")
            break

    return patient_id, errors


def handler(event, context):
    request_id = getattr(context, "aws_request_id", "local")
    claims = ((event.get("requestContext") or {}).get("authorizer") or {}).get("claims") or {}
    caller = claims.get("sub", "unknown")

    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        try:
            body = base64.b64decode(body).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return _response(400, {"error": "body is not valid base64 UTF-8"})

    if len(body.encode("utf-8")) > MAX_BODY_BYTES:
        return _response(413, {"error": f"body larger than {MAX_BODY_BYTES} bytes"})

    try:
        bundle = json.loads(body)
    except json.JSONDecodeError:
        return _response(400, {"error": "body is not valid JSON"})

    patient_id, errors = validate_bundle(bundle)
    if errors:
        LOG.info(json.dumps({"event": "rejected", "request_id": request_id, "caller": caller, "errors": len(errors)}))
        return _response(400, {"error": "validation failed", "details": errors})

    key = f"fhir/bundle/{patient_id}.json"
    _s3_client().put_object(
        Bucket=os.environ["RAW_BUCKET"],
        Key=key,
        Body=json.dumps(bundle, separators=(",", ":")).encode("utf-8"),
        ContentType="application/fhir+json",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=os.environ["KMS_KEY_ARN"],
    )

    # No PHI in logs: only counts and opaque IDs.
    LOG.info(json.dumps({
        "event": "stored",
        "request_id": request_id,
        "caller": caller,
        "resources": len(bundle["entry"]),
    }))
    return _response(201, {"stored": key, "resources": len(bundle["entry"])})
