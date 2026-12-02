"""De-identify Lambda: HIPAA Safe Harbor de-identification of FHIR bundles.

Triggered by S3 ObjectCreated events on the raw PHI bucket. Writes one
JSON line per patient to the de-identified analytics bucket.

Design choice: ALLOW-LIST, not block-list. The output record is built only
from fields that are known to be safe, so a new PHI field added upstream can
never leak through by accident.

Safe Harbor (45 CFR 164.514(b)(2)) handling:
  * Names, street, city, phone, fax, email, SSN, MRN, plan/account numbers,
    URLs, IPs, device IDs, photos, free text -> dropped (never copied)
  * Dates -> year only. Ages over 89 -> grouped as "90+" and birth year dropped
  * ZIP code -> first 3 digits, or "000" for 3-digit areas with <= 20,000 people
  * Patient ID -> replaced by a random UUID (not derived from the real ID,
    so it can't be reversed)
"""

import datetime
import json
import logging
import os
import urllib.parse
import uuid

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

# 3-digit ZIP prefixes with 20,000 or fewer residents (HHS de-identification
# guidance, 2000 Census). These must be reported as "000".
RESTRICTED_ZIP3 = {
    "036", "059", "063", "102", "203", "556", "692", "790", "821",
    "823", "830", "831", "878", "879", "884", "890", "893",
}

_s3 = None


def _s3_client():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


def _year(value):
    """Return the 4-digit year from a FHIR date/dateTime string, else None."""
    if isinstance(value, str) and len(value) >= 4 and value[:4].isdigit():
        return int(value[:4])
    return None


def age_on(birth_date, today):
    born = datetime.date.fromisoformat(birth_date[:10])
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


def age_group(age):
    if age >= 90:
        return "90+"
    if age < 18:
        return "0-17"
    for low, high in ((18, 29), (30, 44), (45, 64), (65, 89)):
        if low <= age <= high:
            return f"{low}-{high}"
    return "unknown"


def zip3(postal_code):
    digits = "".join(ch for ch in str(postal_code or "") if ch.isdigit())
    if len(digits) < 3:
        return None
    prefix = digits[:3]
    return "000" if prefix in RESTRICTED_ZIP3 else prefix


def deidentify(bundle, today=None):
    """Return a Safe Harbor de-identified record for one patient bundle."""
    today = today or datetime.date.today()
    resources = [e.get("resource", {}) for e in bundle.get("entry", [])]
    patient = next(r for r in resources if r.get("resourceType") == "Patient")

    birth_date = patient.get("birthDate")
    age = age_on(birth_date, today) if birth_date else None
    over_89 = age is not None and age >= 90

    address = (patient.get("address") or [{}])[0]
    marital = ((patient.get("maritalStatus") or {}).get("coding") or [{}])[0].get("code")

    conditions = []
    for res in resources:
        if res.get("resourceType") != "Condition":
            continue
        coding = ((res.get("code") or {}).get("coding") or [{}])[0]
        onset_year = _year(res.get("onsetDateTime"))
        conditions.append({
            "code": coding.get("code"),
            "display": coding.get("display"),
            # Years are allowed, except they would reveal an age over 89.
            "onset_year": None if over_89 else onset_year,
        })

    return {
        "deid_id": str(uuid.uuid4()),
        "gender": patient.get("gender"),
        "birth_year": None if over_89 else _year(birth_date),
        "age_group": age_group(age) if age is not None else "unknown",
        "state": address.get("state"),
        "zip3": zip3(address.get("postalCode")),
        "marital_status": marital,
        "conditions": conditions,
        "deidentified_on": today.isoformat(),
        "method": "hipaa-safe-harbor",
    }


def handler(event, context):
    s3 = _s3_client()
    written = 0

    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])

        obj = s3.get_object(Bucket=bucket, Key=key)
        bundle = json.loads(obj["Body"].read())
        result = deidentify(bundle)

        s3.put_object(
            Bucket=os.environ["DEID_BUCKET"],
            Key=f"patients/{result['deid_id']}.json",
            # One JSON object per line is what Athena's JSON SerDe expects.
            Body=(json.dumps(result, separators=(",", ":")) + "\n").encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=os.environ["KMS_KEY_ARN"],
        )
        written += 1

    LOG.info(json.dumps({"event": "deidentified", "records": written}))
    return {"deidentified": written}
