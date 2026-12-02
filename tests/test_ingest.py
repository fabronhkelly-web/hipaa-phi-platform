import json


class FakeS3:
    def __init__(self):
        self.calls = []

    def put_object(self, **kwargs):
        self.calls.append(kwargs)


def event(body, b64=False):
    return {
        "body": body,
        "isBase64Encoded": b64,
        "requestContext": {"authorizer": {"claims": {"sub": "user-123"}}},
    }


def test_valid_bundle_is_stored_encrypted(ingest, bundle, monkeypatch):
    fake = FakeS3()
    monkeypatch.setattr(ingest, "_s3", fake)
    monkeypatch.setenv("RAW_BUCKET", "raw-bucket")
    monkeypatch.setenv("KMS_KEY_ARN", "arn:aws:kms:us-east-1:111111111111:key/abc")

    resp = ingest.handler(event(json.dumps(bundle)), None)

    assert resp["statusCode"] == 201
    call = fake.calls[0]
    pid = bundle["entry"][0]["resource"]["id"]
    assert call["Key"] == f"fhir/bundle/{pid}.json"
    assert call["ServerSideEncryption"] == "aws:kms"
    assert call["SSEKMSKeyId"].startswith("arn:aws:kms")


def test_base64_body_is_accepted(ingest, bundle, monkeypatch):
    import base64

    monkeypatch.setattr(ingest, "_s3", FakeS3())
    monkeypatch.setenv("RAW_BUCKET", "b")
    monkeypatch.setenv("KMS_KEY_ARN", "k")
    body = base64.b64encode(json.dumps(bundle).encode()).decode()
    assert ingest.handler(event(body, b64=True), None)["statusCode"] == 201


def test_rejects_non_json(ingest):
    assert ingest.handler(event("not json"), None)["statusCode"] == 400


def test_rejects_oversized_body(ingest):
    assert ingest.handler(event("x" * (65 * 1024)), None)["statusCode"] == 413


def test_rejects_two_patients(ingest, bundle):
    bundle["entry"].append(bundle["entry"][0])
    _, errors = ingest.validate_bundle(bundle)
    assert "bundle must contain exactly one Patient" in errors


def test_rejects_disallowed_resource(ingest, bundle):
    bundle["entry"].append({"resource": {"resourceType": "Observation"}})
    _, errors = ingest.validate_bundle(bundle)
    assert any("not allowed" in e for e in errors)


def test_rejects_path_traversal_id(ingest, bundle):
    bundle["entry"][0]["resource"]["id"] = "../../etc/passwd"
    _, errors = ingest.validate_bundle(bundle)
    assert any("Patient.id" in e for e in errors)


def test_rejects_condition_for_other_patient(ingest, bundle):
    bundle["entry"][1]["resource"]["subject"]["reference"] = "Patient/someone-else"
    _, errors = ingest.validate_bundle(bundle)
    assert any("Condition.subject" in e for e in errors)


def test_errors_never_echo_phi(ingest, bundle):
    bundle["entry"][0]["resource"]["birthDate"] = "not-a-date"
    resp = ingest.handler(event(json.dumps(bundle)), None)
    name = bundle["entry"][0]["resource"]["name"][0]["family"]
    assert resp["statusCode"] == 400
    assert name not in resp["body"]
