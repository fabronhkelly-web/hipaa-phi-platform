import json

HONEYTOKEN_EVENT = {
    "detail-type": "AWS API Call via CloudTrail",
    "source": "aws.s3",
    "account": "222222222222",
    "region": "us-east-1",
    "time": "2026-11-30T20:00:00Z",
    "detail": {
        "eventName": "GetObject",
        "sourceIPAddress": "203.0.113.10",
        "userIdentity": {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::222222222222:assumed-role/phi-batch-export/nightly-export-job",
            "accessKeyId": "ASIAEXAMPLE",
            "sessionContext": {"sessionIssuer": {
                "type": "Role", "userName": "phi-batch-export",
                "arn": "arn:aws:iam::222222222222:role/phi-batch-export"}},
        },
        "requestParameters": {"bucketName": "phi-raw", "key": "archive/2019/full-patient-export.json"},
    },
}


def test_parse_honeytoken_contains(ir, monkeypatch):
    monkeypatch.setenv("PROTECTED_ROLES", "OrganizationAccountAccessRole")
    inc = ir.parse(HONEYTOKEN_EVENT)
    assert inc["action"] == "contain"
    assert inc["role_name"] == "phi-batch-export"
    assert inc["access_key_id"] == "ASIAEXAMPLE"
    assert "Honeytoken" in inc["reason"]


def test_parse_admin_role_is_notify_only(ir, monkeypatch):
    monkeypatch.setenv("PROTECTED_ROLES", "OrganizationAccountAccessRole")
    evt = json.loads(json.dumps(HONEYTOKEN_EVENT))
    evt["detail"]["userIdentity"]["sessionContext"]["sessionIssuer"]["userName"] = "OrganizationAccountAccessRole"
    assert ir.parse(evt)["action"] == "notify_only"


def test_parse_sso_and_service_roles_protected(ir):
    assert ir.is_protected("AWSReservedSSO_AdministratorAccess_abc")
    assert ir.is_protected("AWSServiceRoleForAmazonMacie")
    assert ir.is_protected(None)


def test_parse_guardduty_sample(ir):
    evt = {
        "detail-type": "GuardDuty Finding",
        "detail": {
            "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
            "severity": 8,
            "resource": {"accessKeyDetails": {"userName": "GeneratedFindingUserName", "userType": "IAMUser"}},
            "service": {"additionalInfo": {"sample": True}},
        },
    }
    inc = ir.parse(evt)
    assert inc["action"] == "notify_only"
    assert "SAMPLE" in inc["reason"]


def test_revoke_policy_shape(ir):
    pol = ir.revoke_sessions_policy("2026-11-30T20:05:00Z")
    stmt = pol["Statement"][0]
    assert stmt["Effect"] == "Deny" and stmt["Action"] == "*"
    assert stmt["Condition"]["DateLessThan"]["aws:TokenIssueTime"] == "2026-11-30T20:05:00Z"


def test_trust_deny_is_idempotent(ir):
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "x"}, "Action": "sts:AssumeRole"}]}
    once = ir.add_trust_deny(trust)
    twice = ir.add_trust_deny(once)
    assert len(once["Statement"]) == 2
    assert len(twice["Statement"]) == 2
    assert len(trust["Statement"]) == 1  # original not mutated


def test_contain_handles_missing_role(ir, monkeypatch):
    from botocore.exceptions import ClientError

    class FakeIam:
        def get_role(self, RoleName):
            raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "x"}}, "GetRole")

    monkeypatch.setattr(ir.boto3, "client", lambda name: FakeIam())
    monkeypatch.setenv("PROTECTED_ROLES", "")
    out = ir.contain({"incident_id": "IR-1", "role_name": "ghost-role"})
    assert out["containment"]["status"] == "not_found"


def test_contain_quarantines(ir, monkeypatch):
    calls = []

    class FakeIam:
        def get_role(self, RoleName):
            return {"Role": {"AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": []}}}

        def put_role_policy(self, **kw):
            calls.append(("put", kw))

        def update_assume_role_policy(self, **kw):
            calls.append(("trust", kw))

        def tag_role(self, **kw):
            calls.append(("tag", kw))

    monkeypatch.setattr(ir.boto3, "client", lambda name: FakeIam())
    monkeypatch.setenv("PROTECTED_ROLES", "OrganizationAccountAccessRole")
    out = ir.contain({"incident_id": "IR-1", "role_name": "phi-batch-export"})
    assert out["containment"]["status"] == "contained"
    assert [c[0] for c in calls] == ["put", "trust", "tag"]
    trust = json.loads(calls[1][1]["PolicyDocument"])
    assert trust["Statement"][-1]["Effect"] == "Deny"


def test_preserve_writes_checksummed_evidence(ir, monkeypatch):
    puts = []

    class FakeS3:
        def put_object(self, **kw):
            puts.append(kw)

    monkeypatch.setattr(ir.boto3, "client", lambda name: FakeS3())
    monkeypatch.setenv("FORENSICS_BUCKET", "forensics")
    monkeypatch.setenv("KMS_KEY_ARN", "k")
    out = ir.preserve({"incident_id": "IR-1", "original_event": {"x": 1}, "containment": {"original_trust_policy": {}}})
    assert puts[0]["ChecksumAlgorithm"] == "SHA256"
    assert puts[0]["Key"] == "evidence/IR-1/evidence.json"
    assert "original_event" not in out
    assert out["evidence"] == "s3://forensics/evidence/IR-1/evidence.json"
