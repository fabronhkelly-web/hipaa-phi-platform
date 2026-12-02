import datetime
import json
import re

TODAY = datetime.date(2026, 11, 30)


def patient(bundle):
    return bundle["entry"][0]["resource"]


def test_no_direct_identifiers_survive(deid, bundle):
    out = json.dumps(deid.deidentify(bundle, TODAY))
    p = patient(bundle)
    forbidden = [
        p["id"],
        p["name"][0]["family"],
        p["name"][0]["given"][0],
        p["identifier"][0]["value"],          # SSN
        p["identifier"][1]["value"],          # MRN
        p["telecom"][0]["value"],             # phone
        p["telecom"][1]["value"],             # email
        p["address"][0]["line"][0],           # street
        p["address"][0]["city"],
        p["address"][0]["postalCode"],        # full ZIP
        p["birthDate"],                       # full date
    ]
    for value in forbidden:
        assert value not in out, f"identifier leaked: {value}"
    assert not re.search(r"\d{3}-\d{2}-\d{4}", out), "SSN-shaped value leaked"
    assert "MRN-" not in out


def test_dates_reduced_to_year(deid, bundle):
    rec = deid.deidentify(bundle, TODAY)
    assert rec["birth_year"] == int(patient(bundle)["birthDate"][:4]) or rec["age_group"] == "90+"
    for cond in rec["conditions"]:
        assert cond["onset_year"] is None or isinstance(cond["onset_year"], int)


def test_over_89_is_grouped_and_year_removed(deid, bundle):
    patient(bundle)["birthDate"] = "1930-01-15"
    rec = deid.deidentify(bundle, TODAY)
    assert rec["age_group"] == "90+"
    assert rec["birth_year"] is None
    assert all(c["onset_year"] is None for c in rec["conditions"])


def test_age_boundary_89_vs_90(deid):
    assert deid.age_group(deid.age_on("1936-12-01", TODAY)) == "65-89"   # 89, birthday tomorrow
    assert deid.age_group(deid.age_on("1936-11-30", TODAY)) == "90+"     # 90 today


def test_zip3_and_restricted_areas(deid):
    assert deid.zip3("80202") == "802"
    assert deid.zip3("82001") == "820"   # Cheyenne, WY - not a restricted area
    assert deid.zip3("89301") == "000"   # Ely, NV - 893 has <= 20,000 people
    assert deid.zip3("8020") is None or deid.zip3("8020") == "802"
    assert deid.zip3(None) is None


def test_restricted_prefix_becomes_000(deid):
    for prefix in ["036", "059", "063", "102", "203", "556", "692", "790", "821",
                   "823", "830", "831", "878", "879", "884", "890", "893"]:
        assert deid.zip3(prefix + "01") == "000"


def test_random_pseudonym_not_derived(deid, bundle):
    a = deid.deidentify(bundle, TODAY)["deid_id"]
    b = deid.deidentify(bundle, TODAY)["deid_id"]
    assert a != b


def test_handler_writes_one_json_line(deid, bundle, monkeypatch):
    import io

    written = {}

    class FakeS3:
        def get_object(self, Bucket, Key):
            assert Key == "fhir/bundle/a b.json"  # URL-decoded
            return {"Body": io.BytesIO(json.dumps(bundle).encode())}

        def put_object(self, **kw):
            written.update(kw)

    monkeypatch.setattr(deid, "_s3", FakeS3())
    monkeypatch.setenv("DEID_BUCKET", "deid")
    monkeypatch.setenv("KMS_KEY_ARN", "k")
    evt = {"Records": [{"s3": {"bucket": {"name": "raw"}, "object": {"key": "fhir/bundle/a+b.json"}}}]}

    assert deid.handler(evt, None) == {"deidentified": 1}
    body = written["Body"].decode()
    assert body.endswith("\n") and body.count("\n") == 1
    assert written["Key"].startswith("patients/")
    assert written["ServerSideEncryption"] == "aws:kms"
