"""Generate SYNTHETIC FHIR patient bundles (no real people).

Each bundle holds one Patient with realistic-looking identifiers (name,
SSN-format number, MRN, phone, email, address, birth date) plus 1-3
Conditions. The identifiers are random so Macie has something to find.

Usage (one line):
    python scripts/generate_patients.py --count 25 --out data/patients
"""

import argparse
import datetime
import json
import os
import random
import uuid

FIRST = ["Ava", "Liam", "Mia", "Noah", "Zoe", "Elijah", "Aria", "Lucas", "Maya", "Mateo",
         "Nora", "Ethan", "Ruth", "Omar", "Grace", "Diego", "Hazel", "Malik", "Iris", "Theo"]
LAST = ["Nguyen", "Garcia", "Okafor", "Smith", "Patel", "Johnson", "Kowalski", "Brown",
        "Hernandez", "Kim", "Lopez", "Davis", "Silva", "Martin", "Clark", "Ali"]
STREETS = ["Maple Ave", "Oak St", "Pine Rd", "Cedar Ln", "Elm St", "Aspen Way", "Birch Ct"]
# (city, state, zip) - a few use "restricted" 3-digit ZIP areas on purpose
PLACES = [("Denver", "CO", "80202"), ("Boulder", "CO", "80301"), ("Austin", "TX", "78701"),
          ("Phoenix", "AZ", "85004"), ("Seattle", "WA", "98101"), ("Cheyenne", "WY", "82001"),
          ("Ely", "NV", "89301"), ("Laramie", "WY", "82070"), ("Portland", "OR", "97201")]
CONDITIONS = [("44054006", "Type 2 diabetes mellitus"), ("38341003", "Hypertensive disorder"),
              ("195967001", "Asthma"), ("35489007", "Depressive disorder"),
              ("53741008", "Coronary arteriosclerosis"), ("13645005", "Chronic obstructive lung disease"),
              ("55822004", "Hyperlipidemia"), ("40055000", "Chronic sinusitis")]
MARITAL = [("M", "Married"), ("S", "Never Married"), ("D", "Divorced"), ("W", "Widowed")]


def fake_ssn(rng):
    # Valid FORMAT only (area 100-665, no 000/666/9xx) - randomly generated.
    return f"{rng.randint(100, 665):03d}-{rng.randint(1, 99):02d}-{rng.randint(1, 9999):04d}"


def make_bundle(rng, today):
    pid = str(uuid.UUID(int=rng.getrandbits(128)))
    first, last = rng.choice(FIRST), rng.choice(LAST)
    city, state, postal = rng.choice(PLACES)
    # Ages 2-97 so some records exercise the "90+" Safe Harbor rule.
    birth = today - datetime.timedelta(days=rng.randint(2 * 365, 97 * 365))
    marital_code, marital_text = rng.choice(MARITAL)

    patient = {
        "resourceType": "Patient",
        "id": pid,
        "identifier": [
            {"system": "urn:oid:2.16.840.1.113883.4.1", "type": {"text": "SSN"}, "value": fake_ssn(rng)},
            {"system": "urn:clinic:mrn", "type": {"text": "Medical Record Number"},
             "value": f"MRN-{rng.randint(10000000, 99999999)}"},
        ],
        "name": [{"use": "official", "family": last, "given": [first]}],
        "telecom": [
            {"system": "phone", "value": f"(303) 555-{rng.randint(1000, 9999)}", "use": "home"},
            {"system": "email", "value": f"{first.lower()}.{last.lower()}{rng.randint(1, 99)}@example.com"},
        ],
        "gender": rng.choice(["female", "male"]),
        "birthDate": birth.isoformat(),
        "address": [{
            "line": [f"{rng.randint(100, 9999)} {rng.choice(STREETS)}"],
            "city": city, "state": state, "postalCode": postal, "country": "US",
        }],
        "maritalStatus": {"coding": [{"system": "urn:hl7:marital-status",
                                      "code": marital_code, "display": marital_text}]},
    }

    entries = [{"fullUrl": f"urn:uuid:{pid}", "resource": patient}]
    for code, display in rng.sample(CONDITIONS, rng.randint(1, 3)):
        onset = birth + datetime.timedelta(days=rng.randint(0, max(1, (today - birth).days)))
        cid = str(uuid.UUID(int=rng.getrandbits(128)))
        entries.append({
            "fullUrl": f"urn:uuid:{cid}",
            "resource": {
                "resourceType": "Condition",
                "id": cid,
                "subject": {"reference": f"Patient/{pid}"},
                "code": {"coding": [{"system": "urn:snomed-ct", "code": code, "display": display}],
                         "text": display},
                "onsetDateTime": onset.isoformat(),
            },
        })

    return {"resourceType": "Bundle", "type": "collection", "entry": entries}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--count", type=int, default=25)
    parser.add_argument("--out", default="data/patients")
    parser.add_argument("--seed", type=int, default=None, help="Repeatable output")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    today = datetime.date.today()
    os.makedirs(args.out, exist_ok=True)

    for i in range(args.count):
        bundle = make_bundle(rng, today)
        path = os.path.join(args.out, f"patient-{i + 1:03d}.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(bundle, handle, indent=2)

    print(f"Wrote {args.count} synthetic bundles to {args.out}/")


if __name__ == "__main__":
    main()
