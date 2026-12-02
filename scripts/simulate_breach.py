"""Simulate a stolen-credential PHI breach and measure time to containment.

What it does, as the "attacker" holding a session for phi-batch-export:
  1. Tries to tamper with GuardDuty          -> blocked by the SCP
  2. Lists the raw PHI bucket and downloads a few bundles
  3. Downloads the attractive-looking archive export (the honeytoken)
  4. Keeps reading every 20 seconds until access is cut off
  5. Tries to assume the role again          -> blocked by the trust policy

Nothing is written to disk; downloaded bytes are discarded.

Usage (one line):
    python scripts/simulate_breach.py --profile phi-workload
"""

import argparse
import datetime
import sys
import time

from botocore.exceptions import ClientError

from common import assumed_session, session, tf_outputs


def ts():
    return datetime.datetime.now().strftime("%H:%M:%S")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="phi-workload")
    parser.add_argument("--max-minutes", type=int, default=15)
    args = parser.parse_args()

    out = tf_outputs()
    base = session(args.profile)
    role_arn = out["breach_sim_role_arn"]
    bucket = out["raw_bucket"]

    print(f"[{ts()}] Attacker assumes {role_arn}")
    try:
        attacker = assumed_session(base, role_arn, "nightly-export-job")
    except ClientError as err:
        sys.exit(f"Could not assume the role ({err.response['Error']['Code']}). "
                 "Is it still quarantined? Run scripts/reset_breach_demo.py first.")

    # 1. Guardrail test. UpdateDetector(Enable=True) is harmless if it ever
    #    succeeded, but the SCP denies the action itself, exactly as it would
    #    deny an attacker trying to switch GuardDuty off.
    gd = attacker.client("guardduty")
    try:
        gd.update_detector(DetectorId=out["guardduty_detector_id"], Enable=True)
        print(f"[{ts()}] !!! GuardDuty change was ALLOWED - check the phi-protect-security-services SCP")
    except ClientError as err:
        print(f"[{ts()}] Tried to tamper with GuardDuty -> {err.response['Error']['Code']} (SCP guardrail held)")

    # 2. Recon + exfiltration of real-looking records
    s3 = attacker.client("s3")
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="fhir/bundle/", MaxKeys=5).get("Contents", [])]
    if not keys:
        sys.exit("No bundles in the raw bucket. Run load_patients.py first.")
    for key in keys[:3]:
        s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        print(f"[{ts()}] Exfiltrated s3://{bucket}/{key}")

    # 3. The trap
    s3.get_object(Bucket=bucket, Key=out["honeytoken_key"])["Body"].read()
    trap_time = datetime.datetime.now()
    print(f"[{ts()}] Exfiltrated s3://{bucket}/{out['honeytoken_key']}  <-- HONEYTOKEN TRIPPED")

    # 4. Keep reading until containment
    print(f"[{ts()}] Attacker keeps reading every 20 s (CloudTrail -> EventBridge takes ~2-5 min)...")
    deadline = trap_time + datetime.timedelta(minutes=args.max_minutes)
    contained = False
    while datetime.datetime.now() < deadline:
        time.sleep(20)
        try:
            s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read()
            print(f"[{ts()}]   read OK (not contained yet)")
        except ClientError as err:
            code = err.response["Error"]["Code"]
            elapsed = (datetime.datetime.now() - trap_time).total_seconds()
            print(f"[{ts()}]   read DENIED ({code})")
            print(f"\n*** CONTAINED: attacker cut off {elapsed / 60:.1f} minutes after the honeytoken read ***\n")
            contained = True
            break

    if not contained:
        sys.exit("Not contained within the time limit. Check the Step Functions execution history.")

    # 5. Can the attacker just get a fresh session?
    try:
        assumed_session(base, role_arn, "attacker-retry")
        print(f"[{ts()}] !!! Re-assume succeeded - trust policy deny is missing")
    except ClientError as err:
        print(f"[{ts()}] Attacker tries to assume the role again -> {err.response['Error']['Code']} (door closed)")

    print("\nNext: check your email, the Step Functions console, and the forensics bucket.")


if __name__ == "__main__":
    main()
