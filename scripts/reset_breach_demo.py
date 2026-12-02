"""Undo the IR quarantine on phi-batch-export so you can run the demo again.

Usage (one line):
    python scripts/reset_breach_demo.py --profile phi-workload
"""

import argparse
import json

from botocore.exceptions import ClientError

from common import session, tf_outputs

POLICY_NAME = "IR-Quarantine-RevokeSessions"
DENY_SID = "IRQuarantineDenyAssumeRole"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="phi-workload")
    args = parser.parse_args()

    out = tf_outputs()
    role_name = out["breach_sim_role_arn"].split("/")[-1]
    iam = session(args.profile).client("iam")

    try:
        iam.delete_role_policy(RoleName=role_name, PolicyName=POLICY_NAME)
        print(f"Removed inline policy {POLICY_NAME}")
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchEntity":
            raise
        print("No quarantine policy found (already clean)")

    trust = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
    statements = trust["Statement"] if isinstance(trust["Statement"], list) else [trust["Statement"]]
    kept = [s for s in statements if s.get("Sid") != DENY_SID]
    if len(kept) != len(statements):
        trust["Statement"] = kept
        iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=json.dumps(trust))
        print("Removed the deny statement from the trust policy")

    iam.untag_role(RoleName=role_name, TagKeys=["ir-status", "ir-incident"])
    print(f"{role_name} is reset. Wait ~30 seconds for IAM to catch up before re-running the demo.")


if __name__ == "__main__":
    main()
