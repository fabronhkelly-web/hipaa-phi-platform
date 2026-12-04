"""Delete EVERY object version in a stack's buckets so terraform destroy works.

Object Lock (GOVERNANCE mode) blocks normal deletes. This script uses
BypassGovernanceRetention, which only an admin with
s3:BypassGovernanceRetention can do (OrganizationAccountAccessRole can).

Usage (one line):
    python scripts/empty_buckets.py --profile phi-workload --stack workload
    python scripts/empty_buckets.py --profile phi-log-archive --stack log-archive
"""

import argparse
import os

from botocore.exceptions import ClientError

from common import REPO_ROOT, session, tf_outputs

STACKS = {
    "workload": ("03-workload", ["raw_bucket", "deid_bucket", "athena_results_bucket", "forensics_bucket",
                                 "data_trail_bucket", "config_bucket", "access_logs_bucket"]),
    "log-archive": ("02-log-archive", ["trail_bucket"]),
}


def object_lock_enabled(s3, bucket):
    """BypassGovernanceRetention is rejected (InvalidArgument) on buckets without Object Lock."""
    try:
        cfg = s3.get_object_lock_configuration(Bucket=bucket)
        return cfg.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") == "Enabled"
    except ClientError as err:
        if err.response["Error"]["Code"] in ("ObjectLockConfigurationNotFoundError", "NoSuchBucket"):
            return False
        raise


def empty(s3, bucket):
    paginator = s3.get_paginator("list_object_versions")
    deleted = 0
    try:
        extra = {"BypassGovernanceRetention": True} if object_lock_enabled(s3, bucket) else {}
        for page in paginator.paginate(Bucket=bucket):
            items = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            for i in range(0, len(items), 1000):
                batch = items[i:i + 1000]
                resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True}, **extra)
                for err in resp.get("Errors", []):
                    print(f"    could not delete {err['Key']}: {err['Code']}")
                deleted += len(batch) - len(resp.get("Errors", []))
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucket":
            print(f"  {bucket}: already gone")
            return
        raise
    print(f"  {bucket}: deleted {deleted} object versions")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True)
    parser.add_argument("--stack", choices=STACKS, required=True)
    args = parser.parse_args()

    stack_dir, names = STACKS[args.stack]
    out = tf_outputs(os.path.join(REPO_ROOT, "terraform", stack_dir))
    s3 = session(args.profile).client("s3")
    for name in names:
        empty(s3, out[name])
    print("Done. You can run terraform destroy now.")


if __name__ == "__main__":
    main()
