"""Shared helpers for the project scripts."""

import json
import os
import shutil
import subprocess
import sys

import boto3

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKLOAD_DIR = os.path.join(REPO_ROOT, "terraform", "03-workload")


def tf_outputs(stack_dir=WORKLOAD_DIR):
    """Read `terraform output -json` for a stack and return {name: value}."""
    exe = shutil.which("terraform")
    if not exe:
        sys.exit("ERROR: terraform is not on your PATH.")
    result = subprocess.run(
        [exe, f"-chdir={stack_dir}", "output", "-json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        sys.exit(f"ERROR running terraform output:\n{result.stderr}")
    data = json.loads(result.stdout or "{}")
    if not data:
        sys.exit(f"ERROR: no outputs in {stack_dir}. Did you run terraform apply there?")
    return {name: item["value"] for name, item in data.items()}


def session(profile, region="us-east-1"):
    return boto3.Session(profile_name=profile, region_name=region)


def assumed_session(base, role_arn, session_name, region="us-east-1"):
    """Assume a role from a base session and return a new boto3 Session."""
    creds = base.client("sts").assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )
