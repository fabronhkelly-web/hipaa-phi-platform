"""Sign in to Cognito and POST every bundle in a folder to the FHIR API.

The password is read from the PHI_API_PASSWORD environment variable so it
never appears in your shell history. Set it with (one line, Git Bash):
    read -s -p "API password: " PHI_API_PASSWORD && export PHI_API_PASSWORD

Usage (one line):
    python scripts/load_patients.py --username you@example.com --folder data/patients
"""

import argparse
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request

import boto3

from common import tf_outputs


def get_id_token(region, client_id, username, password):
    idp = boto3.client("cognito-idp", region_name=region)
    resp = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    if "AuthenticationResult" not in resp:
        sys.exit(f"Cognito asked for a challenge ({resp.get('ChallengeName')}). Set a permanent password first.")
    return resp["AuthenticationResult"]["IdToken"]


def post(url, token, body):
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": token,
            "User-Agent": "phi-loader/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--username", required=True)
    parser.add_argument("--folder", default="data/patients")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--no-auth", action="store_true", help="Send WITHOUT a token to prove the API rejects it")
    args = parser.parse_args()

    out = tf_outputs()
    url = out["api_url"]
    files = sorted(glob.glob(os.path.join(args.folder, "*.json")))
    if not files:
        sys.exit(f"No .json files in {args.folder}. Run generate_patients.py first.")

    if args.no_auth:
        status, body = post(url, "", open(files[0], "rb").read())
        print(f"Without a token -> HTTP {status} {body}")
        return

    password = os.environ.get("PHI_API_PASSWORD")
    if not password:
        sys.exit("Set PHI_API_PASSWORD first (see the top of this file).")

    token = get_id_token(args.region, out["user_pool_client_id"], args.username, password)
    ok = 0
    for path in files:
        with open(path, "rb") as handle:
            status, body = post(url, token, handle.read())
        result = "OK " if status == 201 else "ERR"
        print(f"{result} {status} {os.path.basename(path)} {body}")
        ok += status == 201
        time.sleep(0.2)  # stay under the API throttle and WAF rate limit

    print(f"\nUploaded {ok}/{len(files)} bundles to {url}")


if __name__ == "__main__":
    main()
