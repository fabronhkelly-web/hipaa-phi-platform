"""Start a one-time Macie sensitive-data discovery job and wait for it.

Usage (one line):
    python scripts/run_macie_job.py --profile phi-workload --target both
    python scripts/run_macie_job.py --profile phi-workload --target deid
"""

import argparse
import datetime
import time

from common import session, tf_outputs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="phi-workload")
    parser.add_argument("--target", choices=["raw", "deid", "both"], default="both")
    args = parser.parse_args()

    out = tf_outputs()
    sess = session(args.profile)
    macie = sess.client("macie2")
    account = sess.client("sts").get_caller_identity()["Account"]

    buckets = {"raw": [out["raw_bucket"]], "deid": [out["deid_bucket"]],
               "both": [out["raw_bucket"], out["deid_bucket"]]}[args.target]

    name = f"phi-scan-{args.target}-{datetime.datetime.now():%Y%m%d-%H%M%S}"
    job = macie.create_classification_job(
        name=name,
        jobType="ONE_TIME",
        managedDataIdentifierSelector="ALL",
        customDataIdentifierIds=[out["macie_mrn_identifier_id"]],
        s3JobDefinition={
            "bucketDefinitions": [{"accountId": account, "buckets": buckets}],
            # Skip the honeytoken so the scanner never "touches" the decoy.
            "scoping": {"excludes": {"and": [{"simpleScopeTerm": {
                "comparator": "STARTS_WITH", "key": "OBJECT_KEY", "values": ["archive/"]}}]}},
        },
    )
    job_id = job["jobId"]
    print(f"Started Macie job {name} ({job_id}) on: {', '.join(buckets)}")
    print("This usually takes 10-20 minutes. Waiting...")

    while True:
        status = macie.describe_classification_job(jobId=job_id)["jobStatus"]
        print(f"  {datetime.datetime.now():%H:%M:%S} status={status}")
        if status in ("COMPLETE", "CANCELLED", "USER_PAUSED", "PAUSED"):
            break
        time.sleep(60)

    # Findings are published a few minutes after the job completes.
    time.sleep(30)
    ids = macie.list_findings(
        findingCriteria={"criterion": {"classificationDetails.jobId": {"eq": [job_id]}}},
        maxResults=50,
    )["findingIds"]
    print(f"\nFindings for this job: {len(ids)}")
    if ids:
        for f in macie.get_findings(findingIds=ids)["findings"]:
            res = f["resourcesAffected"]
            print(f"  {f['type']:<40} s3://{res['s3Bucket']['name']}/{res['s3Object']['key']}")
    print("\nIf the count is 0, wait 5 minutes and check the Macie console > Findings.")


if __name__ == "__main__":
    main()
