"""Run an Athena query as the ANALYST role and print the results.

Usage (one line):
    python scripts/run_athena_query.py --profile phi-workload --query conditions
    python scripts/run_athena_query.py --profile phi-workload --query sample
    python scripts/run_athena_query.py --profile phi-workload --try-raw
"""

import argparse
import sys
import time

from botocore.exceptions import ClientError

from common import assumed_session, session, tf_outputs

QUERIES = {
    "conditions": """
        SELECT p.state, p.age_group, c.display AS condition, COUNT(*) AS patients
        FROM patients p CROSS JOIN UNNEST(p.conditions) AS t(c)
        GROUP BY p.state, p.age_group, c.display
        ORDER BY patients DESC LIMIT 15""",
    "sample": "SELECT deid_id, gender, birth_year, age_group, state, zip3 FROM patients LIMIT 10",
    "count": "SELECT COUNT(*) AS records, COUNT(DISTINCT state) AS states FROM patients",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default="phi-workload")
    parser.add_argument("--query", choices=QUERIES, default="conditions")
    parser.add_argument("--try-raw", action="store_true", help="Prove the analyst cannot read raw PHI")
    args = parser.parse_args()

    out = tf_outputs()
    analyst = assumed_session(session(args.profile), out["analyst_role_arn"], "analyst-demo")

    if args.try_raw:
        try:
            analyst.client("s3").list_objects_v2(Bucket=out["raw_bucket"], MaxKeys=1)
            print("UNEXPECTED: analyst could list the raw PHI bucket!")
        except ClientError as err:
            print(f"As expected, analyst is blocked from raw PHI: {err.response['Error']['Code']}")
        return

    athena = analyst.client("athena")
    qid = athena.start_query_execution(
        QueryString=QUERIES[args.query],
        QueryExecutionContext={"Database": out["glue_database"]},
        WorkGroup=out["athena_workgroup"],
    )["QueryExecutionId"]

    while True:
        state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if state["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        time.sleep(1)

    if state["State"] != "SUCCEEDED":
        sys.exit(f"Query {state['State']}: {state.get('StateChangeReason')}")

    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    table = [[col.get("VarCharValue", "") for col in row["Data"]] for row in rows]
    widths = [max(len(r[i]) for r in table) for i in range(len(table[0]))]
    for n, row in enumerate(table):
        print("  ".join(val.ljust(widths[i]) for i, val in enumerate(row)))
        if n == 0:
            print("  ".join("-" * w for w in widths))


if __name__ == "__main__":
    main()
