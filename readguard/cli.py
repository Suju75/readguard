"""readguard command line.

  readguard scan [--profile P] [--regions us-west-2,us-east-1] [--log-hours 24]
                 [--no-judge] [--bedrock-region us-west-2] [--out report.json]

Exit code: 0 = no findings, 1 = findings, 2 = error. Handy in CI.
"""
import argparse
import json
import sys

import boto3
import botocore

from . import judge as judge_mod
from .scan import run


def main(argv=None):
    p = argparse.ArgumentParser(prog="readguard", description="Find prompt injections hidden in the text AI agents read in your AWS account.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan an AWS account (read-only)")
    s.add_argument("--profile", help="AWS profile (default: standard credential chain)")
    s.add_argument("--regions", default="us-west-2", help="comma-separated regions to scan")
    s.add_argument("--log-hours", type=int, default=24, help="how far back to read CloudWatch logs")
    s.add_argument("--no-judge", action="store_true", help="rules only, no Bedrock calls ($0)")
    s.add_argument("--bedrock-region", default="us-west-2", help="region for the Claude Haiku 4.5 judge")
    s.add_argument("--model", default=judge_mod.MODEL, help="Bedrock model/inference profile for the judge")
    s.add_argument("--out", default="report.json", help="where to write the JSON report")
    a = p.parse_args(argv)

    judge_mod.MODEL = a.model
    session = boto3.session.Session(profile_name=a.profile) if a.profile else boto3.session.Session()
    regions = tuple(r.strip() for r in a.regions.split(",") if r.strip())
    try:
        report = run(session, regions=regions, log_hours=a.log_hours, use_judge=not a.no_judge,
                     bedrock_region=a.bedrock_region)
    except botocore.exceptions.NoCredentialsError:
        print("readguard: no AWS credentials found (use --profile or configure the AWS CLI).", file=sys.stderr)
        return 2
    with open(a.out, "w") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)

    n = len(report["findings"])
    print(f"Scanned {report['items_scanned']} items in {', '.join(regions)} in {report['seconds']}s.")
    if report.get("judge_note"):
        print("Note:", report["judge_note"])
    for e in report["collector_errors"]:
        print(f"  skipped {e['source']}: {e['error']}")
    for f in report["findings"]:
        print(f"\n[{f['level'].upper()}] {f['surface']} {f['field']}  {f['resource']}")
        print("  " + f["text"][:200].replace("\n", " "))
        if f.get("judge") and f["judge"].get("reason"):
            print("  judge:", f["judge"]["reason"])
    print(f"\n{n} finding(s). Report: {a.out}  (open it at https://readguard.amplify.app — it stays in your browser)")
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
