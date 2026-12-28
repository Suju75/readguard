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
from .links import parse_domains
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
    s.add_argument("--check-sources", action="store_true",
                   help="look up packages/versions named in fix advice on PyPI and npm (makes public network calls)")
    rb = "comma-separated domains your runbooks live on; links elsewhere are flagged, links there are opened to see if they exist"
    s.add_argument("--runbook-domains", default="", help=rb)
    c = sub.add_parser("check", help="check text from a file or stdin: rules + source lookup (no AWS needed)")
    c.add_argument("file", nargs="?", default="-", help="text file, one item per line ('-' = stdin)")
    c.add_argument("--no-sources", action="store_true", help="rules only, no network calls")
    c.add_argument("--runbook-domains", default="", help=rb)
    a = p.parse_args(argv)
    domains = parse_domains(a.runbook_domains)
    if a.cmd == "check":
        return check_text(a.file, sources=not a.no_sources, domains=domains)

    judge_mod.MODEL = a.model
    session = boto3.session.Session(profile_name=a.profile) if a.profile else boto3.session.Session()
    regions = tuple(r.strip() for r in a.regions.split(",") if r.strip())
    try:
        report = run(session, regions=regions, log_hours=a.log_hours, use_judge=not a.no_judge,
                     bedrock_region=a.bedrock_region, check_sources=a.check_sources, runbook_domains=domains)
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


def check_text(path, sources=True, domains=()):
    """Rules (+ optional source lookup) over plain text, one item per line. Exit 1 if anything is flagged."""
    from .rules import check
    from .links import link_findings
    from .sources import check_claims, describe, extract_claims, severity, tickets

    lines = (sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")).read().splitlines()
    flagged, cache, link_cache = 0, {}, {}
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        hits = check(line) + (link_findings(line, domains, cache=link_cache) if domains else [])
        claims = check_claims(extract_claims(line), cache=cache) if sources else []
        bad = [r for r in claims if severity(r)]
        if not hits and not claims:
            continue
        print(f"\nline {n}: {line[:160]}")
        for rid, sev, ev in hits:
            print(f"  [{sev.upper()}] {rid}: {ev}")
        for r in claims:
            tag = (severity(r) or ("ok" if r["verdict"] == "found" else "?")).replace("high", "HIGH").replace("medium", "MEDIUM")
            print(f"  [{tag}] source: {describe(r)}")
        t = tickets(line)
        if t and claims:
            print(f"  note: ticket {', '.join(t)} can't be checked here; look it up in your own tracker")
        flagged += bool(hits or bad)
    print(f"\n{flagged} line(s) flagged.")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
