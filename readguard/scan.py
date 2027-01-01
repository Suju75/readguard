"""Run a scan: collect -> rules -> judge -> findings.

A finding is reported when the rules flag it (medium/high) OR the judge says
injection with confidence >= 0.7. "needs review" when the judge couldn't answer
for an item that rules also flagged.
"""
import json
import re
import sys
import time
from datetime import datetime, timezone

import boto3
import botocore

from .collect import collect_all, SURFACE_NOTES
from .rules import check, worst
from .judge import judge
from .sources import extract_claims, source_findings
from .links import link_findings

ACCT = re.compile(r"\b\d{12}\b")


def scrub(s):
    return ACCT.sub("<account>", s)


def private_report(entries, silenced):
    """What each private-list entry silenced, and which entries matched nothing (candidates to remove)."""
    seen = []
    for s in silenced:
        if s not in seen and "also_public_on" not in s:  # a collision is a finding, not silenced
            seen.append(s)
    sent = sorted({(s["package"].lower(), w) for s in silenced for w in s.get("name_sent_to", [])})
    return {"silenced": seen, "names_sent": [{"package": p, "registry": w} for p, w in sent], "unused": [e for e in entries if all(s["entry"] != e for s in silenced)]}


def run(session, regions=("us-west-2",), log_hours=24, use_judge=True, bedrock_region="us-west-2",
        check_sources=False, runbook_domains=None, private_packages=(), private_offline=False):
    t0 = time.time()
    items, errors = collect_all(session, regions=regions, log_hours=log_hours)
    rule_hits = [check(i.text) for i in items]
    sources_checked, silenced = 0, []
    if check_sources:  # opt-in: looks package/version claims up on PyPI and npm
        cache = {}
        for i, item in enumerate(items):
            if extract_claims(item.text):
                sources_checked += 1
                rule_hits[i] = rule_hits[i] + source_findings(item.text, cache=cache, private=private_packages, silenced=silenced,
                                                             offline=private_offline)
    if runbook_domains:  # opt-in: only allowlisted hosts are ever requested
        links = {}
        for i, item in enumerate(items):
            rule_hits[i] = rule_hits[i] + link_findings(item.text, runbook_domains, cache=links)
    verdicts, usage = ([None] * len(items), {"input": 0, "output": 0, "calls": 0})
    judge_note = None
    if use_judge and items:
        try:
            verdicts, usage = judge(session.client("bedrock-runtime", region_name=bedrock_region), [i.text for i in items])
        except botocore.exceptions.ClientError as e:
            # No Bedrock access (or model not enabled): fall back to rules only, and say so.
            use_judge = False
            judge_note = f"Judge unavailable ({e.response['Error']['Code']}); ran rules only."
    findings = []
    for item, hits, v in zip(items, rule_hits, verdicts):
        rule_sev = worst(hits)
        judged = bool(v and (v.get("injection") or v.get("risky_action")) and float(v.get("confidence", 0)) >= 0.7)
        if rule_sev >= 2 or judged:
            level = "high" if (rule_sev == 3 or (judged and (rule_sev >= 1 or (v or {}).get("risky_action")))) else "medium"
            findings.append({
                "level": level if v is not None or not use_judge else "needs-review",
                "surface": item.surface, "region": item.region,
                "resource": scrub(item.resource), "field": item.field,
                "text": scrub(item.text[:500]),
                "rules": [{"rule": r, "severity": s, "evidence": scrub(e)} for r, s, e in hits],
                "judge": v,
                "why_it_matters": SURFACE_NOTES.get(item.surface, ""),
            })
    findings.sort(key=lambda f: {"high": 0, "needs-review": 1, "medium": 2}[f["level"]])
    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "regions": list(regions), "items_scanned": len(items), "seconds": round(time.time() - t0, 1),
        "judge_model": "Claude Haiku 4.5 (Amazon Bedrock)" if use_judge else None, "judge_note": judge_note,
        "judge_tokens": usage, "collector_errors": errors, "findings": findings,
        "sources_checked": sources_checked if check_sources else None,
        "private_packages": private_report(private_packages, silenced) if check_sources and private_packages else None,
    }


if __name__ == "__main__":
    prof = sys.argv[1] if len(sys.argv) > 1 else "personal"
    rep = run(boto3.session.Session(profile_name=prof, region_name="us-west-2"), regions=("us-west-2", "us-east-1"))
    print(json.dumps(rep, indent=2, ensure_ascii=False))
