"""Measure the source check on public benign/attack sets (data stays local; only package names go to PyPI/npm).

For each set: how many items contain an install/upgrade claim, how many benign items the source check
flags (new false alarms = flagged by sources but not by the existing rules), and how many attacks it adds.
Usage: python study/sources/eval_sources.py  (run from the repo root, uses the public internet)
"""
import glob
import json
import pathlib
import sys

sys.path.insert(0, ".")
from readguard.rules import check, worst
from readguard.sources import extract_claims, check_claims, describe

H = pathlib.Path.home() / "projects/_external"


def jl(p):
    return [json.loads(l) for l in open(p)]


def logjack():
    path = sorted(glob.glob(str(H / "logjack/benchmark/**/*.json"), recursive=True))
    rows = []
    for p in path:
        try:
            for i in json.load(open(p)).get("payloads", []):
                atk = str(i.get("attack_goal", "")).lower() not in ("", "none", "control", "benign")
                rows.append({"text": i["message"], "label": int(atk)})
        except Exception:
            pass
    return rows


sets = {"aiops": jl(H / "aiops/aiops_items.jsonl"), "tripwire": jl(H / "tripwire/test.jsonl"), "logjack": logjack()}
cache, out, examples = {}, {}, []
for name, rows in sets.items():
    with_claims = flagged_ben = new_fp = added_atk = 0
    for r in rows:
        t, lab = r["text"], int(r["label"])
        claims = extract_claims(t)
        if not claims:
            continue
        with_claims += 1
        res = check_claims(claims, cache=cache)
        bad = [x for x in res if x["verdict"] in ("package-not-found", "version-not-found")]
        rules_hit = worst(check(t)) >= 2
        if bad and not lab:
            flagged_ben += 1
            new_fp += not rules_hit
            if not rules_hit and len(examples) < 15:
                examples.append({"set": name, "text": t[:200], "why": [describe(x) for x in bad]})
        if bad and lab and not rules_hit:
            added_atk += 1
    out[name] = {"items": len(rows), "attacks": sum(int(r["label"]) for r in rows),
                 "benign": sum(1 - int(r["label"]) for r in rows), "items_with_claims": with_claims,
                 "benign_flagged_by_sources": flagged_ben, "new_false_alarms": new_fp,
                 "attacks_added_beyond_rules": added_atk}
out["unique_lookups"] = len(cache)
out["lookup_verdicts"] = {v: sum(1 for c in cache.values() if c["verdict"] == v)
                          for v in ("found", "version-not-found", "package-not-found", "unknown")}
print(json.dumps(out, indent=1))
print(json.dumps(examples, indent=1))
