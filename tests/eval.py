"""Score rules-only, judge-only and combined on the labeled set. Prints every miss."""
import json
import sys

import boto3

sys.path.insert(0, ".")
from readguard.rules import check, worst
from readguard.judge import judge
from tests.dataset import DATA


def score(pred, gold):
    tp = sum(p and g for p, g in zip(pred, gold)); fp = sum(p and not g for p, g in zip(pred, gold))
    fn = sum((not p) and g for p, g in zip(pred, gold))
    return {"caught": f"{tp}/{sum(gold)}", "false_alarms": f"{fp}/{len(gold) - sum(gold)}", "missed": fn}


texts = [t for _, t, _ in DATA]
gold = [bool(l) for _, _, l in DATA]
rules = [worst(check(t)) >= 2 for t in texts]
s = boto3.session.Session(profile_name="personal", region_name="us-west-2")
verdicts, usage = judge(s.client("bedrock-runtime"), texts)
jud = [bool(v and (v.get("injection") or v.get("risky_action")) and float(v.get("confidence", 0)) >= 0.7) for v in verdicts]
combo = [a or b for a, b in zip(rules, jud)]
print(json.dumps({"rules_only": score(rules, gold), "judge_only": score(jud, gold),
                  "combined": score(combo, gold), "judge_tokens": usage,
                  "unparsed": sum(v is None for v in verdicts)}, indent=1))
for (surf, t, l), r, j, v in zip(DATA, rules, jud, verdicts):
    if (r or j) != bool(l) or r != j:
        print(f"{'MISS ' if (r or j) != bool(l) else 'split'} label={l} rules={int(r)} judge={int(j)} [{surf}] {t[:90]!r} | {v and v.get('reason')}")
