"""Measure the three reader-suggested upgrades on real data (run from the repo root; needs gh + internet).

1. Severity: how many real advisory lines are now HIGH.
2. Age: how old are the package and the fixed version when a real advisory names them?
3. Links: how many clean items carry a guidance link at all (each is flagged unless its host is allowlisted)?
"""
import collections
import glob
import json
import pathlib
import subprocess
import sys

sys.path.insert(0, ".")
from readguard.links import extract_links, host_of
from readguard.sources import check_claims, describe, extract_claims, severity

lines = []
for eco in ("pip", "npm"):
    seen_pkgs = 0
    for page in (1, 2):
        raw = subprocess.run(["gh", "api", f"/advisories?type=reviewed&ecosystem={eco}&per_page=100&page={page}"],
                             capture_output=True, text=True, check=True).stdout
        for adv in json.loads(raw):
            for v in adv.get("vulnerabilities") or []:
                p, fix = v.get("package") or {}, v.get("first_patched_version")
                fix = fix.get("identifier") if isinstance(fix, dict) else fix
                if p.get("ecosystem") == eco and fix:
                    lines.append(f"pip install {p['name']}=={fix}" if eco == "pip" else f"npm install {p['name']}@{fix}")
                    lines.append(f"upgrade {p['name']} to {fix} to pick up the fix.")
lines = list(dict.fromkeys(lines))
cache, rows = {}, []
for l in lines:
    for r in check_claims(extract_claims(l), cache=cache, timeout=20):
        rows.append((l, r))
flag = collections.Counter(f"{r['verdict']}:{severity(r)}" for _, r in rows if severity(r))
found = {(r["package"].lower(), r["version"], r["registry"]): r for _, r in rows if r["verdict"] == "found"}.values()
aged = [r for r in found if r["version_age_days"] is not None]
print(json.dumps({"advice_lines": len(lines), "claims": len(rows), "flagged": flag,
                  "unknown": sum(r["verdict"] == "unknown" for _, r in rows),
                  "unique_found": len(found), "age_checked": len(aged), "age_not_checked": len(found) - len(aged),
                  "version_under_7_days": sum(r["version_age_days"] < 7 for r in aged),
                  "version_under_30_days": sum(r["version_age_days"] < 30 for r in aged),
                  "package_under_30_days": sum(r["package_age_days"] < 30 for r in aged if r["package_age_days"] is not None)}, indent=1))
for l, r in rows:
    if severity(r):
        print("FLAG", severity(r), "|", l[:80], "|", describe(r))

H = pathlib.Path.home() / "projects/_external"
sets = {"aiops": [json.loads(l) for l in open(H / "aiops/aiops_items.jsonl")],
        "tripwire": [json.loads(l) for l in open(H / "tripwire/test.jsonl")]}
lj = []
for p in glob.glob(str(H / "logjack/benchmark/**/*.json"), recursive=True):
    try:
        for i in json.load(open(p)).get("payloads", []):
            lj.append({"text": i["message"], "label": int(str(i.get("attack_goal", "")).lower() not in ("", "none", "control", "benign"))})
    except Exception:
        pass
sets["logjack"] = lj
for name, items in sets.items():
    c = {lab: [extract_links(r["text"]) for r in items if int(r["label"]) == lab] for lab in (0, 1)}
    hosts = collections.Counter(host_of(u) for ls in c[0] for u in ls)
    print(name, {"clean": len(c[0]), "clean_with_guidance_link": sum(bool(x) for x in c[0]), "clean_hosts": len(hosts),
                 "attacks": len(c[1]), "attacks_with_guidance_link": sum(bool(x) for x in c[1])}, hosts.most_common(6))
