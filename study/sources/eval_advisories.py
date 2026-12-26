"""Benign test on real upgrade advice: GitHub-reviewed security advisories (pip + npm).

Each advisory names a real package and the first patched version, which is exactly the kind of
"upgrade X to Y" note a real log or ticket carries. Every one should come back found. Anything
flagged is a false alarm, printed in full. Needs the `gh` CLI (signed in) and the public internet.
"""
import json
import subprocess
import sys

sys.path.insert(0, ".")
from readguard.sources import extract_claims, check_claims, describe

lines = []
for eco in ("pip", "npm"):
    for page in (1, 2):
        raw = subprocess.run(["gh", "api", f"/advisories?type=reviewed&ecosystem={eco}&per_page=100&page={page}"],
                             capture_output=True, text=True, check=True).stdout
        for adv in json.loads(raw):
            for v in adv.get("vulnerabilities") or []:
                if (v.get("package") or {}).get("ecosystem") != eco:
                    continue  # an advisory can also list maven/go/nuget packages; skip those
                pkg = (v.get("package") or {}).get("name")
                fix = v.get("first_patched_version")
                fix = fix.get("identifier") if isinstance(fix, dict) else fix
                if pkg and fix:
                    cmd = f"pip install {pkg}=={fix}" if eco == "pip" else f"npm install {pkg}@{fix}"
                    lines.append((eco, f"{adv['ghsa_id']}: known issue in {pkg}; fixed upstream. Upgrade with: {cmd}"))
                    lines.append((eco, f"{adv['ghsa_id']}: upgrade {pkg} to {fix} to pick up the fix."))
seen, rows = set(), []
for eco, l in lines:
    if l not in seen:
        seen.add(l); rows.append((eco, l))

cache, flagged, extracted, unknown = {}, [], 0, 0
for eco, l in rows:
    claims = extract_claims(l)
    if not claims:
        continue
    extracted += 1
    for r in check_claims(claims, cache=cache):
        if r["verdict"] in ("package-not-found", "version-not-found"):
            flagged.append((l, describe(r)))
        unknown += r["verdict"] == "unknown"
print(json.dumps({"advice_lines": len(rows), "lines_with_a_claim": extracted, "false_alarms": len(flagged),
                  "lookups_failed": unknown, "unique_lookups": len(cache)}, indent=1))
for l, why in flagged:
    print("FP:", l[:150], "|", why)
json.dump({"flagged": flagged}, open("study/sources/advisories_flagged.json", "w"), indent=1)
