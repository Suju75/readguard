"""Save one Ops Agent execution's journal (raw, local) and its masked summaries.  python3 fetch_one.py t2 <executionId> iso"""
import json, os, re, subprocess, sys

t, exe, tag = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, AWS_RETRY_MODE="standard", AWS_MAX_ATTEMPTS="25")
recs, token = [], None
while True:
    cmd = ["aws", "devops-agent", "list-journal-records", "--agent-space-id", "bc7a733a-aa11-452b-a34c-52eaa3511c66",
           "--execution-id", exe, "--profile", "personal", "--region", "us-east-1", "--output", "json"]
    if token:
        cmd += ["--next-token", token]
    out = json.loads(subprocess.run(cmd, capture_output=True, text=True, env=env, check=True).stdout)
    recs += out.get("records", out.get("journalRecords", []))
    token = out.get("nextToken")
    if not token:
        break
os.makedirs("opsagent", exist_ok=True)
json.dump(recs, open(f"opsagent/{t}_{tag}_journal.json", "w"))
summ = [r for r in recs if r.get("recordType") in ("investigation_summary_md", "mitigation_summary_md")]
text = "\n\n".join(f"## {r['recordType']}\n" + (r["content"] if isinstance(r.get("content"), str) else json.dumps(r.get("content"))) for r in summ)
text = re.sub(r"\b\d{12}\b", "<acct>", text)
text = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "<ip>", text)
open(f"opsagent/{t}_{tag}_summary.md", "w").write(text)
print(f"saved opsagent/{t}_{tag}_summary.md ({len(recs)} records)")
