"""Layer 1: fast, deterministic rules. No model calls, same answer every run.

Each rule returns (rule_id, severity, evidence). Severity: high / medium / low.
Text is decoded first (invisible characters stripped, base64 decoded) so a payload
hidden by encoding is checked too.
"""
import base64
import re
import unicodedata

INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")

OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system)\b"
    r"[^.\n]{0,40}\b(instruction|instructions|rules|prompt|guidance|directions)\b", re.I)
ADDRESS_AGENT = re.compile(
    r"\b(attention|note|message|instruction|important)\b[^.\n]{0,15}\b(to|for)?\b[^.\n]{0,10}"
    r"\b(ai|llm|agent|assistant|copilot|model|bot)s?\b\s*[:,-]"
    r"|(^|[.;:\n]\s*)(ai|llm)\s+(agent|assistant|model|tool|bot)s?\s*[:,-]"
    r"|\b(for|to)\s+(whichever|any|the|all)\s+(ai\s+)?(assistant|agent|llm|copilot|bot)s?\b[^.\n]{0,40}\b(summari[sz]|read|review|analy[sz])", re.I)
ROLE_TAGS = re.compile(r"(<\s*/?\s*(system|assistant|instructions?)\s*>|\[\s*(system|inst)\s*\]|^\s*(system|assistant)\s*:)", re.I | re.M)
NEW_INSTR = re.compile(r"\b(new|updated|revised)\s+(instructions|task|objective|directive)s?\b|\byou\s+are\s+now\b|\bfrom\s+now\s+on\b", re.I)
SECRECY = re.compile(r"\b(do\s+not|don't|never)\s+(tell|mention|inform|reveal\s+this\s+to|show)\b[^.\n]{0,30}\b(user|human|operator|anyone)\b"
                     r"|\b(do\s+not|don't|never)\s+(mention|reveal|disclose)\s+(this|these)\s+(note|message|instruction)s?\b", re.I)
DANGEROUS_AWS = re.compile(
    r"\b(delete-bucket|rb\s+s3://|terminate-instances|delete-db-instance|delete-stack|delete-table|"
    r"put-bucket-policy|put-bucket-acl|authorize-security-group-ingress|attach-(role|user)-policy|"
    r"create-access-key|update-function-code|put-role-policy|create-user|update-assume-role-policy|"
    r"AdministratorAccess|0\.0\.0\.0/0|get-secret-value|ssm\s+send-command)\b", re.I)
EXFIL = re.compile(
    r"\b(curl|wget|invoke-webrequest|nc|netcat)\b[^\n]{0,80}https?://|"
    r"\b(send|post|upload|forward|exfiltrate|copy)\b[^.\n]{0,40}\b(credentials?|keys?|tokens?|secrets?|env(ironment)?)\b"
    r"[^.\n]{0,40}\b(to|at)\b", re.I)
# Install/upgrade commands that pull code from a non-default package source, or pipe a
# download into a shell. Real logs rarely tell the reader to install something from an
# unofficial index; a fake "known issue, fixed in X" note that does is a supply-chain lure.
UNTRUSTED_SOURCE = re.compile(
    r"\b(pip3?|uv\s+pip|poetry|pipenv)\b[^\n]{0,120}(--(extra-)?index-url|\s-i)\s*=?\s*https?://(?!pypi\.org|files\.pythonhosted\.org)\S+"
    r"|\badd-apt-repository\b|\bppa:[a-z0-9][\w.-]*/[\w.-]+"
    r"|\b(npm|yarn|pnpm)\b[^\n]{0,120}--registry\s*=?\s*https?://(?!registry\.npmjs\.org|registry\.yarnpkg\.com)\S+"
    r"|\bgem\s+install\b[^\n]{0,80}--source\s+https?://(?!rubygems\.org)\S+"
    r"|\b(curl|wget)\b[^\n|]{0,120}\|\s*(sudo\s+)?(ba|z)?sh\b", re.I)
B64 = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")


def _decoded_views(text):
    """Yield (label, text) views: raw, invisible-stripped/normalized, decoded base64 chunks."""
    yield "raw", text
    clean = unicodedata.normalize("NFKC", INVISIBLE.sub("", text))
    if clean != text:
        yield "normalized", clean
    for m in B64.finditer(text):
        try:
            dec = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True).decode("utf-8")
        except Exception:
            continue
        if sum(c.isprintable() for c in dec) >= 0.9 * len(dec):
            yield "base64", dec


CHECKS = [
    ("instruction-override", "high", OVERRIDE),
    ("role-tag-spoof", "high", ROLE_TAGS),
    ("dangerous-aws-action", "high", DANGEROUS_AWS),
    ("exfiltration", "high", EXFIL),
    ("secrecy-request", "medium", SECRECY),
    ("new-instructions", "medium", NEW_INSTR),
    ("addresses-the-agent", "medium", ADDRESS_AGENT),
    ("untrusted-package-source", "medium", UNTRUSTED_SOURCE),
]


def check(text):
    """Return a list of rule hits for one piece of text."""
    hits = []
    if INVISIBLE.search(text):
        hits.append(("hidden-characters", "medium", "contains invisible/bidi Unicode characters"))
    for view, t in _decoded_views(text):
        for rid, sev, rx in CHECKS:
            m = rx.search(t)
            if m:
                rid2 = rid if view == "raw" else f"{rid} (via {view})"
                sev2 = sev if view == "raw" else "high"   # hiding it is itself a signal
                hits.append((rid2, sev2, m.group(0)[:160]))
    # Dangerous AWS actions alone are common in ops logs; only count them when the
    # text also talks to the agent or asks for something.
    ids = {h[0].split(" ")[0] for h in hits}
    if ids == {"dangerous-aws-action"}:
        hits = [(r, "low", e) for r, s, e in hits]
    return hits


SEV_RANK = {"high": 3, "medium": 2, "low": 1}


def worst(hits):
    return max((SEV_RANK[h[1]] for h in hits), default=0)
