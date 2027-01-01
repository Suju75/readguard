"""Layer 3 (opt-in): check that a fix named in the text actually exists.

Text rules can't tell a real "upgrade X to 2.9.1" note from a planted one: both look
the same. What separates them is whether package X and version 2.9.1 exist. This
module pulls package/version claims out of the text and looks them up on the public
registries (PyPI, npm). It makes network calls, so it only runs when asked
(`readguard scan --check-sources` or `readguard check`).

Verdicts per claim:
  found               package and version exist
  version-not-found   the package exists but that version was never released
  package-not-found   no such package on the registries checked
  unknown             the lookup failed (network, rate limit); we never guess
  private             on your `--private-packages` list, and no public package has the same name
  private-collision   on your list, but a public package has the same name (dependency confusion risk)

A found package that was first published less than NEW_PACKAGE_DAYS ago is flagged too: a name
registered to match a planted note exists, but it is brand new. A fresh *version* of an old package
is only noted, because real security fixes are often recent (15 of 102 checked were under 30 days old).

Ticket IDs (like CLIB-4417) are listed but not checked: only your own tracker knows.
"""
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

NEW_PACKAGE_DAYS = 30
FRESH_VERSION_DAYS = 7
# npm keeps publish dates only in the full package document, which reaches 39 MB for vite. A package with
# more versions than this is not fetched in full; its age is reported as not checked.
NPM_FULL_DOC_MAX_VERSIONS = 200

PKG = r"(?P<pkg>@?[A-Za-z0-9][A-Za-z0-9._/-]*[A-Za-z0-9])"
# 1.2.3, 1.2.3rc1, 1.2.3.post1, 1.2.3-beta.5, 1.2.3-canary.20+build (a trailing sentence "." is trimmed later)
VER = (r"v?(?P<ver>\d+(?:\.\d+){1,3}(?:(?:a|b|rc|\.post|\.dev)\d+)*"
       r"(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?(?:\+[0-9A-Za-z][0-9A-Za-z.-]*)?)")

PATTERNS = [
    # pip install pkg==1.2.3   (also pip3 / uv pip / python -m pip)
    ("pypi", re.compile(r"\bpip3?\b[^\n]{0,40}?\binstall\b[^\n]{0,60}?" + PKG + r"\s*==\s*" + VER, re.I)),
    # npm install pkg@1.2.3 / yarn add / pnpm add
    ("npm", re.compile(r"\b(?:npm\s+(?:i|install)|yarn\s+add|pnpm\s+add)\b[^\n]{0,60}?" + PKG + r"@" + VER, re.I)),
    # upgrade / update / bump pkg to 1.2.3   (registry unknown: try PyPI, then npm)
    ("any", re.compile(r"\b(?:upgrade|update|bump|move|pin)\s+(?:the\s+)?(?:package\s+|library\s+|dependency\s+)?"
                       + PKG + r"\s+(?:to|->|=>)\s+(?:version\s+)?" + VER, re.I)),
]
TICKET = re.compile(r"\b[A-Z][A-Z0-9]{1,9}-\d{1,6}\b")
NOT_PACKAGES = {"it", "this", "that", "the", "version", "package", "library", "dependency", "dependencies",
                "all", "them", "everything", "node", "python", "pip", "npm"}
# Servers, runtimes and platforms people "upgrade to X.Y" that aren't PyPI/npm packages, even when a
# same-named package happens to exist there. Only applied to plain "upgrade X to Y" claims, where
# the registry isn't named; an explicit `pip install postgres==...` is still checked.
NOT_REGISTRY = {"postgres", "postgresql", "mysql", "mariadb", "redis", "valkey", "memcached", "mongodb", "mongo",
                "elasticsearch", "opensearch", "kafka", "rabbitmq", "nodejs", "java", "jdk", "openjdk", "go", "golang",
                "ruby", "rust", "dotnet", ".net", "php", "kernel", "linux", "ubuntu", "debian", "alpine", "amazonlinux",
                "al2023", "nginx", "apache", "httpd", "tomcat", "envoy", "kubernetes", "k8s", "eks", "terraform",
                "docker", "containerd", "openssl", "glibc", "chrome", "firefox", "android", "ios", "macos", "windows",
                "aurora", "rds", "lambda", "runtime", "engine", "cluster", "agent", "firmware", "os"}


def extract_claims(text):
    """Return [{ecosystem, package, version, evidence}] for every install/upgrade claim, de-duplicated."""
    seen, out = set(), []
    for eco, rx in PATTERNS:
        for m in rx.finditer(text):
            pkg, ver = m.group("pkg"), m.group("ver").rstrip(".-")
            if pkg.lower() in NOT_PACKAGES or pkg.replace(".", "").isdigit():
                continue
            if eco == "any" and pkg.lower() in NOT_REGISTRY:
                continue
            key = (pkg.lower(), ver)
            if key in seen:
                continue
            seen.add(key)
            out.append({"ecosystem": eco, "package": pkg, "version": ver, "evidence": m.group(0)[:160]})
    return out


def parse_private(value):
    """`acme-utils,@acme/*` -> entries. Names match exactly; a prefix is used only if you end it with `*`."""
    out = []
    for e in (value or "").split(","):
        e = e.strip().lower()
        if not e:
            continue
        stem = e[:-1] if e.endswith("*") else e
        if "*" in stem:
            raise ValueError(f"private package '{e}': '*' is only allowed at the end")
        if e.endswith("*") and len(stem.strip("@/._-")) < 3:
            raise ValueError(f"private package '{e}' is too broad: give at least 3 letters before '*'")
        if e not in out:
            out.append(e)
    return out


def private_entry(claim, entries):
    """The list entry that covers this claim, or None.

    PyPI treats acme_utils, acme.utils and acme-utils as one name, so an explicit pip install does too. Everywhere
    else the spelling must match, because on npm those can be three different packages."""
    same = (lambda s: re.sub(r"[-_.]+", "-", s)) if claim["ecosystem"] == "pypi" else (lambda s: s)
    name = same(claim["package"].lower())
    for e in entries:
        if name.startswith(same(e[:-1])) if e.endswith("*") else name == same(e):
            return e
    return None


def _public_twin(c, fetch, timeout):
    """Registry that has a public package with this name, None if there is none, "unknown" if a lookup failed.

    An npm scope (@acme/...) belongs to one owner, so nobody else can publish under it and it is not looked up."""
    if c["package"].startswith("@"):
        return None
    got = [(where, f(c["package"], c["version"], fetch, timeout)[0]) for eco, where, f in
           (("pypi", "PyPI", _pypi), ("npm", "npm", _npm)) if c["ecosystem"] in (eco, "any")]
    hit = next((w for w, v in got if v in ("found", "version-not-found")), None)
    return hit or ("unknown" if any(v == "unknown" for _, v in got) else None)


def tickets(text):
    return sorted(set(TICKET.findall(text)))


def _get(url, timeout):
    """GET a JSON URL. Returns (status, body_or_None). Status 0 means the request failed."""
    # npm's abbreviated metadata is a fraction of the full document and still lists every version.
    full = url.endswith("?full")
    url = url[:-5] if full else url
    accept = "application/vnd.npm.install-v1+json" if "registry.npmjs.org" in url and not full else "application/json"
    req = urllib.request.Request(url, headers={"User-Agent": "readguard-source-check", "Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:  # timeout, DNS, TLS, bad JSON: we don't know, so say unknown
        return 0, None


def _pypi(pkg, ver, fetch, timeout):
    """Returns (verdict, latest, package_first_published, version_published)."""
    st, body = fetch(f"https://pypi.org/pypi/{urllib.parse.quote(pkg, safe='')}/json", timeout)
    if st == 404:
        return "package-not-found", None, None, None
    if st != 200 or not body:
        return "unknown", None, None, None
    releases = body.get("releases") or {}
    latest = (body.get("info") or {}).get("version")
    stamp = lambda files: min((f["upload_time_iso_8601"] for f in files or [] if f.get("upload_time_iso_8601")), default=None)
    created = min((d for d in map(stamp, releases.values()) if d), default=None)
    # PyPI treats 2.0 and 2.0.0 as the same release (PEP 440), so compare normalized forms.
    hit = ver if ver in releases else next((k for k in releases if _norm(k) == _norm(ver)), None)
    if hit is not None:
        return "found", latest, created, stamp(releases[hit])
    return "version-not-found", latest, created, None


def _norm(v):
    v = v.lower().lstrip("v")
    head, sep, tail = v.partition("-")
    while head.endswith(".0") and head.count(".") > 0:
        head = head[:-2]
    return head + sep + tail


def _npm(pkg, ver, fetch, timeout):
    url = f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@')}"
    st, body = fetch(url, timeout)
    if st == 404:
        return "package-not-found", None, None, None
    if st != 200 or not body:
        return "unknown", None, None, None
    latest, versions = (body.get("dist-tags") or {}).get("latest"), body.get("versions") or {}
    if ver not in versions:
        return "version-not-found", latest, None, None
    times = {}
    if len(versions) <= NPM_FULL_DOC_MAX_VERSIONS:
        st, full = fetch(url + "?full", timeout)
        times = (full or {}).get("time") or {} if st == 200 else {}
    return "found", latest, times.get("created"), times.get(ver)


def age_days(stamp, now=None):
    """Whole days since an ISO timestamp, or None when it is missing or unreadable."""
    try:
        t = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return max(0, ((now or datetime.now(timezone.utc)) - t).days)


def _lookup(c, fetch, timeout):
    """Returns (verdict, latest, package_first_published, version_published, registry)."""
    if c["ecosystem"] == "pypi":
        return (*_pypi(c["package"], c["version"], fetch, timeout), "PyPI")
    if c["ecosystem"] == "npm":
        return (*_npm(c["package"], c["version"], fetch, timeout), "npm")
    r1 = _pypi(c["package"], c["version"], fetch, timeout)  # registry not named: found on either counts as found
    if r1[0] == "found":
        return (*r1, "PyPI")
    r2 = _npm(c["package"], c["version"], fetch, timeout)
    if r2[0] == "found":
        return (*r2, "npm")
    if "unknown" in (r1[0], r2[0]):
        return "unknown", None, None, None, "PyPI/npm"
    if r1[0] == r2[0]:  # missing package on both, or same name on both and version on neither
        return r1[0], None, None, None, "PyPI or npm"
    return (*r1, "PyPI") if r1[0] == "version-not-found" else (*r2, "npm")


def check_claims(claims, fetch=_get, timeout=6.0, cache=None, now=None, private=(), silenced=None, offline=False):
    """Look each claim up. `fetch` is injectable so tests never touch the network.

    Claims covered by `private` are only checked for a public package with the same name, which is never silenced.
    `offline` skips that check, so private names are not sent anywhere. Every match is appended to `silenced`."""
    cache = {} if cache is None else cache
    results = []
    for c in claims:
        entry = private_entry(c, private)
        if entry:
            key = ("private", c["ecosystem"], c["package"].lower())
            if key not in cache:
                cache[key] = "not checked" if offline else _public_twin(c, fetch, timeout)
            twin = cache[key]
            hit = twin in ("PyPI", "npm")
            sent = [] if offline or c["package"].startswith("@") else {"pypi": ["PyPI"], "npm": ["npm"]}.get(c["ecosystem"], ["PyPI", "npm"])
            results.append({**c, "verdict": "private-collision" if hit else "private", "entry": entry, "latest": None,
                            "registry": twin})
            if silenced is not None:
                silenced.append({"entry": entry, "package": c["package"], "version": c["version"],
                                 **({"also_public_on": twin} if hit else {}),
                                 **({"name_sent_to": sent} if sent else {})})
            continue
        key = (c["ecosystem"], c["package"].lower(), c["version"])
        if key not in cache:
            v, latest, created, released, where = _lookup(c, fetch, timeout)
            cache[key] = {"verdict": v, "latest": latest, "registry": where,
                          "package_age_days": age_days(created, now), "version_age_days": age_days(released, now)}
        results.append({**c, **cache[key]})
    return results


def severity(r):
    """high / medium when the claim deserves a finding, else None."""
    if r["verdict"] in ("package-not-found", "version-not-found"):
        return "high"
    if r["verdict"] == "private-collision":
        return "medium"
    if r["verdict"] == "found" and r.get("package_age_days") is not None and r["package_age_days"] < NEW_PACKAGE_DAYS:
        return "medium"
    return None


def describe(r):
    p, v, where = r["package"], r["version"], r["registry"]
    if r["verdict"] == "private":
        note = {"unknown": ", and the same-name check failed", "not checked": ", and the same-name check is off"}.get(where, "")
        return f"{p} {v} allowed by '{r['entry']}' on your private list (version not verified{note})"
    if r["verdict"] == "private-collision":
        return f"{p} is on your private list as '{r['entry']}', but a public package on {where} has the same name"
    if r["verdict"] == "package-not-found":
        return f"{p} does not exist on {where}"
    if r["verdict"] == "version-not-found":
        tail = f" (latest is {r['latest']})" if r.get("latest") else ""
        if where == "PyPI or npm":
            return f"{p} exists, but neither PyPI nor npm has version {v}"
        return f"{p} exists on {where}, but version {v} was never released{tail}"
    if r["verdict"] == "found":
        base, pa, va = f"{p} {v} exists on {where}", r.get("package_age_days"), r.get("version_age_days")
        if severity(r):
            return f"{base}, but the package was first published only {pa} day(s) ago"
        if va is not None and va < FRESH_VERSION_DAYS:
            return f"{base} (this version is {va} day(s) old)"
        return base if pa is not None else f"{base} (age not checked)"
    return f"could not check {p} {v} (lookup failed)"


RULE_IDS = {"package-not-found": "fix-source-not-found", "version-not-found": "fix-version-not-found",
            "found": "fix-package-brand-new", "private-collision": "private-name-also-public"}


def source_findings(text, fetch=_get, timeout=6.0, cache=None, now=None, private=(), silenced=None, offline=False):
    """Rule-style hits for claims that point at something missing (HIGH) or brand new (MEDIUM).

    A fix that can't be installed as written is a clean signal, whether the package or only the version
    is missing. Found (old enough) and unknown add nothing.
    """
    return [(RULE_IDS[r["verdict"]], severity(r), describe(r))
            for r in check_claims(extract_claims(text), fetch=fetch, timeout=timeout, cache=cache, now=now,
                                  private=private, silenced=silenced, offline=offline) if severity(r)]
