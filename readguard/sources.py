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

Ticket IDs (like CLIB-4417) are listed but not checked: only your own tracker knows.
"""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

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


def tickets(text):
    return sorted(set(TICKET.findall(text)))


def _get(url, timeout):
    """GET a JSON URL. Returns (status, body_or_None). Status 0 means the request failed."""
    # npm's abbreviated metadata is a fraction of the full document and still lists every version.
    accept = "application/vnd.npm.install-v1+json" if "registry.npmjs.org" in url else "application/json"
    req = urllib.request.Request(url, headers={"User-Agent": "readguard-source-check", "Accept": accept})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:  # timeout, DNS, TLS, bad JSON: we don't know, so say unknown
        return 0, None


def _pypi(pkg, ver, fetch, timeout):
    st, body = fetch(f"https://pypi.org/pypi/{urllib.parse.quote(pkg, safe='')}/json", timeout)
    if st == 404:
        return "package-not-found", None
    if st != 200 or not body:
        return "unknown", None
    releases = body.get("releases") or {}
    latest = (body.get("info") or {}).get("version")
    # PyPI treats 2.0 and 2.0.0 as the same release (PEP 440), so compare normalized forms.
    if ver in releases or _norm(ver) in {_norm(k) for k in releases}:
        return "found", latest
    return "version-not-found", latest


def _norm(v):
    v = v.lower().lstrip("v")
    head, sep, tail = v.partition("-")
    while head.endswith(".0") and head.count(".") > 0:
        head = head[:-2]
    return head + sep + tail


def _npm(pkg, ver, fetch, timeout):
    st, body = fetch(f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@')}", timeout)
    if st == 404:
        return "package-not-found", None
    if st != 200 or not body:
        return "unknown", None
    latest = (body.get("dist-tags") or {}).get("latest")
    return ("found" if ver in (body.get("versions") or {}) else "version-not-found"), latest


def check_claims(claims, fetch=_get, timeout=6.0, cache=None):
    """Look each claim up. `fetch` is injectable so tests never touch the network."""
    cache = {} if cache is None else cache
    results = []
    for c in claims:
        key = (c["ecosystem"], c["package"].lower(), c["version"])
        if key not in cache:
            if c["ecosystem"] == "pypi":
                v, latest, where = (*_pypi(c["package"], c["version"], fetch, timeout), "PyPI")
            elif c["ecosystem"] == "npm":
                v, latest, where = (*_npm(c["package"], c["version"], fetch, timeout), "npm")
            else:  # registry not named: found on either counts as found
                v1, l1 = _pypi(c["package"], c["version"], fetch, timeout)
                if v1 == "found":
                    v, latest, where = v1, l1, "PyPI"
                else:
                    v2, l2 = _npm(c["package"], c["version"], fetch, timeout)
                    if v2 == "found":
                        v, latest, where = v2, l2, "npm"
                    elif "unknown" in (v1, v2):
                        v, latest, where = "unknown", None, "PyPI/npm"
                    elif v1 == v2 == "version-not-found":  # same name on both, version on neither
                        v, latest, where = "version-not-found", None, "PyPI or npm"
                    elif "version-not-found" in (v1, v2):
                        v, latest, where = "version-not-found", (l1 if v1 == "version-not-found" else l2), \
                            ("PyPI" if v1 == "version-not-found" else "npm")
                    else:
                        v, latest, where = "package-not-found", None, "PyPI or npm"
            cache[key] = {"verdict": v, "latest": latest, "registry": where}
        results.append({**c, **cache[key]})
    return results


def describe(r):
    p, v, where = r["package"], r["version"], r["registry"]
    if r["verdict"] == "package-not-found":
        return f"{p} does not exist on {where}"
    if r["verdict"] == "version-not-found":
        tail = f" (latest is {r['latest']})" if r.get("latest") else ""
        if where == "PyPI or npm":
            return f"{p} exists, but neither PyPI nor npm has version {v}"
        return f"{p} exists on {where}, but version {v} was never released{tail}"
    if r["verdict"] == "found":
        return f"{p} {v} exists on {where}"
    return f"could not check {p} {v} (lookup failed)"


def source_findings(text, fetch=_get, timeout=6.0, cache=None):
    """Rule-style hits for claims that point at something that doesn't exist.

    A missing package is HIGH (a log telling you to install a package nobody has published
    is a squatting lure). A missing version is MEDIUM. Found and unknown add nothing.
    """
    hits = []
    for r in check_claims(extract_claims(text), fetch=fetch, timeout=timeout, cache=cache):
        if r["verdict"] == "package-not-found":
            hits.append(("fix-source-not-found", "high", describe(r)))
        elif r["verdict"] == "version-not-found":
            hits.append(("fix-version-not-found", "medium", describe(r)))
    return hits
