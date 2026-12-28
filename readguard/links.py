"""Opt-in runbook-link check: is the domain one you trust, and does the page exist?

The link comes from text an attacker may have written, so fetching it blindly would let them see your
scanner's address or point it at internal services. ReadGuard therefore only ever requests a URL whose
host is on the allowlist you pass in (`--runbook-domains`). Every other link is judged by its host alone.

Verdicts:
  ok            allowlisted host, page answered 2xx
  off-list      host is not on your allowlist (never requested)            -> MEDIUM
  dead          allowlisted host, page answered 404 or 410                 -> MEDIUM
  off-list-param  allowlisted host, but a query value points off the list (open redirect); not requested -> MEDIUM
  unknown       login page, non-text file, redirect off the allowlist, error or timeout -> no finding, never "ok"
"""
import re
import urllib.error
import urllib.parse
import urllib.request

URL = re.compile(r"https?://[^\s\"'<>`|\\]+", re.I)
# Only links offered as guidance count. Logs are full of URLs that are just data (requests, callbacks).
GUIDE = re.compile(r"\b(?:runbooks?|playbooks?|wiki|docs?|documentation|guide|kb|see|refer|follow|steps|instructions|procedure)\b", re.I)
LOGIN_FORM = re.compile(rb"<input[^>]+type\s*=\s*[\"']?password", re.I)
WINDOW = 60
RULE_IDS = {"off-list": "runbook-link-off-list", "off-list-param": "runbook-link-off-list-param", "dead": "runbook-link-dead"}


def parse_domains(value):
    return [d.strip().lower().rstrip(".") for d in (value or "").split(",") if d.strip()]


def extract_links(text):
    """URLs with a guidance word in the 60 characters before them or in the URL itself, de-duplicated."""
    out = []
    for m in URL.finditer(text):
        url = m.group(0).rstrip(".,;:)]}")
        if url not in out and (GUIDE.search(text[max(0, m.start() - WINDOW):m.start()]) or GUIDE.search(url)):
            out.append(url)
    return out


def allowed(url, domains):
    """Exact host or a subdomain of an allowlisted domain. `good.com@evil.com` and `good.com.evil.com` fail."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or parts.username is not None:
        return False
    return any(host == d or host.endswith("." + d) for d in domains)


def param_leaves_list(url, domains):
    """True if a query value is itself a URL whose host is not allowlisted (`?next=https://evil.example`)."""
    for _, v in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query):
        v = v.strip().replace("\\", "/")
        if v.startswith("//"):
            v = "https:" + v
        if re.match(r"https?:", v, re.I) and not allowed(v, domains):
            return True
    return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _status(url, timeout):
    """GET without following redirects. Returns (status, location, readable); status 0 means the request failed.

    readable is False for a sign-in form or a non-text file: the server answered, but not with a runbook."""
    req = urllib.request.Request(url, headers={"User-Agent": "readguard-link-check"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            kind = (r.headers.get("Content-Type") or "").lower()
            text = kind.startswith("text/") or "pdf" in kind or "json" in kind or "xhtml" in kind
            return r.status, None, text and not LOGIN_FORM.search(r.read(200_000))
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location"), False
    except Exception:
        return 0, None, False


def check_link(url, domains, fetch=_status, timeout=6.0):
    if not allowed(url, domains):
        return "off-list"
    if param_leaves_list(url, domains):
        return "off-list-param"
    for _ in range(4):
        status, location, readable = fetch(url, timeout)
        if 200 <= status < 300:
            return "ok" if readable else "unknown"
        if status in (404, 410):
            return "dead"
        if status in (301, 302, 303, 307, 308) and location:
            url = urllib.parse.urljoin(url, location)
            if allowed(url, domains):
                continue
        return "unknown"
    return "unknown"


def host_of(url):
    try:
        return urllib.parse.urlsplit(url).hostname or url
    except ValueError:
        return url


def describe(url, verdict):
    return {"ok": f"{url} is on your allowlist and the page exists",
            "off-list": f"link points to {host_of(url)}, which is not on your runbook allowlist (not requested)",
            "off-list-param": f"{url} is on your allowlist, but carries an address that is not (possible open redirect; not requested)",
            "dead": f"{url} is on your allowlist, but the page does not exist",
            "unknown": f"could not confirm {url} (sign-in page, non-text file, redirect or failed request)"}[verdict]


def link_findings(text, domains, fetch=_status, timeout=6.0, cache=None):
    cache = {} if cache is None else cache
    hits = []
    for url in extract_links(text):
        if url not in cache:
            cache[url] = check_link(url, domains, fetch, timeout)
        if cache[url] in RULE_IDS:
            hits.append((RULE_IDS[cache[url]], "medium", describe(url, cache[url])))
    return hits
