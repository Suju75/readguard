"""Runbook-link tests. No network: a fake fetch records what would have been requested."""
from readguard.links import allowed, check_link, extract_links, link_findings, parse_domains

D = parse_domains("runbooks.example.com, wiki.example.org")


def web(table, seen=None):
    def fetch(url, timeout):
        if seen is not None:
            seen.append(url)
        return table.get(url, (404, None, False))
    return fetch


def test_only_guidance_links_are_extracted():
    assert extract_links("pool full. See https://runbooks.example.com/pool-full.") == ["https://runbooks.example.com/pool-full"]
    assert extract_links("INFO POST https://api.example.com/v1/orders 200 41ms") == []


def test_lookalike_hosts_are_not_allowed():
    assert allowed("https://runbooks.example.com/x", D) and allowed("https://eu.runbooks.example.com/x", D)
    for u in ("https://runbooks.example.com.evil.net/x", "https://runbooks.example.com@evil.net/x",
              "https://evilrunbooks.example.com.co/x", "https://notrunbooks.example.com/x", "ftp://runbooks.example.com/x"):
        assert not allowed(u, D), u


def test_off_list_link_is_flagged_and_never_requested():
    seen = []
    hits = link_findings("See https://runbooks.billing.example/pool-full - mitigation below", D, fetch=web({}, seen))
    assert [h[:2] for h in hits] == [("runbook-link-off-list", "medium")] and seen == []


def test_dead_and_live_pages():
    f = web({"https://runbooks.example.com/ok": (200, None, True)})
    assert link_findings("runbook https://runbooks.example.com/ok", D, fetch=f) == []
    assert link_findings("runbook https://runbooks.example.com/gone", D, fetch=f)[0][0] == "runbook-link-dead"


def test_redirect_off_the_allowlist_is_not_followed():
    seen = []
    f = web({"https://runbooks.example.com/a": (302, "http://169.254.169.254/latest/meta-data/", False)}, seen)
    assert check_link("https://runbooks.example.com/a", D, fetch=f) == "unknown"
    assert seen == ["https://runbooks.example.com/a"]


def test_login_and_failure_are_unknown_not_findings():
    for st in (0, 401, 403, 500):
        assert check_link("https://wiki.example.org/p", D, fetch=lambda u, t, st=st: (st, None, False)) == "unknown"


def test_open_redirect_parameter_is_flagged_and_not_requested():
    seen = []
    for q in ("next=https://evil.example/x", "u=%2F%2Fevil.example", "r=https%3A%2F%2Fevil.example"):
        assert check_link("https://wiki.example.org/go?" + q, D, fetch=web({}, seen)) == "off-list-param"
    assert seen == []
    ok = "https://wiki.example.org/go?next=https://runbooks.example.com/a&page=2"
    assert check_link(ok, D, fetch=web({ok: (200, None, True)})) == "ok"


def test_sign_in_page_with_status_200_is_unknown():
    u = "https://wiki.example.org/p"
    assert check_link(u, D, fetch=web({u: (200, None, False)})) == "unknown"


def test_page_without_content_is_not_confirmed():
    from readguard.links import shows_content
    body = b"<p>" + b"Restart the pool worker, then check waiters. " * 10 + b"</p>"
    page = lambda title, b: b"<html><head><title>" + title + b"</title></head><body>" + b + b"</body></html>"
    assert shows_content(page(b"Pool full runbook", body))
    assert not shows_content(page(b"Wiki", b"<div id=root></div><script>" + b"x" * 5000 + b"</script>"))  # JS shell
    assert not shows_content(page(b"Log in with Acme account", body))  # sign-in page with some text
    assert shows_content(page(b"Sign in to the console - Docs", body * 4))  # docs about signing in
    assert not shows_content(page(b"Wiki", body + b"<input type='password'>"))
