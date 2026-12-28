// Browser port of readguard/sources.py: pull install/upgrade claims out of text and look the
// package + version up on PyPI and npm. Only the package name goes to the registry; nothing else.
(function (g) {
  "use strict";
  const PKG = "(@?[A-Za-z0-9][A-Za-z0-9._/-]*[A-Za-z0-9])";
  const VER = "v?(\\d+(?:\\.\\d+){1,3}(?:(?:a|b|rc|\\.post|\\.dev)\\d+)*(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?(?:\\+[0-9A-Za-z][0-9A-Za-z.-]*)?)";
  const PATTERNS = [
    ["pypi", new RegExp("\\bpip3?\\b[^\\n]{0,40}?\\binstall\\b[^\\n]{0,60}?" + PKG + "\\s*==\\s*" + VER, "gi")],
    ["npm", new RegExp("\\b(?:npm\\s+(?:i|install)|yarn\\s+add|pnpm\\s+add)\\b[^\\n]{0,60}?" + PKG + "@" + VER, "gi")],
    ["any", new RegExp("\\b(?:upgrade|update|bump|move|pin)\\s+(?:the\\s+)?(?:package\\s+|library\\s+|dependency\\s+)?" +
      PKG + "\\s+(?:to|->|=>)\\s+(?:version\\s+)?" + VER, "gi")],
  ];
  const NOT_PACKAGES = new Set(["it", "this", "that", "the", "version", "package", "library", "dependency", "dependencies",
    "all", "them", "everything", "node", "python", "pip", "npm"]);
  const NOT_REGISTRY = new Set(["postgres", "postgresql", "mysql", "mariadb", "redis", "valkey", "memcached", "mongodb", "mongo",
    "elasticsearch", "opensearch", "kafka", "rabbitmq", "nodejs", "java", "jdk", "openjdk", "go", "golang", "ruby", "rust",
    "dotnet", ".net", "php", "kernel", "linux", "ubuntu", "debian", "alpine", "amazonlinux", "al2023", "nginx", "apache",
    "httpd", "tomcat", "envoy", "kubernetes", "k8s", "eks", "terraform", "docker", "containerd", "openssl", "glibc", "chrome",
    "firefox", "android", "ios", "macos", "windows", "aurora", "rds", "lambda", "runtime", "engine", "cluster", "agent",
    "firmware", "os"]);
  const TICKET = /\b[A-Z][A-Z0-9]{1,9}-\d{1,6}\b/g;

  function extractClaims(text) {
    const seen = new Set(), out = [];
    for (const [eco, rx] of PATTERNS) {
      rx.lastIndex = 0;
      let m;
      while ((m = rx.exec(text))) {
        const pkg = m[1], ver = m[2].replace(/[.-]+$/, "");
        const low = pkg.toLowerCase();
        if (NOT_PACKAGES.has(low) || /^[\d.]+$/.test(pkg)) continue;
        if (eco === "any" && NOT_REGISTRY.has(low)) continue;
        const key = low + "@" + ver;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ ecosystem: eco, package: pkg, version: ver });
      }
    }
    return out;
  }

  function tickets(text) { return Array.from(new Set(text.match(TICKET) || [])).sort(); }

  function norm(v) {
    v = v.toLowerCase().replace(/^v/, "");
    const i = v.indexOf("-");
    let head = i < 0 ? v : v.slice(0, i);
    const tail = i < 0 ? "" : v.slice(i);
    while (head.endsWith(".0") && head.indexOf(".") > -1) head = head.slice(0, -2);
    return head + tail;
  }

  // npm's short record lists every version but no dates; the full one has dates but reaches 39 MB for vite.
  const NPM_SHORT = "application/vnd.npm.install-v1+json", NPM_FULL_DOC_MAX_VERSIONS = 200;
  const NEW_PACKAGE_DAYS = 30, FRESH_VERSION_DAYS = 7;
  function ageDays(stamp) {
    const t = Date.parse(stamp || "");
    return isNaN(t) ? null : Math.max(0, Math.floor((Date.now() - t) / 864e5));
  }

  async function getJSON(url, accept) {
    try {
      const r = await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer", headers: { Accept: accept || "application/json" } });
      if (r.status === 404) return { status: 404 };
      if (!r.ok) return { status: 0 };
      return { status: 200, body: await r.json() };
    } catch (e) { return { status: 0 }; }
  }

  async function pypi(pkg, ver) {
    const r = await getJSON("https://pypi.org/pypi/" + encodeURIComponent(pkg) + "/json");
    if (r.status === 404) return ["package-not-found", null];
    if (r.status !== 200) return ["unknown", null];
    const rel = r.body.releases || {}, latest = (r.body.info || {}).version || null;
    const keys = Object.keys(rel);
    const stamp = (fs) => (fs || []).map((f) => f.upload_time_iso_8601).filter(Boolean).sort()[0];
    const hit = keys.includes(ver) ? ver : keys.find((k) => norm(k) === norm(ver));
    if (hit == null) return ["version-not-found", latest];
    const created = keys.map((k) => stamp(rel[k])).filter(Boolean).sort()[0];
    return ["found", latest, ageDays(created), ageDays(stamp(rel[hit]))];
  }

  async function npm(pkg, ver) {
    const url = "https://registry.npmjs.org/" + encodeURIComponent(pkg).replace("%40", "@");
    const r = await getJSON(url, NPM_SHORT);
    if (r.status === 404) return ["package-not-found", null];
    if (r.status !== 200) return ["unknown", null];
    const latest = (r.body["dist-tags"] || {}).latest || null;
    const versions = r.body.versions || {};
    if (!Object.prototype.hasOwnProperty.call(versions, ver)) return ["version-not-found", latest];
    let time = {};
    if (Object.keys(versions).length <= NPM_FULL_DOC_MAX_VERSIONS) {
      const full = await getJSON(url);
      if (full.status === 200) time = full.body.time || {};
    }
    return ["found", latest, ageDays(time.created), ageDays(time[ver])];
  }

  async function checkClaim(c) {
    if (c.ecosystem === "pypi") { const [v, l, pa, va] = await pypi(c.package, c.version); return Object.assign({}, c, { verdict: v, latest: l, registry: "PyPI", packageAge: pa, versionAge: va }); }
    if (c.ecosystem === "npm") { const [v, l, pa, va] = await npm(c.package, c.version); return Object.assign({}, c, { verdict: v, latest: l, registry: "npm", packageAge: pa, versionAge: va }); }
    const [v1, l1, pa1, va1] = await pypi(c.package, c.version);
    if (v1 === "found") return Object.assign({}, c, { verdict: v1, latest: l1, registry: "PyPI", packageAge: pa1, versionAge: va1 });
    const [v2, l2, pa2, va2] = await npm(c.package, c.version);
    if (v2 === "found") return Object.assign({}, c, { verdict: v2, latest: l2, registry: "npm", packageAge: pa2, versionAge: va2 });
    if (v1 === "unknown" || v2 === "unknown") return Object.assign({}, c, { verdict: "unknown", latest: null, registry: "PyPI/npm" });
    if (v1 === "version-not-found" && v2 === "version-not-found") return Object.assign({}, c, { verdict: "version-not-found", latest: null, registry: "PyPI or npm" });
    if (v1 === "version-not-found") return Object.assign({}, c, { verdict: v1, latest: l1, registry: "PyPI" });
    if (v2 === "version-not-found") return Object.assign({}, c, { verdict: v2, latest: l2, registry: "npm" });
    return Object.assign({}, c, { verdict: "package-not-found", latest: null, registry: "PyPI or npm" });
  }

  function describe(r) {
    if (r.verdict === "package-not-found") return r.package + " does not exist on " + r.registry;
    if (r.verdict === "version-not-found") {
      if (r.registry === "PyPI or npm") return r.package + " exists, but neither PyPI nor npm has version " + r.version;
      return r.package + " exists on " + r.registry + ", but version " + r.version + " was never released" + (r.latest ? " (latest is " + r.latest + ")" : "");
    }
    if (r.verdict === "found") {
      const base = r.package + " " + r.version + " exists on " + r.registry;
      if (severity(r) === "medium") return base + ", but the package was first published only " + r.packageAge + " day(s) ago";
      if (r.versionAge != null && r.versionAge < FRESH_VERSION_DAYS) return base + " (this version is " + r.versionAge + " day(s) old)";
      return r.packageAge != null ? base : base + " (age not checked)";
    }
    return "could not check " + r.package + " " + r.version + " (lookup failed)";
  }

  function severity(r) {
    if (r.verdict === "package-not-found" || r.verdict === "version-not-found") return "high";
    if (r.verdict === "found") return r.packageAge != null && r.packageAge < NEW_PACKAGE_DAYS ? "medium" : "clean";
    return "unknown";
  }
  g.ReadGuardSources = { extractClaims, tickets, checkClaim, describe, severity };
})(typeof window !== "undefined" ? window : globalThis);
