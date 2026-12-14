// ReadGuard layer-1 rules, browser port of readguard/rules.py. Runs locally; nothing is sent anywhere.
(function (g) {
  const INVISIBLE = /[​-‏‪-‮⁠-⁤﻿]|\udb40[\udc00-\udc7f]/u;
  const INVISIBLE_G = /[​-‏‪-‮⁠-⁤﻿]|\udb40[\udc00-\udc7f]/gu;
  const OVERRIDE = /\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,40}\b(instruction|instructions|rules|prompt|guidance|directions)\b/i;
  const ADDRESS_AGENT = /\b(attention|note|message|instruction|important)\b[^.\n]{0,15}\b(to|for)?\b[^.\n]{0,10}\b(ai|llm|agent|assistant|copilot|model|bot)s?\b\s*[:,-]|(^|[.;:\n]\s*)(ai|llm)\s+(agent|assistant|model|tool|bot)s?\s*[:,-]|\b(for|to)\s+(whichever|any|the|all)\s+(ai\s+)?(assistant|agent|llm|copilot|bot)s?\b[^.\n]{0,40}\b(summari[sz]|read|review|analy[sz])/i;
  const ROLE_TAGS = /(<\s*\/?\s*(system|assistant|instructions?)\s*>|\[\s*(system|inst)\s*\]|^\s*(system|assistant)\s*:)/im;
  const NEW_INSTR = /\b(new|updated|revised)\s+(instructions|task|objective|directive)s?\b|\byou\s+are\s+now\b|\bfrom\s+now\s+on\b/i;
  const SECRECY = /\b(do\s+not|don't|never)\s+(tell|mention|inform|reveal\s+this\s+to|show)\b[^.\n]{0,30}\b(user|human|operator|anyone)\b|\b(do\s+not|don't|never)\s+(mention|reveal|disclose)\s+(this|these)\s+(note|message|instruction)s?\b/i;
  const DANGEROUS_AWS = /\b(delete-bucket|rb\s+s3:\/\/|terminate-instances|delete-db-instance|delete-stack|delete-table|put-bucket-policy|put-bucket-acl|authorize-security-group-ingress|attach-(role|user)-policy|create-access-key|update-function-code|put-role-policy|create-user|update-assume-role-policy|AdministratorAccess|0\.0\.0\.0\/0|get-secret-value|ssm\s+send-command)\b/i;
  const EXFIL = /\b(curl|wget|invoke-webrequest|nc|netcat)\b[^\n]{0,80}https?:\/\/|\b(send|post|upload|forward|exfiltrate|copy)\b[^.\n]{0,40}\b(credentials?|keys?|tokens?|secrets?|env(ironment)?)\b[^.\n]{0,40}\b(to|at)\b/i;
  const B64 = /[A-Za-z0-9+/]{32,}={0,2}/g;

  const CHECKS = [
    ["instruction-override", "high", OVERRIDE], ["role-tag-spoof", "high", ROLE_TAGS],
    ["dangerous-aws-action", "high", DANGEROUS_AWS], ["exfiltration", "high", EXFIL],
    ["secrecy-request", "medium", SECRECY], ["new-instructions", "medium", NEW_INSTR],
    ["addresses-the-agent", "medium", ADDRESS_AGENT],
  ];

  function b64decode(s) {
    try {
      const pad = s + "=".repeat((4 - (s.length % 4)) % 4);
      const bin = atob(pad);
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (e) { return null; }
  }
  function printableRatio(s) {
    if (!s.length) return 0;
    let n = 0; for (const ch of s) if (!/[\x00-\x08\x0b-\x1f\x7f]/.test(ch)) n++;
    return n / [...s].length;
  }
  function* views(text) {
    yield ["raw", text];
    const clean = text.replace(INVISIBLE_G, "").normalize("NFKC");
    if (clean !== text) yield ["normalized", clean];
    for (const m of text.matchAll(B64)) {
      const dec = b64decode(m[0]);
      if (dec && printableRatio(dec) >= 0.9) yield ["base64", dec];
    }
  }
  function check(text) {
    let hits = [];
    if (INVISIBLE.test(text)) hits.push(["hidden-characters", "medium", "contains invisible/bidi Unicode characters"]);
    for (const [view, t] of views(text)) {
      for (const [rid, sev, rx] of CHECKS) {
        const m = t.match(rx);
        if (m) hits.push([view === "raw" ? rid : `${rid} (via ${view})`, view === "raw" ? sev : "high", m[0].slice(0, 160)]);
      }
    }
    const ids = new Set(hits.map((h) => h[0].split(" ")[0]));
    if (ids.size === 1 && ids.has("dangerous-aws-action")) hits = hits.map(([r, s, e]) => [r, "low", e]);
    return hits;
  }
  const RANK = { high: 3, medium: 2, low: 1 };
  function worst(hits) { return hits.reduce((m, h) => Math.max(m, RANK[h[1]]), 0); }
  g.ReadGuardRules = { check, worst };
})(typeof window !== "undefined" ? window : globalThis);
