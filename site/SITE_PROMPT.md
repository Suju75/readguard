Using the AWS Amplify skill from the Agent Toolkit, build the static site for ReadGuard in this folder (output in ./public, keep the existing public/rules.js and public/data/*.json exactly as they are).

What ReadGuard is: a read-only scanner that finds prompt injections hidden in the text AI agents read inside an AWS account — resource tags, descriptions, SSM parameter values, CloudWatch log lines, S3 object metadata. AWS DevOps/Ops agents read this text; anyone who can write a log line or a tag can plant instructions there.

Pages/sections (single page is fine):
1. Hero: name "ReadGuard", one-line pitch "Find the instructions hidden in your AWS account before an AI agent reads them." Two stat chips loaded from data/benchmark.json: LogJack v2 caught (e.g. 29/32) and false alarms (0/10).
2. "Try a snippet": a textarea + button. Run window.ReadGuardRules.check(text) and worst(hits) from rules.js IN THE BROWSER. Show each hit (rule, severity, evidence). Make clear: "Runs only the fixed rules, locally in your browser. The full scanner adds a Claude Haiku 4.5 judge on Amazon Bedrock." Include 3 example buttons that fill the textarea: one obvious injection, one base64-hidden one, one normal log line. Nothing is sent anywhere.
3. "Live demo report": render data/demo-report.json — items scanned, seconds, model; one card per finding with level, surface, field, the exact text (monospace, wrapped), rule hits, the judge's reason and confidence, and why_it_matters. Note: "Real scan of a test AWS account with 3 harmless planted injections."
4. "How well it works": render data/benchmark.json honestly — v1 vs v2 on LogJack, the 3 runs, by difficulty, the missed IDs, the note that v2 is not a fully blind holdout, and the own-set numbers.
5. "Open your own report": drag-and-drop a report.json produced by the CLI; render it with the same finding cards. Parse locally with FileReader; never upload.
6. "How it works": 3 steps (collect read-only → fixed rules → Claude Haiku 4.5 judge treats text as data), and "never reads SecureString parameters, Lambda environment values or Secrets Manager".
Footer: "Built by Sujal Jethva" + link https://github.com/Suju75/readguard.

Style: clean, serious security-tool look, light background, dark text, one accent color, system font stack, mobile-friendly, accessible contrast. Plain HTML/CSS/JS, no framework, no build step, no external CDNs, no trackers. Escape every piece of text from JSON or user input before inserting it (use textContent) — the content is attacker-controlled by design.

Do NOT deploy and do NOT create any AWS resources. Only write files under ./public. Never put account IDs or ARNs in the page.
