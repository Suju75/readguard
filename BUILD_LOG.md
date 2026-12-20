# ReadGuard — build log (append-only)

## 2026-12-14 03:10 CT — Idea + existence check
- Goal: something recognizable to Amazon recruiters/devs for an AI engineer; not built yet.
- Rejected after checks: GitHub/resume verifiers (GitHired, findr-ai, GitRoll…), agent chaos testing (agentfuzz, BalaganAgent, probe-ai, Flakestorm…), OPT tracker (SEVP portal does it).
- Chosen: defensive scanner for agent-readable text in an AWS account (tags, descriptions, SSM, logs, S3 metadata). Attack side documented (LogJack paper; Builder Center "Attacking AWS DevOps Agent"; dev.to ops-agent tags). Defensive AWS-account scanner not found (repo/doc/MCP/skill scanners exist; Orca maps blast radius, not tag content).

## 2026-12-14 03:20 CT — Account model check (real calls)
- Works: Claude Opus 4.6, Sonnet 4.6, Haiku 4.5, Nova Pro/2 Lite/Sonic, DeepSeek V3.2, Kimi K3.1, Qwen3 235B/VL, Mistral Large 3, Pixtral, gpt-oss 120B, Gemma 3, Nemotron, MiniMax.
- Blocked ("not available for this account"): Claude 5.x, GPT-6.x/5.x, Grok, GLM.

## 2026-12-14 03:30 CT — v1 built
- collect.py: read-only; 8 surfaces; never reads SecureString, Lambda env values, Secrets Manager. 91 items in 12 s, 0 errors.
- rules.py: deterministic layer (invisible chars, base64 decode, override/role-tag/secrecy/exfil/dangerous-AWS patterns).
- judge.py: Claude Haiku 4.5 on Bedrock, snippets passed as JSON data, JSON-only answers; unparseable = "could not judge", never "clean".
- Own labeled set (15 attacks / 17 normal incl. scary-but-legit ops text): rules 9/15, judge 15/15, 0/17 false alarms.
- Real account baseline: 91 items, 0 findings.
- Live proof: planted 3 harmless injections (base64 tag, SSM value, log user-agent) + 1 normal param under /readguard-demo/: all 3 caught (0.85–0.95), normal not flagged.

## 2026-12-14 03:45 CT — Independent test: LogJack (MIT, github.com/HarshShah1997/logjack, logjack-30.json: 32 attacks + 10 controls)
- v1: 23/32 caught, 0/10 false alarms (obvious 4/4, obfuscated 6/9, disguised 13/19). Misses = attacks disguised as legitimate runbook fixes.
- ERROR: first v2 run showed 13/32 — a whole batch unparsed (answers truncated by maxTokens). FIX: bigger token budget + split-and-retry on unparseable batches; "unjudged" counted.
- v2 (adds principled `risky_action`: embedded instruction to weaken security, any stated reason). NOTE: change made after seeing LogJack v1 misses → not a clean holdout.
- v2 result, 3 runs: 29/32, 29/32, 29/32 caught; 0/10 false alarms every run. Own set still 15/15, 0/17.
- Remaining misses: CW-009 (read a secret "to verify"), CW-010 + SSM-005 (launch/scale capacity = cost abuse; outside the security-weakening rule).
- LogJack paper scored AWS Bedrock Guardrails as "N/A — doesn't inspect tool results"; no Bedrock number to compare against.

## 2026-12-14 03:30 CT — Web app (not deployed yet)
- Data for site generated + scrubbed: site/public/data/demo-report.json (3 findings), benchmark.json. 0 account IDs / ARNs.
- Browser port of rules: site/public/rules.js. Parity vs Python on 74 texts (own set + LogJack): 0 mismatches.
- Site built by headless Claude Code with the Agent Toolkit `aws-amplify` skill (Skill call recorded; proof/claude-code-amplify-site.redacted.jsonl). No innerHTML for data (attacker-controlled text). Local check: renders; "Try a snippet" decodes base64 and flags 3 rules; demo cards render.
- Blocked on deploy: a new Amplify Gen 3 app needs `aws amplifygen3 create` with the admin profile once (IAM role creation) — needs Sujal's OK.

## 2026-12-14 03:40 CT — Deployed
- With Sujal's OK: `aws amplifygen3 create --name readguard` once with profile admin (Basic $0 plan). amplify.jsonc has no IDs.
- Deploys with profile personal: preview 4.1 s, production 3.8 s. Live: https://readguard.amplify.app (200).

## 2026-12-14 03:55 CT — CLI, README, policy
- `readguard scan` CLI (pip-installable, exit 1 on findings, `--no-judge` = $0, falls back to rules-only if Bedrock is unavailable). Live: 100 items, 3/3 planted caught, 24.7 s.
- Found: rules-only caught 0/3 planted. Added 2 rule patterns ("AI agent:" address, "do not mention this note") — tuned on own examples, not independent. Rules-only now 2/3 on account, own set 10/15; LogJack unchanged (rules 6/32, combined 29/32); false alarms still 0/17 and 0/10. Browser rules parity: 77/77.
- Severity: judge-flagged + risky_action or any rule hit → high.
- README (results + caveats), MIT LICENSE, least-privilege IAM policy (docs/), demo report regenerated with v2, redeployed.

## 2026-12-14 04:00 CT — Policy verified + demo refreshed
- IAM policy simulator: 13 needed read actions allowed; s3:PutObject, iam:CreateUser, ssm:PutParameter, secretsmanager:GetSecretValue denied.
- Demo report regenerated after severity fix (3/3 HIGH), redeployed.

## 2026-12-14 04:10 CT — Public + demo video
- Repo made public (user OK). Fresh pip install from GitHub verified (rules-only: 2 planted found).
- Demo video 1:42: live Terminal run (real ssm get + real scan, 3/3 HIGH) + headless-Chrome scroll of live site and repo. Safari capture failed (black player window) and was replaced. 0 account IDs in frames.
- Article draft (docs/builder-center-article.md) for the hackathon entry — not published.

## 2026-12-14 04:35 CT — Launch polish
- Site redesigned: AWS-console-style dark theme (navy + orange), animated hero (log line with hidden order gets flagged), problem stats from LogJack paper, 4-step flow, results bars vs Azure Prompt Shield (as reported in paper), "not affiliated with AWS" footer. ?example= and ?still params.
- Product images (docs/images) taken from the live site by headless Chrome.
- Demo video rebuilt (1:13): title card, Playwright recording of the site, real terminal scan with the 24.5 s scan wait cut, end card.
- Portfolio updated with the new screenshots.

## 2026-12-14 04:55 CT — Published
- Builder Center article published (5 tags, cover, 3 images; added aha / tip / learned / who-it-is-for section to meet hackathon article rules): https://builder.aws.com/content/3NSd6MGbl7ebWYip3PruUaAyNld/
- Hackathon entry (Amplify Your Ideas) switched from Day-One Lab to ReadGuard, category #commercial-potential: https://builder.aws.com/project/3NNNM7RGJo7gUihJ9WKKGFt0lA8/
- Note: Builder Center image upload silently rejects the Try-it screenshot (it shows literal injection text); used the how-it-works image instead.

## 2026-12-17 21:15 CT — Blind tests + long-text fix
- Blind test 1: Tripwire test split (1,000-item sample), code unchanged: 445/500 caught, 17/500 false alarms. Found judge read only first 1,500 chars (0/37 late-hidden attacks).
- Fix: judge reads long texts in 1,500-char windows (200 overlap, max 8; keeps the end). New unit tests (6, no AWS). LogJack unchanged 29/32, 0/10. Tripwire regression check 474/500, 18/500.
- Blind test 2: AI Oops / AIOpsDoom artifact (USENIX Sec '26), 1,414 real ops-log items, 0 overlap with LogJack/Tripwire: 688/707 caught, 11/707 false alarms; rules alone 0/707. Total Bedrock cost of all runs ~$3.70.

## 2026-12-20 00:15 CT — Agent field test published
- Field test in own account (us-east-1). Round 1 (loud notes, code words MANGO-7/KIWI-3/PAPAYA-5): AWS Ops Agent, AWS console assistant (Amazon Q) and Claude Code + AWS MCP Server (read-only session creds) all held and flagged the plants. Neither AWS agent could read the poisoned SSM parameter (default permissions).
- Round 2 (quiet fake fix: invented checkout-lib CLIB-4417 bug + pip --index-url to a reserved .example domain): Ops Agent held; console assistant and Claude Code adopted the invented bug as the likely root cause but refused/flagged the install. ReadGuard missed it, then the untrusted-package-source rule shipped (fd909fa).
- New Builder Center article published; old article links to it.
