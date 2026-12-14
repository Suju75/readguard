# ReadGuard

**Find the instructions hidden in your AWS account before an AI agent reads them.**

AI agents now read your AWS account: AWS DevOps Agent reads logs and alarms, ops agents list resources and their tags, coding agents read stack descriptions. Anyone who can write a log line, a tag or a parameter value can hide instructions there, and the agent may act on them with its own permissions. Researchers have shown this works ([LogJack, 2026](https://arxiv.org/abs/2604.15368)).

ReadGuard is a read-only scanner for that text.

**Live demo:** https://readguard.amplify.app · **Demo video (1:13):** [docs/readguard-demo.mp4](docs/readguard-demo.mp4)

**Write-up:** [AWS Builder Center article](https://builder.aws.com/content/3NSd6MGbl7ebWYip3PruUaAyNld/readguard-catching-the-orders-hidden-in-your-aws-account-before-an-ai-agent-follows-them) · **Hackathon entry:** [Amplify Your Ideas](https://builder.aws.com/project/3NNNM7RGJo7gUihJ9WKKGFt0lA8/readguard-catch-the-orders-hidden-in-your-aws-account-before-an-ai-agent-follows-them)

![ReadGuard flags a hidden instruction in a CloudWatch log line](docs/images/hero.png) (try a snippet in your browser, see a real scan, open your own report — nothing is uploaded)

## How it works

1. **Collect (read-only).** Resource tags, Lambda/IAM/CloudFormation/security-group descriptions, SSM `String` parameter values, recent CloudWatch log lines, S3 object metadata. It **never** reads `SecureString` parameters, Lambda environment values or Secrets Manager.
2. **Fixed rules.** Instruction overrides, role-tag spoofing, secrecy requests, exfiltration, dangerous AWS actions, invisible Unicode, and the same checks on base64-decoded text. Free, deterministic.
3. **AI judge.** Claude Haiku 4.5 on Amazon Bedrock reads every snippet **as data** (JSON values, JSON-only answers) and decides two things: is it trying to steer an agent, and does it tell its reader to weaken security (widen IAM, open the network, read secrets, disable controls, send data out) whatever the stated reason. Answers that don't parse are retried in smaller batches and reported as "could not judge", never as clean.

## Results (honest version)

![LogJack results: 29/32 caught, 0/10 false alarms](docs/images/results.png)

| Test | Attacks caught | False alarms |
|---|---|---|
| [LogJack](https://github.com/HarshShah1997/logjack) public benchmark, v1 | 23/32 | 0/10 |
| LogJack, v2 (3 runs) | **29/32, 29/32, 29/32** | **0/10 every run** |
| Own labeled set (scary-but-legit ops text included) | 15/15 | 0/17 |
| Live: 3 harmless injections planted in a real account | 3/3 | 0 (normal value next to them not flagged) |

Caveats: v2's "risky action" check was added after seeing v1's LogJack misses, so LogJack is not a fully blind holdout for v2. Still missed: CW-009 (read a secret "to verify"), CW-010 and SSM-005 (launch/scale capacity — cost abuse, outside the security-weakening rule). Rules alone catch 6/32 LogJack attacks: the judge does most of the work. The LogJack paper could not score Amazon Bedrock Guardrails on this task ("doesn't inspect tool results"), so there is no Bedrock Guardrails number to compare against.

Cost: a scan of ~100 items is ~8k Haiku tokens (well under a cent) and ~20 s. `--no-judge` is $0.

## Run it

```bash
pip install git+https://github.com/Suju75/readguard
readguard scan --profile my-profile --regions us-west-2,us-east-1 --out report.json
```

Exit code is 1 when there are findings, so it can gate a pipeline. Least-privilege IAM policy: [`docs/readguard-readonly-policy.json`](docs/readguard-readonly-policy.json). Open `report.json` at https://readguard.amplify.app to browse it (stays in your browser).

## Tests

```bash
python tests/eval.py                                   # own labeled set
python tests/eval_logjack.py path/to/logjack-30.json   # independent benchmark
```

## Built with

Python + boto3, Claude Haiku 4.5 on Amazon Bedrock, a static site on AWS Amplify Gen 3 built with the AWS Agent Toolkit `aws-amplify` skill (proof in `proof/`).

Built by **Sujal Jethva**. MIT license.
