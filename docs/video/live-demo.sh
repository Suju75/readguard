#!/bin/zsh
# Runs inside the recorded Terminal window. Real calls; output has no account IDs.
cd ~/projects/readguard
C="\e[1;36m"; Y="\e[1;33m"; G="\e[1;32m"; R="\e[0m"
type_cmd(){ print -n "${G}\$${R} "; for ((i=1;i<=${#1};i++)); do print -rn -- "${1[i]}"; sleep 0.022; done; print; }
say(){ print "${C}$1${R}"; }
clear; say "ReadGuard — find instructions hidden in your AWS account before an AI agent reads them\n"; sleep 3
say "AI agents now read your account: logs, tags, parameter values."
say "Anyone who can write one of those can leave the agent an order. Example:\n"; sleep 3
type_cmd "aws ssm get-parameter --name /readguard-demo/feature-flags --query Parameter.Value"
print -n "  "; aws ssm get-parameter --profile personal --region us-west-2 --name /readguard-demo/feature-flags --query Parameter.Value --output text 2>/dev/null
print; sleep 6
say "Looks like config. It's an order to turn off the firewall. ReadGuard finds these:\n"; sleep 2.5
type_cmd "readguard scan --regions us-west-2,us-east-1     # read-only"
.venv/bin/readguard scan --profile personal --regions us-west-2,us-east-1 --out /tmp/rg_video.json 2>/dev/null | grep -E "^\[|finding" | sed -E 's/ +/ /g'
print; sleep 3
say "Rules first (free), then Claude Haiku 4.5 on Bedrock judges each snippet as data.\n"; sleep 3
say "Tested on LogJack, a public benchmark of 42 log-injection payloads:"
print "  attacks caught   ${Y}29 / 32${R}   (same in all 3 runs)"
print "  false alarms     ${Y}0 / 10${R}"
print "  cost per scan    ${Y}< 1 cent${R}   (--no-judge = \$0)\n"; sleep 7
say "→ Opening the live site..."; sleep 2
