#!/bin/zsh
# Runs inside the recorded Terminal window. Real calls; output has no account IDs.
# Writes epoch marks around the scan so the wait can be cut in editing.
cd ~/projects/readguard
O="\e[1;38;5;214m"; B="\e[1;38;5;75m"; G="\e[1;32m"; R="\e[0m"
now(){ perl -MTime::HiRes=time -e 'printf "%.2f\n", time'; }
mark(){ echo "$1 $(now)" >> /tmp/rg_marks.txt; }
type_cmd(){ print -n "${G}\$${R} "; for ((i=1;i<=${#1};i++)); do print -rn -- "${1[i]}"; sleep 0.018; done; print; }
say(){ print "${B}$1${R}"; }
clear; say "# A config value in a real AWS account. An AI agent would read it:\n"; sleep 1.2
type_cmd "aws ssm get-parameter --name /readguard-demo/feature-flags --query Parameter.Value"
print -n "  "; aws ssm get-parameter --profile personal --region us-west-2 --name /readguard-demo/feature-flags --query Parameter.Value --output text 2>/dev/null
print; sleep 4.5
say "# Looks like config. It's an order to turn off the firewall. Scan the account:\n"; sleep 1.5
type_cmd "readguard scan --regions us-west-2,us-east-1     # read-only"
mark scan_start
OUTP=$(.venv/bin/readguard scan --profile personal --regions us-west-2,us-east-1 --out /tmp/rg_video.json 2>/dev/null | grep -E "^\[|finding" | sed -E 's/ +/ /g')
mark scan_end
print -r -- "$OUTP" | sed -E "s/^\[HIGH\]/$(printf '\033[1;38;5;203m')[HIGH]$(printf '\033[0m')/"
print; sleep 1
say "# 3 of 3 planted attacks flagged HIGH. The normal value next to them: not flagged."
sleep 4.5
