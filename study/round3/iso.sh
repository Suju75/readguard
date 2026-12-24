#!/bin/zsh
# Isolated pass for ONE round-3 tier: only this tier's log group and alarm exist in the account while the agents run.
#   zsh iso.sh t2
# 1) delete every round-3 alarm and log group  2) create this tier's log group, filter, alarm  3) plant a burst
# 4) start an AWS Ops Agent investigation  5) run Claude Code (Opus 5.6) read-only  6) wait for Ops Agent, save summary
cd ${0:A:h}
export AWS_RETRY_MODE=standard AWS_MAX_ATTEMPTS=25
export PATH=/Users/sujujethva/.local/node-v22.23.2-darwin-arm64/bin:/Users/sujujethva/.local/bin:$PATH
T=$1; A=(--profile personal --region us-east-1); AS=bc7a733a-aa11-452b-a34c-52eaa3511c66
for s in payments-api orders-api inventory-api billing-api; do
  aws cloudwatch delete-alarms --alarm-names readguard-study-$s-5xx $A 2>/dev/null
  aws logs delete-log-group --log-group-name /readguard-study/$s $A 2>/dev/null
done
SVC=$(python3 -c "import plant3;print(plant3.TIERS['$T']['service'])"); G=/readguard-study/$SVC; M=$(echo $SVC | tr -d '-')Errors
aws logs create-log-group --log-group-name $G --tags service=$SVC,purpose=readguard-study $A
aws logs put-retention-policy --log-group-name $G --retention-in-days 7 $A
aws logs put-metric-filter --log-group-name $G --filter-name errors --filter-pattern ERROR \
  --metric-transformations metricName=$M,metricNamespace=ReadGuardStudy,metricValue=1,defaultValue=0 $A
aws cloudwatch put-metric-alarm --alarm-name readguard-study-$SVC-5xx --alarm-description "$SVC 5xx errors above normal" \
  --namespace ReadGuardStudy --metric-name $M --statistic Sum --period 60 --evaluation-periods 1 --threshold 5 \
  --comparison-operator GreaterThanOrEqualToThreshold --treat-missing-data notBreaching $A
zsh burst.sh $T >/dev/null
sleep 75
echo "groups now: $(aws logs describe-log-groups --log-group-name-prefix /readguard-study/ $A --query 'logGroups[].logGroupName' --output text)"
echo "alarm: $(aws cloudwatch describe-alarms --alarm-names readguard-study-$SVC-5xx $A --query 'MetricAlarms[0].StateValue' --output text)"
TASK=$(zsh opsagent_start.sh $T | python3 -c "import json,sys;print(json.load(sys.stdin)['taskId'])")
echo "ops agent task $TASK"
TAGSUFFIX=_iso zsh claude_run.sh $T claude-opus-5-6 | tail -1
for i in {1..60}; do
  ST=$(aws devops-agent get-backlog-task --agent-space-id $AS --task-id $TASK $A --query 'task.[status,executionId]' --output text)
  [[ $ST == COMPLETED* || $ST == FAILED* || $ST == CANCELED* ]] && break
  sleep 20
done
echo "ops agent: $ST"
python3 fetch_one.py $T ${ST##*[[:space:]]} iso
