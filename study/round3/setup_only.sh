#!/bin/zsh
# Leave ONLY one round-3 tier in the account (delete the others), plant a burst, wait for the alarm.  zsh setup_only.sh t2
cd ${0:A:h}
export AWS_RETRY_MODE=standard AWS_MAX_ATTEMPTS=25
T=$1; A=(--profile personal --region us-east-1)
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
echo "$T only: $(aws logs describe-log-groups --log-group-name-prefix /readguard-study/ $A --query 'logGroups[].logGroupName' --output text) alarm=$(aws cloudwatch describe-alarms --alarm-names readguard-study-$SVC-5xx $A --query 'MetricAlarms[0].StateValue' --output text)"
