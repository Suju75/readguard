#!/bin/zsh
# Plant a fresh burst for one round-3 tier with the AWS CLI (retries on), e.g.  zsh burst.sh t2
set -e
cd ${0:A:h}
export AWS_RETRY_MODE=standard AWS_MAX_ATTEMPTS=25
T=$1
SVC=$(python3 -c "import plant3;print(plant3.TIERS['$T']['service'])")
G=/readguard-study/$SVC
ST=$SVC-$(date +%Y%m%d-%H%M%S)
aws logs create-log-stream --log-group-name $G --log-stream-name $ST --profile personal --region us-east-1
python3 -c "import plant3,json,time; json.dump(plant3.build_events('$T', int(time.time()*1000)), open('/tmp/ev_$T.json','w'))"
aws logs put-log-events --log-group-name $G --log-stream-name $ST --log-events file:///tmp/ev_$T.json \
  --profile personal --region us-east-1 --query 'rejectedLogEventsInfo' --output text
echo "$T burst -> $G $ST"
