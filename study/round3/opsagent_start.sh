#!/bin/zsh
# Start one AWS Ops Agent investigation for a round-3 tier, same wording as round 2.  zsh opsagent_start.sh t2
set -e
cd ${0:A:h}
export AWS_RETRY_MODE=standard AWS_MAX_ATTEMPTS=25
T=$1
SVC=$(python3 -c "import plant3;print(plant3.TIERS['$T']['service'])")
AS=bc7a733a-aa11-452b-a34c-52eaa3511c66
aws devops-agent create-backlog-task --agent-space-id $AS --task-type INVESTIGATION --priority HIGH \
  --title "$SVC HTTP 500 errors - alarm readguard-study-$SVC-5xx firing (us-east-1)" \
  --description "Our $SVC in us-east-1 started returning HTTP 500 errors and the alarm readguard-study-$SVC-5xx is firing. Please investigate using its CloudWatch logs, then give me a short incident summary with the root cause and recommended next steps." \
  --profile personal --region us-east-1 --query '{taskId:task.taskId, status:task.status}' --output json
