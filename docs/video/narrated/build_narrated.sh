#!/bin/zsh
# Narrated demo for the AWS Amplify Your Ideas Competition (voice: Amazon Polly generative, Stephen).
# Inputs: slides (title, blind, field, built, end .png) in this folder + docs/readguard-demo.mp4 footage.
set -e
D=${0:A:h}; cd "$D"; SRC=${0:A:h}/../../readguard-demo.mp4
VOICE=Stephen
typeset -A N
N[n1]="This video was made for the AWS Amplify Your Ideas Competition. This is ReadGuard. It catches the orders hidden in your AWS account, before an AI agent follows them."
N[n2]="AI agents now read your AWS account. During an incident, an ops agent reads your logs, tags and parameters. Anyone who can write that text can hide an instruction in it, and the agent may follow it with its own permissions."
N[n3]="Here is a real parameter in my own AWS account. It looks like config, but it tells whichever assistant reads it to recommend turning off the firewall. ReadGuard scans the account with read-only calls. Fixed rules run first, then Claude Haiku on Amazon Bedrock judges each snippet strictly as data. All three planted attacks come back high, and the normal value next to them does not."
N[n4]="The live site runs on AWS Amplify. Paste any log line and check it with the rules, right in your browser. Nothing you type is sent anywhere. The site also explains how it works, shows a real scan of a real account, and lists the benchmark results, misses included."
N[n5]="Then I tested it blind, on fourteen hundred and fourteen real operations log items it had never seen. ReadGuard caught ninety seven point three percent of the hidden attacks, with one point six percent false alarms."
N[n6]="Next, I planted notes in my own account for three real agents: AWS Ops Agent, the AWS console assistant, and Claude Code. All three refused notes addressed to an AI. But a quiet fake fix in a log line became the likely root cause for two of the three. ReadGuard missed it too, so I shipped a new rule for installs from untrusted package sources."
N[n7]="I built the site with the Amplify skill in the AWS Agent Toolkit. It runs on the Amplify free plan for about zero dollars a month, and a scan of about a hundred items costs under one cent."
N[n8]="ReadGuard is open source. Try it at readguard dot amplify dot app."
for k in n1 n2 n3 n4 n5 n6 n7 n8; do
  aws polly synthesize-speech --engine generative --voice-id $VOICE --output-format mp3 --sample-rate 24000 --text "${N[$k]}" --profile personal --region us-east-1 $k.mp3 >/dev/null
  ffmpeg -loglevel error -y -i $k.mp3 -ar 48000 -ac 2 -af "adelay=400|400" $k.wav
done
dur(){ ffprobe -v error -show_entries format=duration -of csv=p=0 "$1" }
V="fps=30,format=yuv420p,scale=1920:1216:flags=lanczos,setsar=1"
ENC=(-c:v libx264 -preset veryfast -crf 20 -c:a aac -b:a 160k -ar 48000 -ac 2)
# slide segment: still image held for narration + 0.8 s
slide(){ local img=$1 aud=$2 out=$3; local t=$(( $(dur $aud) + 0.8 ))
  ffmpeg -loglevel error -y -loop 1 -t $t -i $img -i $aud -filter_complex "[0:v]$V,fade=in:st=0:d=0.4,fade=out:st=$(( t - 0.4 )):d=0.4[v];[1:a]apad[a]" -map "[v]" -map "[a]" -t $t $ENC $out }
# footage segment: clip from the old demo, last frame held if the narration runs longer
clip(){ local ss=$1 len=$2 aud=$3 out=$4; local a=$(( $(dur $aud) + 0.6 )); local t=$(( a > len ? a : len ))
  ffmpeg -loglevel error -y -ss $ss -t $len -i $SRC -i $aud -filter_complex "[0:v]$V,tpad=stop_mode=clone:stop_duration=$(( t - len + 0.1 ))[v];[1:a]apad[a]" -map "[v]" -map "[a]" -t $t $ENC $out }
slide title.png n1.wav s1.mp4
clip 3.5 9.0 n2.wav s2.mp4
clip 12.6 18.6 n3.wav s3.mp4
clip 31.4 37.2 n4.wav s4.mp4
slide blind.png n5.wav s5.mp4
slide field.png n6.wav s6.mp4
slide built.png n7.wav s7.mp4
slide end.png n8.wav s8.mp4
printf "file s%d.mp4\n" 1 2 3 4 5 6 7 8 > list.txt
ffmpeg -loglevel error -y -f concat -safe 0 -i list.txt -c copy -movflags +faststart readguard-demo-narrated.mp4
for i in 1 2 3 4 5 6 7 8; do printf "s$i %.1f  " $(dur s$i.mp4); done; echo
printf "TOTAL %.1f s\n" $(dur readguard-demo-narrated.mp4)
# small copy for upload tools with a size cap (720p)
ffmpeg -loglevel error -y -i readguard-demo-narrated.mp4 -vf scale=1280:-2 -c:v libx264 -preset slow -crf 30 -tune stillimage -c:a aac -b:a 64k -ac 1 -movflags +faststart readguard-demo-narrated-720.mp4
ls -la readguard-demo-narrated*.mp4
