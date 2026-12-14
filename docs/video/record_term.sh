#!/bin/zsh
# Records only the Terminal part. Window tracked by id; aborts if the demo doesn't start.
OUT=/tmp/rg_term.mov; rm -f $OUT /tmp/rg_marks.txt
now(){ perl -MTime::HiRes=time -e 'printf "%.2f\n", time'; }
WID=$(osascript <<'OSA'
tell application "Terminal"
  activate
  set t to do script "clear"
  delay 0.8
  set w to (first window whose selected tab is t)
  set bounds of w to {0, 25, 1512, 982}
  set font size of current settings of t to 21
  set index of w to 1
  return id of w
end tell
OSA
)
sleep 1.2
screencapture -v -V 90 -x -k $OUT &
REC=$!
echo "rec_start $(now)" >> /tmp/rg_marks.txt
osascript -e "tell application \"Terminal\" to do script \"clear; ~/projects/readguard/docs/video/live-demo.sh\" in window id $WID"
started=0; for i in {1..20}; do pgrep -f "docs/video/live-demo.sh" >/dev/null && { started=1; break; }; sleep 0.2; done
if [ $started = 0 ]; then kill -INT $REC 2>/dev/null; sleep 1; rm -f $OUT; echo "ABORTED"; exit 1; fi
while pgrep -f "docs/video/live-demo.sh" >/dev/null; do sleep 0.2; done
echo "end $(now)" >> /tmp/rg_marks.txt
kill -INT $REC 2>/dev/null; wait
osascript -e "tell application \"Terminal\" to close window id $WID" >/dev/null 2>&1
ls -la $OUT | awk '{print $5}'; cat /tmp/rg_marks.txt
