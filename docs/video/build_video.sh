#!/bin/zsh
# Assemble the demo: title card, hero animation, terminal (scan wait cut), site tour, end card.
# Inputs: /tmp/rgv/{title.png,end.png,hero.webm,tour.webm} from record_site.py, /tmp/rg_term.mov from record_term.sh
set -e
cd /tmp/rgv
A_START=0.4; A_LEN=12.99      # terminal up to the scan command being typed
B_START=36.97; B_LEN=5.85     # terminal from scan results to the end (24.5 s of waiting removed)
V="fps=30,format=yuv420p"; ENC=(-c:v libx264 -preset veryfast -crf 20 -an); TC="crop=3024:1914:0:50,scale=1920:1216"
ffmpeg -loglevel error -y -loop 1 -t 3.5 -i title.png -vf "$V,fade=in:st=0:d=0.5,fade=out:st=3.0:d=0.5" $ENC s1.mp4
ffmpeg -loglevel error -y -i hero.webm -t 9 -vf "$V,fade=in:st=0:d=0.3,fade=out:st=8.6:d=0.4" $ENC s2.mp4
ffmpeg -loglevel error -y -i /tmp/rg_term.mov -ss $A_START -t $A_LEN -vf "$TC,$V,fade=in:st=0:d=0.3" $ENC s3a.mp4
ffmpeg -loglevel error -y -i /tmp/rg_term.mov -ss $B_START -t $B_LEN -vf "$TC,$V" $ENC s3b.mp4
ffmpeg -loglevel error -y -ss 0.6 -i tour.webm -vf "$V,fade=in:st=0:d=0.4" $ENC s4.mp4
ffmpeg -loglevel error -y -loop 1 -t 4.5 -i end.png -vf "$V,fade=in:st=0:d=0.5" $ENC s5.mp4
printf "file s1.mp4\nfile s2.mp4\nfile s3a.mp4\nfile s3b.mp4\nfile s4.mp4\nfile s5.mp4\n" > list.txt
ffmpeg -loglevel error -y -f concat -safe 0 -i list.txt -c copy -movflags +faststart ~/projects/readguard/docs/readguard-demo.mp4
ffprobe -v error -show_entries format=duration,size -of csv=p=0 ~/projects/readguard/docs/readguard-demo.mp4
