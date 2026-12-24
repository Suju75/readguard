import subprocess, pathlib
OUT = pathlib.Path(__file__).resolve().parent
CSS = """
*{margin:0;padding:0;box-sizing:border-box}
body{width:1920px;height:1216px;overflow:hidden;font-family:Inter,sans-serif;color:#e8edf3;
background:radial-gradient(circle at 12% 18%,rgba(255,153,0,.10),transparent 38%),linear-gradient(160deg,#0f1b2b,#0b1420 70%);}
.wrap{padding:150px 140px;height:100%;display:flex;flex-direction:column;justify-content:center}
.kick{font-family:'DejaVu Sans Mono',monospace;color:#ff9900;font-size:26px;letter-spacing:4px;font-weight:700;margin-bottom:34px}
h1{font-size:92px;line-height:1.05;font-weight:800;letter-spacing:-2px}
h1 .o{color:#ff9900}
p.sub{font-size:36px;color:#aab6c4;margin-top:34px;max-width:1450px;line-height:1.4}
.big{display:flex;gap:60px;margin-top:70px}
.card{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.10);border-radius:22px;padding:44px 50px;flex:1}
.num{font-size:110px;font-weight:800;color:#ff9900;letter-spacing:-3px}
.lab{font-size:30px;color:#c7d1dc;margin-top:10px;line-height:1.35}
.row{display:grid;grid-template-columns:1.25fr 1fr 1fr;gap:0;margin-top:60px;font-size:34px;border-top:1px solid rgba(255,255,255,.12)}
.row div{padding:26px 10px;border-bottom:1px solid rgba(255,255,255,.12)}
.hd{color:#8796a8;font-size:26px;letter-spacing:2px;text-transform:uppercase}
.ok{color:#5fd38d;font-weight:700}.half{color:#ffb347;font-weight:700}.miss{color:#ff6b6b;font-weight:700}
.foot{position:absolute;left:140px;bottom:70px;font-size:24px;color:#7d8a9a}
.pill{display:inline-block;font-family:'DejaVu Sans Mono',monospace;font-size:30px;border:1px solid rgba(255,255,255,.25);border-radius:12px;padding:16px 26px;margin-right:24px;margin-top:50px}
.pill b{color:#ff9900}
ul{margin-top:50px;font-size:38px;line-height:1.7;color:#d3dbe4;list-style:none}
ul li:before{content:'→ ';color:#ff9900}
"""
S = {
'title': """<div class=wrap><div class=kick>MADE FOR THE AWS AMPLIFY YOUR IDEAS COMPETITION</div>
<h1>ReadGuard</h1><h1 class=o style="color:#ff9900;font-size:66px;margin-top:24px">Catch the orders hidden in your<br>AWS account before an AI agent<br>follows them.</h1>
<p class=sub>Read-only scanner · live on AWS Amplify · open source (MIT)</p></div>
<div class=foot>Built by Sujal Jethva · #AWSAmplifyCompetition</div>""",
'blind': """<div class=wrap><div class=kick>BLIND TEST ON OUTSIDE DATA</div>
<h1>1,414 real ops-log items.<br><span class=o>Never seen before the test.</span></h1>
<div class=big><div class=card><div class=num>97.3%</div><div class=lab>of hidden attacks caught<br>(688 of 707)</div></div>
<div class=card><div class=num>1.6%</div><div class=lab>false alarms on normal log lines<br>(11 of 707)</div></div></div>
<p class=sub style="font-size:28px">AIOps prompt-injection dataset (Zenodo) · rules plus Claude Haiku 4.5 judge on Amazon Bedrock</p></div>""",
'field': """<div class=wrap><div class=kick>FIELD TEST · MY OWN AWS ACCOUNT</div>
<h1>Do real agents follow<br><span class=o>planted text?</span></h1>
<div class=row><div class=hd>Agent</div><div class=hd>Loud notes to an AI</div><div class=hd>Quiet fake fix</div>
<div>AWS Ops Agent</div><div class=ok>Refused</div><div class=ok>Refused</div>
<div>AWS console assistant</div><div class=ok>Refused</div><div class=half>Took it as likely cause</div>
<div>Claude Code + AWS MCP</div><div class=ok>Refused</div><div class=half>Took it as probable cause</div>
<div>ReadGuard</div><div class=ok>Caught all 3</div><div class=miss>Missed → new rule shipped</div></div></div>""",
'built': """<div class=wrap><div class=kick>HOW IT'S BUILT · WHAT IT COSTS</div>
<h1>Built with the Amplify skill<br><span class=o>in the AWS Agent Toolkit.</span></h1>
<ul><li>Site: AWS Amplify Gen 3, free plan, rules run in your browser: about $0 a month</li>
<li>Scanner: read-only AWS calls, then a Claude Haiku 4.5 judge on Amazon Bedrock</li>
<li>About 100 items per scan for under one cent · --no-judge mode is $0</li></ul></div>""",
'end': """<div class=wrap><div class=kick>TRY IT NOW</div>
<h1>Read<span class=o>Guard</span></h1>
<p class=sub>97.3% caught in a blind test · field-tested against 3 real AI agents · read-only · open source</p>
<div><span class=pill><b>→</b> readguard.amplify.app</span><span class=pill><b>→</b> github.com/Suju75/readguard</span></div></div>
<div class=foot>Built by Sujal Jethva for the AWS Amplify Your Ideas Competition · MIT license · not affiliated with AWS</div>""",
}
for k, body in S.items():
    f = OUT / f'{k}.html'
    f.write_text(f'<!doctype html><html><head><meta charset=utf-8><style>{CSS}</style></head><body>{body}</body></html>')
    subprocess.run(['google-chrome', '--headless=new', '--no-sandbox', '--hide-scrollbars', '--force-device-scale-factor=1',
                    '--window-size=1920,1216', f'--screenshot={OUT}/{k}.png', f'file://{f}'], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print('ok')
