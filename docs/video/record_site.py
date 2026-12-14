"""Record the ReadGuard site with a real browser (Playwright) + render title/end cards.
Outputs (in /tmp/rgv): hero.webm, tour.webm, title.png, end.png. No account data appears."""
import asyncio, pathlib, shutil
from playwright.async_api import async_playwright

U = "https://readguard.amplify.app/"
OUT = pathlib.Path("/tmp/rgv"); shutil.rmtree(OUT, ignore_errors=True); OUT.mkdir()
VIEW = {"width": 1920, "height": 1216}
SIZE = {"width": 1920, "height": 1216}

CARD = """<!doctype html><html><head><style>
body{margin:0;width:1920px;height:1216px;display:flex;flex-direction:column;justify-content:center;
padding:0 170px;box-sizing:border-box;background:radial-gradient(ellipse at 20% 30%,#ff990022,transparent 55%),#0f1b2a;
font-family:-apple-system,system-ui,Helvetica,Arial,sans-serif;color:#e9ebed}
.k{font:600 28px ui-monospace,Menlo,monospace;letter-spacing:.08em;color:#ff9900;text-transform:uppercase;margin:0 0 34px}
h1{font-size:112px;line-height:1.02;letter-spacing:-.04em;font-weight:650;margin:0 0 34px}
h1 span{color:#ff9900}
p{font-size:40px;line-height:1.4;color:#b6bec9;margin:0;max-width:1400px}
.row{display:flex;gap:26px;margin-top:56px;flex-wrap:wrap}
.pill{font:600 34px ui-monospace,Menlo,monospace;border:2px solid #5f6b7a;border-radius:16px;padding:18px 28px;color:#e9ebed}
.pill b{color:#ff9900}
.by{position:absolute;bottom:70px;left:170px;font-size:30px;color:#8d99a8}
</style></head><body>{BODY}</body></html>"""

TITLE = CARD.replace("{BODY}", """<p class="k">● ReadGuard · open source · runs on Amazon Bedrock</p>
<h1>Your AI agent reads your AWS account.<br><span>So can an attacker.</span></h1>
<p>ReadGuard finds the orders hidden in your logs, tags and parameters before an AI agent follows them.</p>
<div class="by">Built by Sujal Jethva</div>""")

END = CARD.replace("{BODY}", """<p class="k">Try it now</p>
<h1>Read<span>Guard</span></h1>
<p>29 of 32 LogJack attacks caught · 0 of 10 false alarms · under 1¢ a scan · read-only</p>
<div class="row"><div class="pill"><b>→</b> readguard.amplify.app</div><div class="pill"><b>→</b> github.com/Suju75/readguard</div></div>
<div class="by">Built by Sujal Jethva · MIT license · not affiliated with AWS</div>""")


async def smooth(page, js, ms):
    await page.evaluate(js)
    await page.wait_for_timeout(ms)


async def to(page, sel, ms):
    await smooth(page, f"document.querySelector('{sel}').scrollIntoView({{behavior:'smooth',block:'start'}})", ms)


async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        # cards
        ctx = await b.new_context(viewport=SIZE)
        pg = await ctx.new_page()
        for name, html in (("title", TITLE), ("end", END)):
            await pg.set_content(html); await pg.screenshot(path=str(OUT / f"{name}.png"))
        await ctx.close()

        # segment 1: hero animation, full cycle
        ctx = await b.new_context(viewport=VIEW, record_video_dir=str(OUT / "v1"), record_video_size=SIZE)
        pg = await ctx.new_page()
        await pg.goto(U + "?r=v", wait_until="networkidle")
        await pg.wait_for_timeout(8200)
        await ctx.close()

        # segment 2: tour
        ctx = await b.new_context(viewport=VIEW, record_video_dir=str(OUT / "v2"), record_video_size=SIZE)
        pg = await ctx.new_page()
        await pg.goto(U + "?still&r=v#problem", wait_until="networkidle")
        await pg.wait_for_timeout(4200)
        await to(pg, "#how", 4800)
        await to(pg, "#try", 1600)
        for ex, hold in (("obvious", 3800), ("base64", 3300), ("normal", 2400)):
            await pg.click(f"[data-example='{ex}']")
            await pg.wait_for_timeout(hold)
        await to(pg, "#demo", 2600)
        await smooth(pg, "window.scrollBy({top:620,behavior:'smooth'})", 3200)
        await smooth(pg, "window.scrollBy({top:720,behavior:'smooth'})", 2600)
        await to(pg, "#benchmark", 5200)
        await to(pg, "#open", 2600)
        await ctx.close()
        await b.close()
    for d, name in (("v1", "hero"), ("v2", "tour")):
        f = next((OUT / d).glob("*.webm")); f.rename(OUT / f"{name}.webm")
    print("done", sorted(x.name for x in OUT.iterdir()))

asyncio.run(main())
