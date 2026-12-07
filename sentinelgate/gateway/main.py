"""SentinelGate - adaptive API gateway.  Run:  python -m gateway.main"""
import asyncio
import json
import os
import sys
import time
from collections import defaultdict, deque
from html import escape

from common.miniweb import HttpClient, Response, Stream, serve

from . import config as C
from . import features as F
from . import fingerprint, pow as powmod
from .engine import ALLOW, BLOCK, CHALLENGE, SHED, TARPIT, Engine
from .metrics import Metrics

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
engine = Engine()
metrics = Metrics()
upstream = HttpClient(C.TARGET_HOST, C.TARGET_PORT)
state = {"mode": "sentinel", "up": {}, "load": 0.0, "started": time.time()}
naive_hits = defaultdict(deque)
sims = {}   # name -> subprocess


def client_ip(req):
    if C.TRUST_XFF and req.headers.get("x-forwarded-for"):
        return req.headers["x-forwarded-for"].split(",")[0].strip()
    return req.peer


async def forward(req, ip):
    hdrs = [("Host", "target"), ("X-Forwarded-For", ip), ("X-Via", "sentinelgate")]
    if req.body:
        hdrs.append(("Content-Type", req.headers.get("content-type", "application/json")))
    try:
        st, _, body = await upstream.request(req.method, req.target, hdrs, req.body, timeout=25)
    except Exception:
        return Response.json({"error": "bad gateway"}, 502)
    return Response(st, body)


async def proxy(req):
    now = time.time()
    ip = client_ip(req)
    role = req.headers.get("x-sim-role", "human")
    path, cost = req.path, F.cost_of(req.path)
    t0 = time.time()
    action, risk, resp, c = ALLOW, 0.0, None, None

    # ============ baseline: the classic fixed limiter (what the problem statement says fails) ============
    if state["mode"] == "naive":
        q = naive_hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= C.NAIVE_LIMIT:
            action, resp = BLOCK, Response.json({"error": "rate limit"}, 429, {"Retry-After": "10"})
        else:
            q.append(now)
    # ============ SentinelGate pipeline ============
    else:
        c = engine.client(ip, now)
        fp, fam, spoof, script = fingerprint.analyze(req.header_names, req.headers.get("user-agent", ""))
        c.fp, c.fam, c.spoof, c.script = fp, fam, spoof, script
        c.n_req += 1
        c.roles[role] += 1
        ev = F.Event(now, path, cost)
        c.events.append(ev)

        proof = req.headers.get("x-pow")
        if proof and powmod.verify(ip, proof, now, C.POW_BITS):
            c.verified_until, c.unanswered = now + C.VERIFY_TTL, 0

        action, delay = engine.decide(c, now, state["load"])
        risk = c.risk
        if action == BLOCK:
            resp = Response.json({"error": "blocked", "ref": f"campaign-{c.campaign}" if c.campaign else "risk"}, 403)
        elif action == SHED:
            resp = Response.json({"error": "busy, retry later"}, 503, {"Retry-After": "5"})
        elif action == CHALLENGE:
            c.unanswered += 1
            resp = Response.json({"error": "challenge_required", "challenge": {
                "nonce": powmod.issue(ip, now), "bits": C.POW_BITS, "header": "X-PoW",
                "how": "find counter so sha256(nonce+counter) has `bits` leading zero bits; send X-PoW: nonce:counter"}},
                429, {"Retry-After": "1"})
        elif not engine.spend(c, cost, now):
            action = "budget"
            resp = Response.json({"error": "cost budget exhausted"}, 429, {"Retry-After": "2"})
        elif action == TARPIT:
            await asyncio.sleep(delay)
        if resp is not None:
            c.n_blocked += 1
        c.last_action = action

    forwarded = resp is None
    if forwarded:
        resp = await forward(req, ip)
        if c is not None:
            ev.up = resp.status
            if 200 <= resp.status < 300:
                c.n_clean += 1
    ms = (time.time() - t0) * 1000
    metrics.record(role, action, resp.status, forwarded, ms, now)
    if action != ALLOW and (action != "tarpit" or hash(ip) % 5 == 0):
        metrics.event(now, ip, action, path, risk, c.reasons[0] if c and c.reasons else "")
    resp.headers["X-Sentinel-Action"] = action
    return resp


# ====================================================================== admin / dashboard
def snapshot():
    now = time.time()
    w = metrics.window(now, 20)
    h_tot = w["h_req"] - w["h_chal"]
    kpi = {
        "legit_served_pct": round(100 * w["h_ok"] / h_tot, 1) if h_tot > 0 else None,
        "attack_reach_pct": round(100 * w["a_fwd"] / w["a_req"], 1) if w["a_req"] > 0 else None,
        "legit_challenged": w["h_chal"], "attack_req": w["a_req"], "legit_req": w["h_req"],
        "legit_lat": round(w["h_lat_sum"] / w["h_lat_n"]) if w["h_lat_n"] else None,
    }
    t = metrics.totals
    return {"mode": state["mode"], "now": now, "kpi": kpi, "series": metrics.series(now),
            "campaigns": engine.campaign_view(), "clients": engine.top_clients(),
            "feed": list(metrics.feed)[-14:][::-1], "upstream": state["up"], "load": round(state["load"], 2),
            "tracked": len(engine.clients), "sims": [n for n, p in sims.items() if p.returncode is None],
            "totals": dict(t), "model": {"train": engine.det.train_size}}


async def stream_gen():
    while True:
        yield json.dumps(snapshot())
        await asyncio.sleep(1.0)


async def start_sim(name):
    if name in sims and sims[name].returncode is None:
        return
    sims[name] = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "attack.simulator", name, "--port", str(C.GATEWAY_PORT), cwd=ROOT,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)


async def stop_sims(only_attacks=False):
    for n, p in list(sims.items()):
        if only_attacks and n == "humans":
            continue
        if p.returncode is None:
            p.terminate()


def report_html():
    t, now = metrics.totals, time.time()
    a_req = t["a_req"] or 1
    rows = "".join(
        f"<tr><td><span class='pill'>#{escape(str(c['id']))}</span></td><td>{c['peak']}</td>"
        f"<td>{c['rate']}</td><td><code>{escape(c['top_path'])}</code></td>"
        f"<td>{c['cv']}</td><td><code>{escape(c['fp'])}</code></td></tr>"
        for c in engine.campaign_view()
    ) or "<tr><td colspan='6' class='empty'>No coordinated campaigns detected yet.</td></tr>"
    inc = "".join(
        f"<li><time>{time.strftime('%H:%M:%S', time.localtime(i['ts']))}</time>"
        f"<span>{escape(i['text'])}</span></li>"
        for i in engine.incidents
    ) or "<li class='empty'>No incidents recorded yet.</li>"
    generated = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))
    reached_pct = 100 * t['a_fwd'] / a_req
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelGate | Incident Report</title>
<style>
:root{{--bg:#090f20;--panel:#121b32;--panel2:#172440;--line:#263858;--text:#e8eefb;--muted:#91a3c5;--green:#35d6a0;--red:#ff657b;--blue:#65a4ff;--amber:#ffc94a}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 Inter,Segoe UI,Arial,sans-serif}}
header{{border-bottom:1px solid var(--line);background:#0d1529;padding:22px max(20px,calc((100% - 1180px)/2));display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap}}
.brand{{font-size:25px;font-weight:800;letter-spacing:-.5px}}.brand span{{color:var(--blue)}}
.sub{{color:var(--muted);font-size:13px;margin-top:2px}}
.actions{{display:flex;gap:10px;flex-wrap:wrap}}
button{{border:1px solid #30466c;background:#1a2948;color:var(--text);padding:10px 15px;border-radius:9px;font-weight:650;cursor:pointer}}
button:hover{{background:#24385f}}
main{{max-width:1180px;margin:28px auto;padding:0 20px 48px}}
.meta{{display:flex;gap:12px;flex-wrap:wrap;align-items:center;color:var(--muted);margin:0 0 22px}}
.status{{display:inline-flex;align-items:center;gap:8px;background:#103b32;border:1px solid #176b55;color:#8af0cb;border-radius:999px;padding:5px 11px;font-size:12px;font-weight:700;text-transform:uppercase}}
.dot{{width:7px;height:7px;background:var(--green);border-radius:50%}}
h1{{font-size:30px;line-height:1.2;margin:0 0 6px}}h2{{font-size:17px;letter-spacing:.04em;text-transform:uppercase;color:#a8b9d9;margin:0 0 16px}}
.section{{margin-top:26px}}
.cards{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}}
.card,.panel{{background:var(--panel);border:1px solid var(--line);border-radius:14px}}
.card{{padding:18px;min-width:0}}.label{{color:var(--muted);font-size:12px}}.value{{font-size:27px;font-weight:800;margin:7px 0 2px;overflow-wrap:anywhere}}.hint{{color:var(--muted);font-size:12px}}
.green{{color:var(--green)}}.red{{color:var(--red)}}.blue{{color:var(--blue)}}.amber{{color:var(--amber)}}
.panel{{padding:20px;overflow:hidden}}
.table-wrap{{overflow-x:auto}}table{{width:100%;border-collapse:collapse;min-width:680px;text-align:left}}
th,td{{padding:12px 13px;border-bottom:1px solid var(--line);white-space:nowrap}}
th{{font-size:12px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.04em}}
tbody tr:last-child td{{border-bottom:0}}tbody tr:hover{{background:#172440}}
.pill{{display:inline-block;background:#263758;color:#cfe0ff;border-radius:6px;padding:3px 8px;font-weight:700}}
code{{font-family:Consolas,monospace;color:#9fc5ff}}
.timeline{{list-style:none;margin:0;padding:0;display:grid;gap:10px}}
.timeline li{{display:grid;grid-template-columns:90px 1fr;gap:14px;padding:12px 14px;background:var(--panel2);border:1px solid var(--line);border-radius:9px}}
.timeline time{{color:var(--blue);font-weight:700;font-variant-numeric:tabular-nums}}
.empty{{color:var(--muted);padding:18px}}
.recommendations{{display:grid;gap:10px;margin:0;padding:0;list-style:none}}
.recommendations li{{padding:12px 14px;background:var(--panel2);border:1px solid var(--line);border-radius:9px}}
.recommendations li:before{{content:'→';color:var(--green);font-weight:800;margin-right:10px}}
footer{{color:var(--muted);font-size:12px;text-align:center;margin-top:30px}}
@media(max-width:850px){{.cards{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
@media(max-width:520px){{header{{padding:18px}}main{{padding:0 14px 32px;margin-top:20px}}.cards{{grid-template-columns:1fr 1fr;gap:9px}}.card{{padding:13px}}.value{{font-size:22px}}h1{{font-size:24px}}.panel{{padding:14px}}.timeline li{{grid-template-columns:1fr;gap:3px}}}}
@media print{{:root{{--bg:#fff;--panel:#fff;--panel2:#f5f7fb;--line:#d8deea;--text:#111827;--muted:#526078}}body{{background:#fff;color:#111}}header{{background:#fff;border-bottom:1px solid #ccc;padding:10px 0}}main{{max-width:none;margin:18px 0;padding:0}}.actions{{display:none}}.card,.panel{{break-inside:avoid;box-shadow:none}}.section{{break-inside:avoid}}}}
</style>
</head>
<body>
<header>
 <div><div class="brand">Sentinel<span>Gate</span></div><div class="sub">Adaptive API shield · Security incident report</div></div>
 <div class="actions"><button onclick="window.print()">Print / Save as PDF</button><button onclick="window.close()">Close report</button></div>
</header>
<main>
 <h1>Incident Report</h1>
 <div class="meta"><span class="status"><i class="dot"></i> Report generated</span><span>{generated}</span><span>Defence mode: <b>{escape(state['mode'].upper())}</b></span></div>
 <section class="section">
  <h2>Incident outcome</h2>
  <div class="cards">
   <div class="card"><div class="label">Attack requests seen</div><div class="value red">{t['a_req']:,}</div><div class="hint">Total simulated attack traffic</div></div>
   <div class="card"><div class="label">Attack requests reaching server</div><div class="value amber">{t['a_fwd']:,}</div><div class="hint">{reached_pct:.1f}% of attack traffic forwarded</div></div>
   <div class="card"><div class="label">Legitimate requests served OK</div><div class="value green">{t['h_ok']:,}</div><div class="hint">{t['h_req']:,} legitimate requests received</div></div>
   <div class="card"><div class="label">Server overload responses</div><div class="value blue">{t['h_503'] + t['a_503']:,}</div><div class="hint">HTTP 503 responses</div></div>
  </div>
 </section>
 <section class="section panel">
  <h2>Detected attack campaigns</h2>
  <div class="table-wrap"><table><thead><tr><th>Campaign ID</th><th>Peak size</th><th>Requests / sec</th><th>Main target</th><th>Timing CV</th><th>Fingerprint</th></tr></thead><tbody>{rows}</tbody></table></div>
 </section>
 <section class="section panel">
  <h2>Incident timeline</h2>
  <ul class="timeline">{inc}</ul>
 </section>
 <section class="section panel">
  <h2>Recommended follow-up</h2>
  <ul class="recommendations">
   <li>Add the campaign fingerprint to the WAF deny list.</li>
   <li>Review per-client cost budgets for expensive endpoints such as <code>/api/search</code> and <code>/api/report</code>.</li>
   <li>Require authentication for sensitive endpoints such as <code>/api/report</code>.</li>
  </ul>
 </section>
 <footer>SentinelGate · Adaptive API protection · Generated from the current demo session</footer>
</main>
</body>
</html>"""


async def admin(req):
    p = req.path
    if p in ("/", "/dashboard"):
        with open(os.path.join(ROOT, "gateway", "static", "dashboard.html"), encoding="utf-8") as f:
            return Response.html(f.read())
    if p == "/_sentinel/stream":
        return Stream(stream_gen())
    if p == "/_sentinel/state":
        return Response.json(snapshot())
    if p == "/_sentinel/report":
        return Response.html(report_html())
    if p == "/_sentinel/mode" and req.method == "POST":
        m = req.json().get("mode")
        if m in ("naive", "sentinel"):
            state["mode"] = m
        return Response.json({"mode": state["mode"]})
    if p == "/_sentinel/reset" and req.method == "POST":
        engine.reset()
        metrics.reset()
        naive_hits.clear()
        return Response.json({"ok": True})
    if p == "/_sentinel/sim" and req.method == "POST":
        name = req.json().get("scenario", "")
        if name == "stop":
            await stop_sims(only_attacks=True)
        elif name == "stopall":
            await stop_sims()
        elif name in ("humans", "flood", "botnet", "stealth", "credstuff"):
            await start_sim(name)
        return Response.json({"ok": True})
    return Response.json({"error": "not found"}, 404)


async def handler(req):
    # The dashboard and its control endpoints can start/stop attack simulations,
    # reset state and change defence modes. Keep them local to avoid exposing
    # administrative controls when the API gateway is reachable over a network.
    if req.path.startswith("/api/"):
        return await proxy(req)
    if req.peer not in ("127.0.0.1", "::1"):
        return Response.json({"error": "admin interface is local-only"}, 403)
    return await admin(req)


async def background():
    tick = 0
    while True:
        await asyncio.sleep(C.TICK)
        now = time.time()
        try:
            engine.tick(now)
        except Exception as e:
            print("[gateway] tick error:", repr(e), flush=True)
        try:
            st, _, body = await upstream.request("GET", "/_stats", timeout=2)
            up = json.loads(body)
            state["up"] = up
            state["load"] = min(1.0, (up["waiting"] + up["inflight"]) / (up["workers"] * 3))
            metrics.sample_upstream(now, up)
        except Exception:
            pass


async def main():
    server = await serve(handler, "0.0.0.0", C.GATEWAY_PORT)
    asyncio.create_task(background())
    print(f"[gateway] SentinelGate on http://localhost:{C.GATEWAY_PORT}/  (dashboard)  -> upstream :{C.TARGET_PORT}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
