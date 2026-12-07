"""Head-to-head: naive 100 req/min limiter vs SentinelGate under each attack.

   python benchmark.py                      # all scenarios, 70 s each per mode
   python benchmark.py --duration 50 --scenarios botnet,stealth
"""
import argparse
import asyncio
import json
import os
import subprocess
import sys
import time

from common.miniweb import HttpClient

ROOT = os.path.dirname(os.path.abspath(__file__))
PORT = 18080


async def post(c, path, obj):
    await c.request("POST", path, [("Host", "x"), ("Content-Type", "application/json")], json.dumps(obj).encode())


async def run_case(c, mode, scenario, duration):
    await post(c, "/_sentinel/reset", {})
    await post(c, "/_sentinel/mode", {"mode": mode})
    await post(c, "/_sentinel/sim", {"scenario": "humans"})
    await asyncio.sleep(8)                         # humans warm up first
    await post(c, "/_sentinel/reset", {})          # score only the attack period
    await post(c, "/_sentinel/mode", {"mode": mode})
    await post(c, "/_sentinel/sim", {"scenario": scenario})
    await asyncio.sleep(duration)
    _, _, body = await c.request("GET", "/_sentinel/state", [("Host", "x")])
    s = json.loads(body)
    await post(c, "/_sentinel/sim", {"scenario": "stopall"})
    await asyncio.sleep(3)
    t = s["totals"]
    g = lambda k: t.get(k, 0)
    return {
        "attack_reach_pct": 100 * g("a_fwd") / max(1, g("a_req")),
        "legit_ok_pct": 100 * g("h_ok") / max(1, g("h_req") - g("h_chal")),
        "legit_blocked": g("h_blk"), "legit_challenged": g("h_chal"),
        "legit_503": g("h_503"), "campaigns": len(s["campaigns"]),
        "peak_queue": max(x["q"] for x in s["series"]),
        "legit_lat": s["kpi"]["legit_lat"],
    }


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=int, default=70)
    ap.add_argument("--scenarios", default="flood,botnet,stealth,credstuff")
    a = ap.parse_args()
    env = dict(os.environ, SG_PORT=str(PORT), SG_TARGET_PORT="19000", PYTHONUNBUFFERED="1")
    procs = [subprocess.Popen([sys.executable, "-m", "target_app.server", "19000"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL),
             subprocess.Popen([sys.executable, "-m", "gateway.main"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL)]
    await asyncio.sleep(5)
    c = HttpClient("127.0.0.1", PORT)
    rows = []
    try:
        for sc in a.scenarios.split(","):
            for mode in ("naive", "sentinel"):
                print(f"... {sc} / {mode}", flush=True)
                r = await run_case(c, mode, sc, a.duration)
                rows.append((sc, mode, r))
    finally:
        for p in procs:
            p.terminate()
    print(f"\n{'attack':10} {'defence':9} {'attack->server':>15} {'legit served':>13} {'legit blocked':>14} {'503s':>6} {'peak queue':>11} {'campaigns':>10}")
    for sc, mode, r in rows:
        print(f"{sc:10} {mode:9} {r['attack_reach_pct']:14.1f}% {r['legit_ok_pct']:12.1f}% {r['legit_blocked']:14d} "
              f"{r['legit_503']:6d} {r['peak_queue']:11d} {r['campaigns']:10d}")


if __name__ == "__main__":
    asyncio.run(main())
