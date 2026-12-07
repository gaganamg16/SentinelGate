"""Traffic simulator: realistic humans + four attack styles.

  python -m attack.simulator humans
  python -m attack.simulator botnet     # 150 IPs x 1 req/s  (each IP is UNDER the 100/min limit)
  python -m attack.simulator stealth    # 200 IPs, 1 req / 5 s, rotating browser UAs, expensive endpoints
  python -m attack.simulator credstuff  # 100 IPs, wrong passwords on /api/login
  python -m attack.simulator flood      # 1 IP hammering (the only thing a naive limiter can stop)

Each simulated machine spoofs its source IP with X-Forwarded-For (the gateway runs with SG_TRUST_XFF=1 in the demo).
X-Sim-Role is only a ground-truth label so the dashboard can score the defence; the detector ignores it.
"""
import argparse
import asyncio
import hashlib
import json
import random
import time
from collections import Counter

from common.miniweb import HttpClient

UAS = {
    "chrome": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "firefox": "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "safari": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
}
ORDERS = {
    "chrome": ["host", "connection", "user-agent", "accept", "accept-encoding", "accept-language"],
    "firefox": ["host", "user-agent", "accept", "accept-language", "accept-encoding", "connection"],
    "safari": ["host", "accept", "user-agent", "accept-language", "accept-encoding", "connection"],
}
VALS = {"host": "shop.example.com", "connection": "keep-alive", "accept": "application/json",
        "accept-encoding": "gzip, deflate", "accept-language": "en-IN,en;q=0.9"}
PY_ORDER = ["host", "user-agent", "accept-encoding", "accept", "connection"]   # python-requests style


def browser_headers(kind, ip, role):
    h = [(k.title() if k != "user-agent" else "User-Agent", UAS[kind] if k == "user-agent" else VALS[k])
         for k in ORDERS[kind]]
    return h + [("X-Forwarded-For", ip), ("X-Sim-Role", role)]


def script_headers(ip, role, ua="python-requests/2.31.0"):
    h = [("Host", "shop.example.com")]
    for k in PY_ORDER[1:]:
        h.append(("User-Agent", ua) if k == "user-agent" else (k.title(), VALS[k]))
    return h + [("X-Forwarded-For", ip), ("X-Sim-Role", role)]


def solve(nonce, bits):
    prefix, i = nonce.encode(), 0
    while True:
        if int.from_bytes(hashlib.sha256(prefix + str(i).encode()).digest(), "big") >> (256 - bits) == 0:
            return str(i)
        i += 1


class Sim:
    def __init__(self, port):
        self.http = HttpClient("127.0.0.1", port)
        self.stats = Counter()
        self.loop = asyncio.get_event_loop()

    async def call(self, method, target, headers, body=b"", solver=False):
        try:
            st, _, data = await self.http.request(method, target, headers, body, timeout=12)
        except Exception:
            self.stats["error"] += 1
            return 0
        self.stats[st] += 1
        if st == 429 and solver:
            try:
                ch = json.loads(data)["challenge"]
            except Exception:
                return st
            counter = await self.loop.run_in_executor(None, solve, ch["nonce"], ch["bits"])
            self.stats["pow_solved"] += 1
            st, _, data = await self.http.request(
                method, target, headers + [("X-PoW", f"{ch['nonce']}:{counter}")], body, timeout=12)
            self.stats[st] += 1
        return st


WEIGHTS = [("/api/products", 40), ("/api/search?q=shoes", 25), ("/api/orders", 15), ("/api/ping", 10), ("/api/report", 5)]


async def human(sim, i):
    ip = f"192.168.{i // 200}.{i % 200 + 2}"
    kind = ["chrome", "firefox", "safari"][i % 3]
    hdr = browser_headers(kind, ip, "human")
    user = f"user{i}"
    mean = random.lognormvariate(1.3, 0.5)
    await asyncio.sleep(random.uniform(0, 3))
    body = json.dumps({"user": user, "password": "pw-" + user}).encode()
    await sim.call("POST", "/api/login", hdr + [("Content-Type", "application/json")], body, solver=True)
    paths, w = zip(*WEIGHTS)
    while True:
        await asyncio.sleep(random.gammavariate(1.6, mean / 1.6))
        await sim.call("GET", random.choices(paths, w)[0], hdr, solver=True)


async def bot(sim, ip, interval, jitter, targets, ua_mode, role, method="GET", body_fn=None):
    await asyncio.sleep(random.uniform(0, interval))
    nxt = time.time()
    while True:
        if ua_mode == "browser-rotate":
            hdr = script_headers(ip, role, ua=random.choice(list(UAS.values())))   # fake UA, script header order
        elif ua_mode == "browser-fixed":
            hdr = script_headers(ip, role, ua=UAS["chrome"])
        else:
            hdr = script_headers(ip, role)
        t = random.choice(targets)
        await sim.call(method, t, hdr + ([("Content-Type", "application/json")] if body_fn else []),
                       body_fn().encode() if body_fn else b"")
        nxt += interval * (1 + random.uniform(-jitter, jitter))
        await asyncio.sleep(max(0.0, nxt - time.time()))


async def flood_worker(sim, ip):
    hdr = script_headers(ip, "attack:flood", ua="python-requests/2.31.0")
    while True:
        await sim.call("GET", "/api/search?q=x%d" % random.randint(0, 9999), hdr)


def ip_pool(prefix, n):
    return [f"{prefix}.{(k // 250) % 250}.{k % 250 + 1}" for k in range(n)]


async def reporter(name, sim):
    while True:
        await asyncio.sleep(5)
        print(f"[{name}]", dict(sim.stats), flush=True)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["humans", "flood", "botnet", "stealth", "credstuff"])
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--n", type=int, default=0, help="override number of simulated machines")
    ap.add_argument("--duration", type=float, default=0, help="seconds (0 = until killed)")
    a = ap.parse_args()
    sim = Sim(a.port)
    tasks = [asyncio.create_task(reporter(a.scenario, sim))]
    if a.scenario == "humans":
        tasks += [asyncio.create_task(human(sim, i)) for i in range(a.n or 40)]
    elif a.scenario == "flood":
        tasks += [asyncio.create_task(flood_worker(sim, "203.0.113.7")) for _ in range(a.n or 10)]
    elif a.scenario == "botnet":      # every IP stays well under 100 req/min
        for ip in ip_pool("45.33", a.n or 150):
            tasks.append(asyncio.create_task(bot(
                sim, ip, 1.0, 0.1, ["/api/search?q=a"] * 9 + ["/api/report"], "script", "attack:botnet")))
    elif a.scenario == "stealth":     # low & slow, fake browser UAs, expensive endpoints, tiny jitter
        for ip in ip_pool("103.21", a.n or 200):
            tasks.append(asyncio.create_task(bot(
                sim, ip, 5.0, 0.08, ["/api/search?q=b", "/api/report"], "browser-rotate", "attack:stealth")))
    elif a.scenario == "credstuff":
        pw = ["123456", "password", "qwerty", "letmein", "iloveyou", "admin123"]
        for k, ip in enumerate(ip_pool("185.7", a.n or 100)):
            fn = lambda: json.dumps({"user": f"user{random.randint(0, 39)}", "password": random.choice(pw)})
            tasks.append(asyncio.create_task(bot(
                sim, ip, 2.0, 0.3, ["/api/login"], "browser-fixed", "attack:credstuff", "POST", fn)))
    try:
        if a.duration:
            await asyncio.sleep(a.duration)
        else:
            await asyncio.gather(*tasks)
    finally:
        for t in tasks:
            t.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
