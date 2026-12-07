"""Target application: a small e-commerce style API with *finite capacity*.

A pool of 8 workers serves requests; every endpoint holds a worker for a different
amount of time (search/report are expensive). When the wait queue overflows the
server answers 503 - our stand-in for "the attacker crashed the server".
"""
import asyncio
import random
import time
from collections import deque

from common.miniweb import Response, serve

WORKERS = 8
QUEUE_LIMIT = 100
WORK = {"/api/ping": 0.002, "/api/products": 0.01, "/api/login": 0.05,
        "/api/orders": 0.03, "/api/search": 0.12, "/api/report": 0.40}

sem = asyncio.Semaphore(WORKERS)
S = {"waiting": 0, "inflight": 0, "served": 0, "rejected_503": 0}
lat = deque(maxlen=400)  # (ts, ms)


async def handler(req):
    p = req.path
    if p == "/_stats":
        now = time.time()
        recent = [ms for t, ms in lat if now - t < 5]
        return Response.json({**S, "workers": WORKERS, "queue_limit": QUEUE_LIMIT,
                              "avg_latency_ms": round(sum(recent) / len(recent), 1) if recent else 0})
    if p not in WORK:
        return Response.json({"error": "not found"}, 404)
    if S["waiting"] >= QUEUE_LIMIT:
        S["rejected_503"] += 1
        return Response.json({"error": "server overloaded"}, 503)
    t0 = time.time()
    S["waiting"] += 1
    await sem.acquire()
    S["waiting"] -= 1
    S["inflight"] += 1
    try:
        await asyncio.sleep(WORK[p] * random.uniform(0.8, 1.2))
    finally:
        S["inflight"] -= 1
        sem.release()
    S["served"] += 1
    lat.append((time.time(), (time.time() - t0) * 1000))

    if p == "/api/login":
        d = req.json()
        user, pw = str(d.get("user", "")), str(d.get("password", ""))
        if user and pw == "pw-" + user:
            return Response.json({"token": "tok-" + user})
        return Response.json({"error": "invalid credentials"}, 401)
    if p == "/api/search":
        return Response.json({"q": req.query.get("q", ""), "results": [f"item-{random.randint(1, 999)}" for _ in range(5)]})
    if p == "/api/report":
        return Response.json({"rows": [random.random() for _ in range(40)]})
    return Response.json({"ok": True, "endpoint": p})


async def main(port=9000):
    server = await serve(handler, "127.0.0.1", port)
    print(f"[target] listening on :{port} (workers={WORKERS}, queue_limit={QUEUE_LIMIT})", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    import sys
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 9000))
