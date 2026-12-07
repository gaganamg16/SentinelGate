"""Behavioural feature extraction + synthetic 'normal human' traffic for model bootstrapping."""
import math
import random
from collections import Counter

import numpy as np

COST = {"/api/ping": 1, "/api/products": 2, "/api/login": 5, "/api/orders": 8,
        "/api/search": 20, "/api/report": 40}
HEAVY = 20
NAMES = ["log_rate", "log_cost_rate", "timing_cv", "endpoint_entropy", "heavy_ratio", "error_ratio"]


def cost_of(path: str) -> int:
    return COST.get(path, 3)


class Event:
    __slots__ = ("ts", "path", "cost", "up")

    def __init__(self, ts, path, cost, up=None):
        self.ts, self.path, self.cost, self.up = ts, path, cost, up


def compute(events):
    """events (time-ordered) -> (vector for ML, raw dict for humans/explanations)"""
    n = len(events)
    ts = np.fromiter((e.ts for e in events), float, n)
    span = max(ts[-1] - ts[0], 5.0)
    rate = n / span
    cost_rate = sum(e.cost for e in events) / span
    dt = np.diff(ts)
    cv = float(dt.std() / (dt.mean() + 1e-3)) if len(dt) >= 2 else 1.0
    cv = min(cv, 3.0)
    cnt = Counter(e.path for e in events)
    probs = [c / n for c in cnt.values()]
    ent = -sum(p * math.log2(p) for p in probs) / math.log2(len(COST))
    heavy = sum(1 for e in events if e.cost >= HEAVY) / n
    known = [e for e in events if e.up is not None]
    err = sum(1 for e in known if 400 <= e.up < 500) / len(known) if known else 0.0
    top_path, top_n = cnt.most_common(1)[0]
    raw = dict(rate=rate, cost_rate=cost_rate, cv=cv, entropy=ent, heavy=heavy, err=err,
               top_path=top_path, top_share=top_n / n, n=n)
    vec = [math.log1p(rate), math.log1p(cost_rate), cv, ent, heavy, err]
    return vec, raw


# ---------------------------------------------------------------- synthetic humans
_WEIGHTS = {"/api/products": 40, "/api/search": 25, "/api/orders": 15, "/api/ping": 10,
            "/api/login": 5, "/api/report": 5}


def synthetic_humans(n=600, seed=7):
    """Generate profiles of ordinary users (irregular think-time, mixed endpoints)."""
    rng = random.Random(seed)
    paths = list(_WEIGHTS)
    out = []
    for _ in range(n):
        mean_think = math.exp(rng.gauss(math.log(4.0), 0.55))        # 1.5 .. 12 s typical
        shape = rng.uniform(1.0, 2.5)
        w = [_WEIGHTS[p] * rng.uniform(0.3, 1.8) for p in paths]       # personal taste
        t, evs = rng.uniform(0, 5), []
        while t < 45:
            p = rng.choices(paths, w)[0]
            up = 401 if (p == "/api/login" and rng.random() < 0.08) else 200
            evs.append(Event(t, p, cost_of(p), up))
            t += rng.gammavariate(shape, mean_think / shape)
        if len(evs) >= 5:
            out.append(compute(evs)[0])
    return np.array(out)
