"""Per-second metrics for the dashboard. Role labels ('human'/'attack') come from the simulator
header X-Sim-Role and are used ONLY to score the defence - the detector never sees them."""
import time
from collections import Counter, deque


class Metrics:
    def __init__(self):
        self.reset()

    def reset(self):
        self.buckets = {}
        self.totals = Counter()
        self.feed = deque(maxlen=120)

    def _b(self, now):
        sec = int(now)
        b = self.buckets.get(sec)
        if b is None:
            b = self.buckets[sec] = Counter()
            for old in [s for s in self.buckets if s < sec - 240]:
                del self.buckets[old]
        return b

    def record(self, role, action, status, forwarded, latency_ms, now):
        k = "a" if role.startswith("attack") else "h"
        b = self._b(now)
        for d in (b, self.totals):
            d[f"{k}_req"] += 1
            if forwarded:
                d[f"{k}_fwd"] += 1
                if 200 <= status < 300:
                    d[f"{k}_ok"] += 1
                if status == 503:
                    d[f"{k}_503"] += 1
                d[f"{k}_lat_sum"] += latency_ms
                d[f"{k}_lat_n"] += 1
            if action == "challenge":
                d[f"{k}_chal"] += 1
            elif not forwarded:
                d[f"{k}_blk"] += 1
            d[f"act:{k}:{action}"] += 1

    def sample_upstream(self, now, up):
        b = self._b(now)
        b["q"] = up.get("waiting", 0)

    def event(self, now, ip, action, path, risk, note=""):
        self.feed.append({"ts": now, "ip": ip, "action": action, "path": path, "risk": round(risk), "note": note})

    def window(self, now, secs=20):
        agg = Counter()
        for s, b in self.buckets.items():
            if now - secs <= s <= now:
                agg.update({k: v for k, v in b.items() if k != "q"})
        return agg

    def series(self, now, span=90):
        out = []
        for s in range(int(now) - span, int(now)):
            b = self.buckets.get(s, {})
            n = b.get("h_lat_n", 0)
            out.append({"t": s, "h": b.get("h_req", 0), "a": b.get("a_req", 0), "a_fwd": b.get("a_fwd", 0),
                        "lat": round(b.get("h_lat_sum", 0) / n) if n else None,
                        "q": b.get("q", 0), "e503": b.get("h_503", 0) + b.get("a_503", 0)})
        return out
