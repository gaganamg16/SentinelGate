"""SentinelGate decision engine: per-client state, cost budgets, risk scoring, campaign clustering."""
import time
from collections import Counter, deque

import numpy as np

from . import alerts
from . import config as C
from . import features as F
from .detector import Detector

ALLOW, TARPIT, CHALLENGE, BLOCK, SHED = "allow", "tarpit", "challenge", "block", "shed"


class Client:
    def __init__(self, ip, now):
        self.ip, self.first_seen, self.last_seen = ip, now, now
        self.events = deque(maxlen=600)
        self.tokens, self.refilled = C.BUDGET_CAP, now
        self.fp, self.fam, self.spoof, self.script = "", "", False, False
        self.vec, self.raw, self.anom = None, None, 0.0
        self.campaign = None
        self.risk = 0.0
        self.blocked_until = self.verified_until = 0.0
        self.unanswered = 0            # challenges issued and never solved
        self.n_req = self.n_blocked = self.n_clean = 0
        self.last_action, self.reasons = ALLOW, []
        self.roles = Counter()         # ground-truth label from simulator, DISPLAY ONLY

    def refill(self, now):
        self.tokens = min(C.BUDGET_CAP, self.tokens + (now - self.refilled) * C.BUDGET_REFILL)
        self.refilled = now


class Engine:
    def __init__(self):
        self.det = Detector()
        self.reset()

    def reset(self):
        self.clients = {}
        self.campaigns = {}
        self.camp_fps = {}
        self.next_cid = 1
        self.incidents = []          # human readable timeline for the report

    # ------------------------------------------------------------------ per request
    def client(self, ip, now):
        c = self.clients.get(ip)
        if c is None:
            c = self.clients[ip] = Client(ip, now)
        c.last_seen = now
        return c

    def spend(self, c, cost, now):
        """Cost-based budget: True if the client can afford this request."""
        c.refill(now)
        if c.tokens >= cost:
            c.tokens -= cost
            return True
        c.tokens = 0.0
        return False

    def decide(self, c, now, load):
        """risk -> graduated action. Thresholds tighten as server load rises."""
        if now < c.blocked_until:
            return BLOCK, 0.0
        verified = now < c.verified_until
        r = c.risk * (0.75 if verified else 1.0)
        tighten = 12 * max(0.0, load - 0.4) / 0.6
        t_t, t_c, t_b = C.T_TARPIT - tighten, C.T_CHALLENGE - tighten, C.T_BLOCK - tighten
        trusted = verified or (c.n_clean >= 15 and c.risk < 15)
        if load > 0.8 and not trusted and r >= 20:
            return SHED, 0.0                      # priority lane: protect trusted users first
        if r >= t_b:
            c.blocked_until = now + C.QUARANTINE
            return BLOCK, 0.0
        if r >= t_c and not verified:
            return CHALLENGE, 0.0
        if r >= t_t:
            return TARPIT, 0.4 + 1.6 * min(1.0, (r - t_t) / max(1.0, t_c - t_t))
        return ALLOW, 0.0

    # ------------------------------------------------------------------ detector tick
    def tick(self, now):
        for ip, c in list(self.clients.items()):
            while c.events and now - c.events[0].ts > C.WINDOW:
                c.events.popleft()
            if not c.events and now - c.last_seen > 120:
                del self.clients[ip]
        clients = list(self.clients.values())
        prof = [c for c in clients if len(c.events) >= C.MIN_EVENTS]
        for c in clients:
            c.anom = 0.0
        if prof:
            feats = [F.compute(list(c.events)) for c in prof]
            an = self.det.anomaly(np.array([f[0] for f in feats]))
            for c, (vec, raw), a in zip(prof, feats, an):
                c.vec, c.raw, c.anom = vec, raw, float(a)
        self._cluster([c for c in prof if c.anom >= 0.35], now)
        self._score(clients, now)

    def _cluster(self, cand, now):
        groups = {}
        if len(cand) >= C.DBSCAN_MIN:
            labels = self.det.cluster(np.array([c.vec for c in cand]))
            for c, lab in zip(cand, labels):
                if lab >= 0:
                    groups.setdefault(lab, []).append(c)
        for c in self.clients.values():       # stickiness: stay in campaign while still odd
            if c.campaign and c.anom < 0.2:
                c.campaign = None
        for members in groups.values():
            ips = {c.ip for c in members}
            best, bo = None, 0
            for cid, camp in self.campaigns.items():
                ov = len(ips & camp["ips"])
                if ov > bo:
                    best, bo = cid, ov
            if best is not None and bo >= 0.3 * len(ips):
                cid = best
            else:
                cid = self.next_cid
                self.next_cid += 1
                self.campaigns[cid] = {"id": cid, "ips": set(), "first": now, "peak": 0, "alerted": False}
            camp = self.campaigns[cid]
            camp["ips"] |= ips
            camp["last"] = now
            for c in members:
                c.campaign = cid
        # refresh campaign summaries
        self.camp_fps = {}
        for cid, camp in list(self.campaigns.items()):
            mem = [self.clients[i] for i in camp["ips"] if i in self.clients and self.clients[i].campaign == cid]
            if not mem:
                if now - camp.get("last", now) > 60:
                    del self.campaigns[cid]
                continue
            camp["size"] = len(mem)
            camp["peak"] = max(camp["peak"], len(mem))
            profiled = [c for c in mem if c.raw]
            if profiled:
                camp["rate"] = float(sum(c.raw["rate"] for c in profiled))      # aggregate req/s
                camp["cv"] = float(np.mean([c.raw["cv"] for c in profiled]))
                camp["top_path"] = Counter(c.raw["top_path"] for c in profiled).most_common(1)[0][0]
                camp["err"] = float(np.mean([c.raw["err"] for c in profiled]))
            camp["blocked"] = sum(c.n_blocked for c in mem)
            fps = Counter(c.fp for c in mem)
            fp, n = fps.most_common(1)[0]
            camp["fp"], camp["uas"] = fp, len({c.fam for c in mem})
            outside = sum(1 for c in self.clients.values() if c.fp == fp and c.campaign != cid)
            if n >= 0.7 * len(mem) and outside <= 2:
                self.camp_fps[fp] = cid
            if camp["size"] >= C.DBSCAN_MIN and not camp["alerted"]:
                camp["alerted"] = True
                msg = (f"Campaign #{cid} detected: {camp['size']} clients acting as one "
                       f"(~{camp.get('rate', 0):.1f} req/s, target {camp.get('top_path', '?')}, "
                       f"timing CV {camp.get('cv', 0):.2f})")
                self.incidents.append({"ts": now, "text": msg})
                alerts.notify(msg)

    def _score(self, clients, now):
        for c in clients:
            c.refill(now)
            pressure = min(1.0, max(0.0, (1 - c.tokens / C.BUDGET_CAP - 0.4) / 0.6))
            camp = 1.0 if c.campaign else 0.0
            ign = min(c.unanswered / 5.0, 1.0)
            inst = (100 * (0.40 * c.anom + 0.25 * pressure + 0.35 * camp) + 25 * ign
                    + (55 if c.spoof else 0) + (20 if c.script else 0))
            if len(c.events) < C.MIN_EVENTS and c.fp in self.camp_fps:
                inst = max(inst, 40)                  # newcomer wearing a known campaign's fingerprint
            c.risk = 0.5 * c.risk + 0.5 * min(100.0, inst)
            c.reasons = self._explain(c, pressure) if c.risk >= 20 else []

    def _explain(self, c, pressure):
        r, out = c.raw, []
        if r:
            if r["cv"] < 0.25:
                out.append(f"robotic timing (CV {r['cv']:.2f}, humans ~0.8)")
            if r["top_share"] > 0.85:
                out.append(f"{r['top_share']:.0%} of calls hit {r['top_path']}")
            if r["heavy"] > 0.5:
                out.append(f"{r['heavy']:.0%} expensive calls")
            if r["err"] > 0.5:
                out.append(f"{r['err']:.0%} failed requests (credential stuffing?)")
            if r["rate"] > 1.5:
                out.append(f"{r['rate']:.1f} req/s")
        if pressure > 0.5:
            out.append("cost budget nearly exhausted")
        if c.spoof:
            out.append("User-Agent claims a browser but header order is a script's")
        if c.script:
            out.append("automation User-Agent")
        if c.unanswered >= 2:
            out.append(f"ignored {c.unanswered} proof-of-work challenges")
        if c.campaign:
            out.append(f"member of campaign #{c.campaign}")
        return out

    # ------------------------------------------------------------------ views
    def campaign_view(self):
        rows = []
        for cid, camp in self.campaigns.items():
            if camp.get("size"):
                rows.append({"id": cid, "size": camp["size"], "peak": camp["peak"],
                             "rate": round(camp.get("rate", 0), 1), "cv": round(camp.get("cv", 0), 2),
                             "top_path": camp.get("top_path", ""), "blocked": camp.get("blocked", 0),
                             "fp": camp.get("fp", ""), "err": round(camp.get("err", 0), 2)})
        return sorted(rows, key=lambda r: -r["size"])

    def top_clients(self, n=12):
        cs = sorted(self.clients.values(), key=lambda c: -c.risk)[:n]
        return [{"ip": c.ip, "risk": round(c.risk), "action": c.last_action, "campaign": c.campaign,
                 "reasons": c.reasons[:3], "label": c.roles.most_common(1)[0][0] if c.roles else "?",
                 "reqs": c.n_req} for c in cs if c.risk >= 5]
