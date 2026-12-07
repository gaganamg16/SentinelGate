"""Run:  python -m unittest discover tests -v"""
import hashlib
import random
import time
import unittest

import numpy as np

from gateway import features as F
from gateway import fingerprint, pow as powmod
from gateway.detector import Detector


def session(interval, jitter, paths, n, up=200):
    t, ev = 0.0, []
    for _ in range(n):
        p = random.choice(paths)
        ev.append(F.Event(t, p, F.cost_of(p), up))
        t += interval * (1 + random.uniform(-jitter, jitter))
    return F.compute(ev)[0]


class Core(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.det = Detector()

    def test_humans_not_flagged(self):
        a = self.det.anomaly(F.synthetic_humans(200, seed=123))
        self.assertLess((a > 0.5).mean(), 0.08)          # <8% false positives on unseen humans

    def test_robots_flagged(self):
        for args in [(5, .08, ["/api/search", "/api/report"], 9), (1, .1, ["/api/search"], 45),
                     (2, .3, ["/api/login"], 22, 401)]:
            self.assertGreater(self.det.anomaly([session(*args)])[0], 0.8)

    def test_clustering_groups_a_botnet(self):
        X = np.array([session(1, .1, ["/api/search"], 40) for _ in range(30)])
        labels = self.det.cluster(X)
        self.assertGreaterEqual(labels[0], 0)
        self.assertEqual(len(set(labels)), 1)            # all 30 bots form ONE campaign

    def test_pow_roundtrip(self):
        now = time.time()
        nonce = powmod.issue("1.2.3.4", now)
        i = 0
        while int.from_bytes(hashlib.sha256(f"{nonce}{i}".encode()).digest(), "big") >> 240:
            i += 1
        self.assertTrue(powmod.verify("1.2.3.4", f"{nonce}:{i}", now, 16))
        self.assertFalse(powmod.verify("9.9.9.9", f"{nonce}:{i}", now, 16))   # bound to the IP

    def test_ua_spoof_detected(self):
        ua = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/124.0 Safari/537.36"
        self.assertTrue(fingerprint.analyze(["host", "user-agent", "accept-encoding", "accept", "connection"], ua)[2])
        self.assertFalse(fingerprint.analyze(fingerprint.EXPECTED["chrome"], ua)[2])


if __name__ == "__main__":
    unittest.main()
