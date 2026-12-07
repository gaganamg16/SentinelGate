"""Anomaly model (Isolation Forest) trained on synthetic normal traffic, plus campaign clustering (DBSCAN)."""
import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest

from . import config as C
from . import features as F


class Detector:
    def __init__(self):
        X = F.synthetic_humans()
        self.mu = X.mean(0)
        self.sd = np.maximum(X.std(0), 0.08)
        self.forest = IsolationForest(n_estimators=200, random_state=7).fit(self.z(X))
        s = -self.forest.score_samples(self.z(X))
        self.lo = float(np.percentile(s, 97))   # 97% of normal users score below this -> anomaly 0
        self.hi = self.lo + 0.05                # fully anomalous
        self.train_size = len(X)

    def z(self, X):
        return (np.asarray(X) - self.mu) / self.sd

    def anomaly(self, X):
        """0 = looks human, 1 = clearly robotic"""
        s = -self.forest.score_samples(self.z(X))
        return np.clip((s - self.lo) / (self.hi - self.lo), 0, 1)

    def cluster(self, X):
        """Group clients with near-identical behaviour -> labels (-1 = noise)."""
        Z = np.clip(self.z(X), -6, 6)
        return DBSCAN(eps=C.DBSCAN_EPS, min_samples=C.DBSCAN_MIN).fit_predict(Z)
