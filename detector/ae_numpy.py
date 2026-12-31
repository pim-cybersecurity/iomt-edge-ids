"""Dependency-light Autoencoder inference (numpy only).
Weights are exported from the scikit-learn MLPRegressor trained in the research (45-32-8-32-45, ReLU)."""
import json, numpy as np

class NumpyAE:
    def __init__(self, path):
        z = np.load(path, allow_pickle=False)
        self.W = [z[f"W{i}"] for i in range(4)]; self.b = [z[f"b{i}"] for i in range(4)]
        self.mu, self.sd = z["mu"], z["sd"]
    def prep(self, X):                                   # eq. 3.3 of the report
        return np.clip((np.log1p(np.abs(X)) - self.mu) / self.sd, -10, 10).astype(np.float32)
    def score(self, X, preprocessed=False):              # eq. 2.9: mean squared reconstruction error
        h = X if preprocessed else self.prep(X)
        x0 = h
        for i in range(4):
            h = h @ self.W[i] + self.b[i]
            if i < 3: h = np.maximum(h, 0.0)
        return ((h - x0) ** 2).mean(axis=1)
