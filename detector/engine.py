"""Scoring engine: loads the portable model bundle and applies the frozen-threshold decision rule
(eq. 3.4–3.8 of the report).  Shared by the streaming detector and the Flask API."""
from __future__ import annotations
import json, os, sqlite3, threading, time
from collections import deque
import numpy as np
import xgboost as xgb
from .ae_numpy import NumpyAE

class Engine:
    def __init__(self, model_dir="models", mode="HYB-AE+XGB", db_path="data/alerts.sqlite", explain=True):
        self.cfg = json.load(open(os.path.join(model_dir, "config.json")))
        self.features = self.cfg["features"]; self.mode = mode
        self.xgb = xgb.XGBClassifier(); self.xgb.load_model(os.path.join(model_dir, "xgb.json"))
        self.ae = NumpyAE(os.path.join(model_dir, "ae.npz"))
        self.ref = np.array(self.cfg["ae_ref_quantiles"], dtype=np.float32)
        self.tau = float(self.cfg["tau"][mode])
        self.explainer = None
        if explain:
            try:
                import shap; self.explainer = shap.TreeExplainer(self.xgb)
            except Exception: self.explainer = None
        self.lat = deque(maxlen=2000); self.n_windows = 0; self.n_alerts = 0; self.started = time.time()
        self.lock = threading.Lock(); self.db_path = db_path; self._init_db()

    # ---- scoring --------------------------------------------------------------------------
    def u_ae(self, s): return np.searchsorted(self.ref, s, side="right") / len(self.ref)      # eq. 3.6
    def scores(self, X: np.ndarray) -> dict:
        X = np.asarray(X, dtype=np.float32).reshape(-1, len(self.features))
        p = self.xgb.predict_proba(X)[:, 1]; s_ae = self.ae.score(X); u = self.u_ae(s_ae)
        return {"XGB": p, "AE": s_ae, "AE_pct": u, "HYB-AE+XGB": np.maximum(u, p)}             # eq. 3.7
    def decide(self, X: np.ndarray, explain_top=5) -> list[dict]:
        t0 = time.perf_counter(); sc = self.scores(X); lat = (time.perf_counter() - t0) * 1000 / max(len(X), 1)
        out = []
        for i in range(len(sc["XGB"])):
            s = float(sc[self.mode][i]); alert = bool(s >= self.tau)
            r = {"ts": time.time(), "score": s, "tau": self.tau, "alert": alert, "p_xgb": float(sc["XGB"][i]), "ae_pct": float(sc["AE_pct"][i]), "latency_ms": lat, "mode": self.mode}
            if alert and self.explainer is not None and explain_top:
                sv = self.explainer.shap_values(X[i:i + 1])[0]; idx = np.argsort(-np.abs(sv))[:explain_top]
                r["explanation"] = [{"feature": self.features[j], "shap": float(sv[j]), "value": float(X[i, j])} for j in idx]
            out.append(r)
        with self.lock:
            self.lat.append(lat); self.n_windows += len(out); self.n_alerts += sum(r["alert"] for r in out)
        return out

    # ---- persistence & metrics -------------------------------------------------------------
    def _init_db(self):
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        with sqlite3.connect(self.db_path) as c:
            c.execute("CREATE TABLE IF NOT EXISTS events (ts REAL, mode TEXT, score REAL, tau REAL, alert INTEGER, p_xgb REAL, ae_pct REAL, latency_ms REAL, explanation TEXT, source TEXT)")
    def log(self, rows: list[dict], source="live"):
        with sqlite3.connect(self.db_path) as c:
            c.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)", [(r["ts"], r["mode"], r["score"], r["tau"], int(r["alert"]), r["p_xgb"], r["ae_pct"], r["latency_ms"], json.dumps(r.get("explanation", [])), source) for r in rows])
    def recent_alerts(self, n=50):
        with sqlite3.connect(self.db_path) as c:
            cur = c.execute("SELECT ts, mode, score, tau, p_xgb, ae_pct, latency_ms, explanation, source FROM events WHERE alert=1 ORDER BY ts DESC LIMIT ?", (n,))
            return [dict(zip(["ts", "mode", "score", "tau", "p_xgb", "ae_pct", "latency_ms", "explanation", "source"], r)) | {"explanation": json.loads(r[7])} for r in cur]
    def metrics(self) -> dict:
        with self.lock:
            lat = np.array(self.lat) if self.lat else np.array([0.0])
            return {"mode": self.mode, "tau": self.tau, "uptime_s": time.time() - self.started, "windows": self.n_windows, "alerts": self.n_alerts,
                    "alert_rate": self.n_alerts / max(self.n_windows, 1), "latency_ms_mean": float(lat.mean()), "latency_ms_p99": float(np.percentile(lat, 99)), "cpu_temp_c": cpu_temp()}
    def refreeze(self, benign_X: np.ndarray, alpha=None) -> float:
        """Re-freeze tau on a locally collected benign window set (eq. 3.4) — call only on traffic confirmed benign."""
        alpha = alpha or self.cfg["alpha"]; s = self.scores(benign_X)[self.mode]; self.tau = float(np.quantile(s, 1 - alpha)); return self.tau

def cpu_temp():
    try: return int(open("/sys/class/thermal/thermal_zone0/temp").read()) / 1000.0
    except Exception: return None
