#!/usr/bin/env python3
"""Train XGB + AE with the research protocol and export a portable model bundle:
   models/xgb.json, models/ae.npz, models/config.json (frozen thresholds, percentile reference).
Usage: python3 detector/train_export.py --data data/bench_data.npz --out models/"""
import argparse, json, os, time, numpy as np
import xgboost as xgb
from sklearn.neural_network import MLPRegressor
p = argparse.ArgumentParser(); p.add_argument("--data", default="data/bench_data.npz"); p.add_argument("--out", default="models"); p.add_argument("--alpha", type=float, default=0.01)
a = p.parse_args(); os.makedirs(a.out, exist_ok=True)
D = np.load(a.data, allow_pickle=True); Xtr, ytr, Xval, Xte, yte = D["Xtr"].astype(np.float32), D["ytr"], D["Xval"].astype(np.float32), D["Xte"].astype(np.float32), D["yte"]
cols = [str(c) for c in D["cols"]]
# ---- XGBoost (Table 3.6)
t = time.time(); xg = xgb.XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, tree_method="hist", random_state=0).fit(Xtr, ytr)
xg.save_model(os.path.join(a.out, "xgb.json")); print(f"XGB fitted in {time.time()-t:.1f}s")
# ---- Autoencoder on benign only (eq. 3.3 / 2.8)
ben = Xtr[ytr == 0]; L = np.log1p(np.abs(ben)); mu, sd = L.mean(0), L.std(0) + 1e-6
prep = lambda X: np.clip((np.log1p(np.abs(X)) - mu) / sd, -10, 10).astype(np.float32)
t = time.time(); ae = MLPRegressor(hidden_layer_sizes=(32, 8, 32), activation="relu", solver="adam", learning_rate_init=1e-3, batch_size=512, max_iter=40, early_stopping=True, validation_fraction=0.1, n_iter_no_change=5, random_state=0).fit(prep(ben), prep(ben))
print(f"AE fitted in {time.time()-t:.1f}s")
np.savez(os.path.join(a.out, "ae.npz"), **{f"W{i}": w.astype(np.float32) for i, w in enumerate(ae.coefs_)}, **{f"b{i}": b.astype(np.float32) for i, b in enumerate(ae.intercepts_)}, mu=mu.astype(np.float32), sd=sd.astype(np.float32))
# ---- freeze thresholds on benign validation (eq. 3.4) and AE percentile reference (eq. 3.6)
import sys; sys.path.insert(0, os.path.dirname(__file__)); from ae_numpy import NumpyAE
nae = NumpyAE(os.path.join(a.out, "ae.npz"))
s_xgb_v = xg.predict_proba(Xval)[:, 1]; s_ae_v = nae.score(Xval)
ref = np.sort(s_ae_v); u_v = np.searchsorted(ref, s_ae_v, side="right") / len(ref)
h_v = np.maximum(u_v, s_xgb_v)
cfg = {"features": cols, "alpha": a.alpha, "rate_index": cols.index("Rate"),
       "tau": {"XGB": float(np.quantile(s_xgb_v, 1 - a.alpha)), "AE": float(np.quantile(s_ae_v, 1 - a.alpha)), "HYB-AE+XGB": float(np.quantile(h_v, 1 - a.alpha))},
       "ae_ref_quantiles": np.quantile(ref, np.linspace(0, 1, 1001)).tolist(),   # compact empirical CDF (1001 points)
       "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "n_train": int(len(Xtr)), "n_val_benign": int(len(Xval))}
# ---- fidelity on the test sample
from sklearn.metrics import roc_auc_score
def u_of(s): q = np.array(cfg["ae_ref_quantiles"]); return np.searchsorted(q, s, side="right") / len(q)
s_x = xg.predict_proba(Xte)[:, 1]; s_a = nae.score(Xte); s_h = np.maximum(u_of(s_a), s_x)
rep = {}
for name, s in [("XGB", s_x), ("AE", s_a), ("HYB-AE+XGB", s_h)]:
    pred = s >= cfg["tau"][name]; rep[name] = {"auroc": round(float(roc_auc_score(yte, s)), 4), "recall_at_tau": round(float(pred[yte == 1].mean()), 4), "fpr_at_tau": round(float(pred[yte == 0].mean()), 4)}
cfg["fidelity_test_sample"] = rep; json.dump(cfg, open(os.path.join(a.out, "config.json"), "w"), indent=1)
print(json.dumps(rep, indent=1)); print("bundle written to", a.out)
