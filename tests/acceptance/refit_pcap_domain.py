#!/usr/bin/env python3
"""AT2 follow-up: refit the detector on windows produced by the gateway's own extractor (pcap domain).

Why: AT1 shows that several CICIoMT2024 CSV features (Rate, Header_Length, Number, Weight, IAT ...) follow undocumented
conventions of the CIC extractor, so a model trained on the CSVs flags almost everything when fed with our live features.
The report's protocol (Table 3.5 / eq. 3.4) therefore has to be re-run in the pcap domain before deployment:
  * windows = 10-packet aggregates from the pcaps (same granularity as the CSVs)
  * temporal split inside every file: first 60 % -> train, last 40 % -> test (no window appears on both sides)
  * benign validation (20 % of benign-train) freezes tau at alpha = 1 % (eq. 3.4); HYB = max(u_AE, p_XGB) (eq. 3.7)
  * LOTO: leave one attack TYPE out of training, score it at the same tau -> zero-day recall
Outputs models_pcap/{xgb.json, ae.npz, config.json} and results/<out>/at2_pcap_domain.json.
"""
from __future__ import annotations
import argparse, json, os, sys, time
import numpy as np, xgboost as xgb
from sklearn.neural_network import MLPRegressor
from sklearn.metrics import roc_auc_score
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_at import windows_of, host_info
from detector.features import FEATURES
from detector.ae_numpy import NumpyAE

TYPES = {"ARP_Spoofing_test": "ARP_Spoofing", "MQTT-Malformed_Data_test": "MQTT-Malformed", "MQTT-DoS-Connect_Flood_test": "MQTT-DoS", "MQTT-DDoS-Connect_Flood_test": "MQTT-DDoS",
         "MQTT-DoS-Publish_Flood_test": "MQTT-DoS", "Recon-Port_Scan_test": "Recon", "Recon-OS_Scan_test": "Recon", "Recon-VulScan_test": "Recon", "Recon-Ping_Sweep_test": "Recon",
         "TCP_IP-DoS-SYN_test": "DoS", "TCP_IP-DoS-UDP_test": "DoS", "TCP_IP-DoS-ICMP_test": "DoS", "TCP_IP-DoS-TCP_test": "DoS",
         "TCP_IP-DDoS-SYN_test": "DDoS", "TCP_IP-DDoS-UDP1_test": "DDoS", "TCP_IP-DDoS-ICMP1_test": "DDoS", "TCP_IP-DDoS-TCP_test": "DDoS"}

def fit_bundle(Xtr, ytr, Xval_benign, alpha=0.01, seed=0):
    xg = xgb.XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8, tree_method="hist", random_state=seed, n_jobs=2).fit(Xtr, ytr)
    ben = Xtr[ytr == 0]; L = np.log1p(np.abs(ben)); mu, sd = L.mean(0), L.std(0) + 1e-6
    prep = lambda X: np.clip((np.log1p(np.abs(X)) - mu) / sd, -10, 10).astype(np.float32)
    ae = MLPRegressor(hidden_layer_sizes=(32, 8, 32), activation="relu", solver="adam", learning_rate_init=1e-3, batch_size=512, max_iter=40, early_stopping=True, validation_fraction=0.1, n_iter_no_change=5, random_state=seed).fit(prep(ben), prep(ben))
    W = [w.astype(np.float32) for w in ae.coefs_]; B = [b.astype(np.float32) for b in ae.intercepts_]
    def ae_score(X):
        h = prep(X); x0 = h
        for i in range(4):
            h = h @ W[i] + B[i]
            if i < 3: h = np.maximum(h, 0.0)
        return ((h - x0) ** 2).mean(axis=1)
    s_ae_v = ae_score(Xval_benign); ref = np.sort(s_ae_v); u = lambda s: np.searchsorted(ref, s, side="right") / len(ref)
    p_v = xg.predict_proba(Xval_benign)[:, 1]; h_v = np.maximum(u(s_ae_v), p_v)
    tau = {"XGB": float(np.quantile(p_v, 1 - alpha)), "AE": float(np.quantile(s_ae_v, 1 - alpha)), "HYB-AE+XGB": float(np.quantile(h_v, 1 - alpha))}
    def scores(X):
        p = xg.predict_proba(X)[:, 1]; s = ae_score(X); return {"XGB": p, "AE": s, "HYB-AE+XGB": np.maximum(u(s), p)}
    return dict(xg=xg, W=W, B=B, mu=mu, sd=sd, ref=ref, tau=tau, scores=scores)

def evaluate(bundle, Xte, yte, groups):
    out = {}
    sc = bundle["scores"](Xte)
    for m in ["XGB", "AE", "HYB-AE+XGB"]:
        s = sc[m]; pred = s >= bundle["tau"][m]
        per = {g: float(pred[(yte == 1) & (groups == g)].mean()) for g in sorted(set(groups[yte == 1]))}
        out[m] = {"auroc": float(roc_auc_score(yte, s)), "recall_micro": float(pred[yte == 1].mean()), "recall_macro_by_type": float(np.mean(list(per.values()))), "fpr": float(pred[yte == 0].mean()), "recall_by_type": per, "tau": bundle["tau"][m]}
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--pcaps", required=True); ap.add_argument("--out", default="results/at_x86"); ap.add_argument("--models-out", default="models_pcap"); ap.add_argument("--limit", type=int, default=20000)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True); os.makedirs(a.models_out, exist_ok=True)
    t0 = time.time(); X_tr, y_tr, g_tr, X_te, y_te, g_te, files = [], [], [], [], [], [], {}
    for name in ["Benign_test"] + list(TYPES):
        p = os.path.join(a.pcaps, name + ".200k.pcap")
        if not os.path.exists(p): continue
        X = windows_of(p, limit=a.limit); n = len(X); k = int(0.6 * n); lab = 0 if name.startswith("Benign") else 1; typ = TYPES.get(name, "Benign")
        X_tr.append(X[:k]); y_tr += [lab] * k; g_tr += [typ] * k; X_te.append(X[k:]); y_te += [lab] * (n - k); g_te += [typ] * (n - k); files[name] = n
    X_tr = np.vstack(X_tr); y_tr = np.array(y_tr); g_tr = np.array(g_tr); X_te = np.vstack(X_te); y_te = np.array(y_te); g_te = np.array(g_te)
    # benign validation = last 20 % of benign-train windows (temporal)
    bi = np.where(y_tr == 0)[0]; nv = int(0.2 * len(bi)); vi = bi[-nv:]; mask = np.ones(len(y_tr), bool); mask[vi] = False
    Xval = X_tr[vi]; Xfit, yfit, gfit = X_tr[mask], y_tr[mask], g_tr[mask]
    R = {"host": host_info(), "window_packets": 10, "files_windows": files, "n_train": int(len(yfit)), "n_val_benign": int(len(Xval)), "n_test": int(len(y_te)), "n_test_benign": int((y_te == 0).sum()), "extract_seconds": time.time() - t0}
    t = time.time(); B = fit_bundle(Xfit, yfit, Xval); R["fit_seconds"] = time.time() - t
    R["temporal_holdout"] = evaluate(B, X_te, y_te, g_te)
    print("temporal holdout:", {m: (round(v["recall_macro_by_type"], 3), round(v["fpr"], 4)) for m, v in R["temporal_holdout"].items()})
    # LOTO (zero-day): leave one attack type out of training
    loto = {}
    for typ in sorted(set(gfit[yfit == 1])):
        keep = gfit != typ; Bt = fit_bundle(Xfit[keep], yfit[keep], Xval)
        sc = Bt["scores"](X_te[(y_te == 1) & (g_te == typ)])
        loto[typ] = {m: float((sc[m] >= Bt["tau"][m]).mean()) for m in ["XGB", "AE", "HYB-AE+XGB"]}
        print("LOTO", typ, loto[typ])
    R["loto_zero_day_recall"] = loto; R["loto_macro"] = {m: float(np.mean([v[m] for v in loto.values()])) for m in ["XGB", "AE", "HYB-AE+XGB"]}
    # export bundle for the gateway (same format as models/)
    B["xg"].save_model(os.path.join(a.models_out, "xgb.json"))
    np.savez(os.path.join(a.models_out, "ae.npz"), **{f"W{i}": w for i, w in enumerate(B["W"])}, **{f"b{i}": b for i, b in enumerate(B["B"])}, mu=B["mu"].astype(np.float32), sd=B["sd"].astype(np.float32))
    cfg = {"features": FEATURES, "alpha": 0.01, "rate_index": FEATURES.index("Rate"), "tau": B["tau"], "ae_ref_quantiles": np.quantile(B["ref"], np.linspace(0, 1, 1001)).tolist(),
           "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "n_train": int(len(yfit)), "n_val_benign": int(len(Xval)), "domain": "pcap windows (gateway extractor, 10 packets)", "fidelity_temporal_holdout": {m: {k: v[k] for k in ["auroc", "recall_micro", "fpr"]} for m, v in R["temporal_holdout"].items()}}
    json.dump(cfg, open(os.path.join(a.models_out, "config.json"), "w"), indent=1)
    R["finished"] = time.strftime("%Y-%m-%d %H:%M:%S"); json.dump(R, open(os.path.join(a.out, "at2_pcap_domain.json"), "w"), indent=1)
    print("written", a.out, a.models_out)
