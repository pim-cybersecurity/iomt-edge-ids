#!/usr/bin/env python3
"""AT4 soak test: run API + detector continuously and sample resource/latency/alert statistics.

Traffic: benign windows at ~1,000 pps with a 60-second attack burst (SYN flood + MQTT connect flood + port scan) every
10 minutes, replayed from the staged CICIoMT2024 pcap slices through the real extractor + engine (SHAP on).
Samples every 30 s: RSS (MB), CPU %, windows, alerts, decide-latency p99, API /health round-trip, errors.
Usage: python3 tests/acceptance/soak.py --pcaps <dir> --minutes 60 --model-dir models_pcap --out results/at_x86
The 72 h figure of Appendix ฉ is NOT reached here; the run length is recorded in the output.
"""
from __future__ import annotations
import argparse, json, os, resource, sys, threading, time, urllib.request
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_at import iter_packets, host_info
from detector.features import WindowFeatureExtractor
from detector.api import create_app

def rss_mb():
    try: return int([l for l in open("/proc/self/status") if l.startswith("VmRSS")][0].split()[1]) / 1024
    except Exception: return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--pcaps", required=True); ap.add_argument("--minutes", type=float, default=60); ap.add_argument("--model-dir", default="models_pcap"); ap.add_argument("--out", default="results/at_x86"); ap.add_argument("--pps", type=int, default=1000); ap.add_argument("--port", type=int, default=5077)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    app = create_app(a.model_dir, "HYB-AE+XGB", os.path.join(a.out, "soak_alerts.sqlite")); eng = app.config["ENGINE"]
    threading.Thread(target=lambda: app.run(host="127.0.0.1", port=a.port, threaded=True, use_reloader=False), daemon=True).start(); time.sleep(2)
    load = lambda n, lim: [p for i, p in zip(range(lim), iter_packets(os.path.join(a.pcaps, n + ".200k.pcap")))]
    benign = load("Benign_test", 200000); attack = load("TCP_IP-DoS-SYN_test", 20000) + load("MQTT-DoS-Connect_Flood_test", 20000) + load("Recon-Port_Scan_test", 20000)
    fx = WindowFeatureExtractor(window_seconds=1e9, window_packets=10)
    log = open(os.path.join(a.out, "soak_samples.csv"), "w"); log.write("t_min,phase,rss_mb,cpu_pct,windows,alerts,alert_rate_phase,decide_p99_ms,api_ms,api_ok,errors\n"); log.flush()
    t0 = time.perf_counter(); end = t0 + a.minutes * 60; dt = 1.0 / a.pps; i = 0; bi = ai = 0; errors = 0
    lat = []; ph_win = ph_alert = 0; last_sample = t0; cpu0 = time.process_time(); phases = []
    samples = []
    while True:
        now = time.perf_counter()
        if now >= end: break
        minute = (now - t0) / 60; phase = "attack" if (minute % 10) >= 9 else "benign"           # last minute of every 10 = attack burst
        if phase == "attack": p = attack[ai % len(attack)]; ai += 1
        else: p = benign[bi % len(benign)]; bi += 1
        p.ts = now                                                                              # live timestamps
        due = t0 + i * dt; i += 1
        while time.perf_counter() < due: pass
        try:
            v = fx.push(p)
            if v is not None:
                t1 = time.perf_counter(); r = eng.decide(v[None, :])[0]; lat.append((time.perf_counter() - t1) * 1000)
                ph_win += 1; ph_alert += int(r["alert"])
                if r["alert"]: app.config["PUBLISH"](r)
                if ph_win % 50 == 0: eng.log([r], source="soak")
        except Exception: errors += 1
        if now - last_sample >= 30:
            cpu1 = time.process_time(); cpu_pct = (cpu1 - cpu0) / (now - last_sample) * 100; cpu0 = cpu1
            ta = time.perf_counter(); ok = 1
            try: urllib.request.urlopen(f"http://127.0.0.1:{a.port}/health", timeout=3).read()
            except Exception: ok = 0
            api_ms = (time.perf_counter() - ta) * 1000
            p99 = float(np.percentile(lat, 99)) if lat else 0.0
            row = [round(minute, 2), phase, round(rss_mb(), 1), round(cpu_pct, 1), ph_win, ph_alert, round(ph_alert / max(ph_win, 1), 4), round(p99, 3), round(api_ms, 1), ok, errors]
            samples.append(row); log.write(",".join(map(str, row)) + "\n"); log.flush()
            lat = []; ph_win = ph_alert = 0; last_sample = now
    S = np.array([[r[0], r[2], r[3], r[7], r[8], r[9]] for r in samples], float); ph = np.array([r[1] for r in samples])
    ben = np.array([r[6] for r in samples if r[1] == "benign"]); att = np.array([r[6] for r in samples if r[1] == "attack"])
    slope = float(np.polyfit(S[:, 0] / 60, S[:, 1], 1)[0]) if len(S) > 2 else None
    summary = {"host": host_info(), "minutes": a.minutes, "pps": a.pps, "model_dir": a.model_dir, "samples": len(samples), "packets": i, "errors": errors,
               "rss_mb_first": float(S[0, 1]), "rss_mb_last": float(S[-1, 1]), "rss_mb_max": float(S[:, 1].max()), "rss_slope_mb_per_hour": slope,
               "cpu_pct_mean": float(S[:, 2].mean()), "decide_p99_ms_median": float(np.median(S[:, 3])), "decide_p99_ms_max": float(S[:, 3].max()),
               "api_ms_median": float(np.median(S[:, 4])), "api_ok_ratio": float(S[:, 5].mean()), "alert_rate_benign_phase_mean": float(ben.mean()) if len(ben) else None, "alert_rate_attack_phase_mean": float(att.mean()) if len(att) else None,
               "finished": time.strftime("%Y-%m-%d %H:%M:%S")}
    json.dump(summary, open(os.path.join(a.out, "at4_soak_summary.json"), "w"), indent=1); print(json.dumps(summary, indent=1))
