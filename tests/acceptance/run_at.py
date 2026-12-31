#!/usr/bin/env python3
"""Acceptance tests AT1–AT3 of Appendix ฉ (report v.5) — reference run on the host that executes this script.

AT1  feature fidelity : WindowFeatureExtractor (10-packet windows, like the CIC extractor) vs official CICIoMT2024 CSV rows
AT2  detection        : replayed attack pcaps -> recall ; Benign pcap -> FPR  (frozen tau, and tau re-frozen on local benign)
AT3  latency/throughput: per-window end-to-end latency at paced 1,000 / 2,000 / 5,000 pps and max sustainable rate

Usage: python3 tests/acceptance/run_at.py --pcaps <dir with *.200k.pcap and csv_head/*.head4k.csv> --out results/at_x86
Every number written to the JSON is measured on THIS machine; nothing is simulated.
"""
from __future__ import annotations
import argparse, csv, json, os, platform, statistics, struct, sys, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from detector.features import WindowFeatureExtractor, Packet, FEATURES, from_scapy
from detector.engine import Engine

WIN = 10  # CICIoMT2024 CSV rows are 10-packet aggregates (verified: packets / rows = 10.0 on every file)

# ---------------------------------------------------------------- fast pcap reader (no scapy) ----
ETH_IP, ETH_ARP = 0x0800, 0x0806
def iter_packets(path):
    """Yield Packet objects from a classic libpcap file (Ethernet). Pure python: ~150k pkt/s."""
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        if magic == 0xa1b2c3d4: endian, nano = "<", False
        elif magic == 0xa1b23c4d: endian, nano = "<", True
        elif magic == 0xd4c3b2a1: endian, nano = ">", False
        else: raise ValueError("not a pcap file")
        while True:
            h = f.read(16)
            if len(h) < 16: return
            sec, frac, incl, orig = struct.unpack(endian + "IIII", h)
            data = f.read(incl)
            ts = sec + (frac / 1e9 if nano else frac / 1e6)
            yield parse_eth(data, ts, orig)

def parse_eth(d, ts, size):
    p = Packet(ts=ts, size=size, hdr_len=0, proto=0, ttl=0, flags=0, sport=None, dport=None, is_arp=False, is_llc=False, is_igmp=False, is_icmp=False, src=None, dst=None)
    if len(d) < 14: return p
    et = (d[12] << 8) | d[13]; off = 14
    if et == 0x8100 and len(d) >= 18: et = (d[16] << 8) | d[17]; off = 18
    if et == ETH_ARP: p.is_arp = True; p.hdr_len = 28; return p
    if et <= 1500: p.is_llc = True; return p
    if et != ETH_IP or len(d) < off + 20: return p
    ihl = (d[off] & 0x0f) * 4; p.ttl = d[off + 8]; p.proto = d[off + 9]; p.hdr_len = ihl
    p.src = "%d.%d.%d.%d" % tuple(d[off + 12:off + 16]); p.dst = "%d.%d.%d.%d" % tuple(d[off + 16:off + 20])
    l4 = off + ihl
    if p.proto == 6 and len(d) >= l4 + 14:
        p.sport = (d[l4] << 8) | d[l4 + 1]; p.dport = (d[l4 + 2] << 8) | d[l4 + 3]
        p.flags = d[l4 + 13]; p.hdr_len += (d[l4 + 12] >> 4) * 4
    elif p.proto == 17 and len(d) >= l4 + 8:
        p.sport = (d[l4] << 8) | d[l4 + 1]; p.dport = (d[l4 + 2] << 8) | d[l4 + 3]; p.hdr_len += 8
    elif p.proto == 1: p.is_icmp = True; p.hdr_len += 8
    elif p.proto == 2: p.is_igmp = True
    return p

def windows_of(path, win=WIN, limit=None):
    fx = WindowFeatureExtractor(window_seconds=1e9, window_packets=win)
    out = []
    for p in iter_packets(path):
        v = fx.push(p)
        if v is not None:
            out.append(v)
            if limit and len(out) >= limit: break
    return np.array(out, dtype=np.float32) if out else np.zeros((0, 45), np.float32)

def host_info():
    try: cpu = [l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")][0]
    except Exception: cpu = platform.processor()
    return {"hostname": platform.node(), "machine": platform.machine(), "cpu": cpu, "cores": os.cpu_count(), "python": platform.python_version(), "os": platform.platform()}

# ---------------------------------------------------------------- AT1 ----
AT1_FEATURES = ["Rate", "Tot sum", "Min", "Max", "AVG", "Std", "Tot size", "Header_Length", "Protocol Type", "Duration",
                "syn_count", "ack_count", "fin_count", "rst_count", "syn_flag_number", "ack_flag_number", "rst_flag_number", "psh_flag_number", "fin_flag_number",
                "TCP", "UDP", "ARP", "ICMP", "HTTP", "HTTPS", "DNS", "Number", "Magnitue", "Radius", "Weight"]
def at1(pdir, names):
    cols = FEATURES; idx = {c: i for i, c in enumerate(cols)}
    per_file = {}; pooled = {c: ([], []) for c in AT1_FEATURES}
    for n in names:
        csvp = os.path.join(pdir, "csv_head", n + ".head4k.csv")
        if not os.path.exists(csvp): continue
        rows = list(csv.DictReader(open(csvp)))
        X = windows_of(os.path.join(pdir, n + ".200k.pcap"), limit=len(rows))
        m = min(len(rows), len(X))
        if m < 20: continue
        R = np.array([[float(r[c]) for c in AT1_FEATURES] for r in rows[:m]])
        E = X[:m][:, [idx[c] for c in AT1_FEATURES]]
        res = {}
        for j, c in enumerate(AT1_FEATURES):
            a, b = R[:, j], E[:, j]
            pooled[c][0].extend(a.tolist()); pooled[c][1].extend(b.tolist())
            res[c] = pearson(a, b)
        per_file[n] = {"rows": int(m), "r": res}
    pooled_r = {c: pearson(np.array(a), np.array(b)) for c, (a, b) in pooled.items()}
    return {"per_file": per_file, "pooled_r": pooled_r, "features": AT1_FEATURES}

def pearson(a, b):
    if len(a) < 3 or np.std(a) == 0 or np.std(b) == 0: return None
    return float(np.corrcoef(a, b)[0, 1])

# ---------------------------------------------------------------- AT2 ----
def at2(pdir, eng, attack_names, benign="Benign_test", limit=20000):
    out = {"mode": eng.mode, "tau_frozen": eng.tau, "per_pcap": {}, "benign_rows": 0}
    Xb = windows_of(os.path.join(pdir, benign + ".200k.pcap"), limit=limit)
    half = len(Xb) // 2
    sc_b = eng.scores(Xb)[eng.mode]
    out["benign_rows"] = int(len(Xb))
    out["fpr_frozen_tau"] = float((sc_b >= eng.tau).mean())
    # re-freeze on the first half of local benign windows (eq. 3.4), evaluate on the second half
    tau_local = float(np.quantile(sc_b[:half], 1 - eng.cfg["alpha"]))
    out["tau_refrozen_local"] = tau_local
    out["fpr_refrozen_tau_holdout"] = float((sc_b[half:] >= tau_local).mean())
    rec_f, rec_l, ws = [], [], []
    for n in attack_names:
        p = os.path.join(pdir, n + ".200k.pcap")
        if not os.path.exists(p): continue
        X = windows_of(p, limit=limit); s = eng.scores(X)[eng.mode]
        r1, r2 = float((s >= eng.tau).mean()), float((s >= tau_local).mean())
        out["per_pcap"][n] = {"windows": int(len(X)), "recall_frozen_tau": r1, "recall_refrozen_tau": r2, "score_median": float(np.median(s))}
        rec_f.append(r1 * len(X)); rec_l.append(r2 * len(X)); ws.append(len(X))
    out["recall_frozen_tau_micro"] = float(sum(rec_f) / sum(ws)); out["recall_refrozen_tau_micro"] = float(sum(rec_l) / sum(ws))
    out["recall_frozen_tau_macro"] = float(np.mean([v["recall_frozen_tau"] for v in out["per_pcap"].values()]))
    out["recall_refrozen_tau_macro"] = float(np.mean([v["recall_refrozen_tau"] for v in out["per_pcap"].values()]))
    out["pass_recall_ge_0.95_macro(refrozen)"] = out["recall_refrozen_tau_macro"] >= 0.95
    out["pass_fpr_le_0.02(refrozen,holdout)"] = out["fpr_refrozen_tau_holdout"] <= 0.02
    return out

# ---------------------------------------------------------------- AT3 ----
def at3(pdir, eng, mix, rates=(1000, 2000, 5000), seconds=20, explain=True):
    """Replay a packet list paced at `rate` pps through extractor+engine; latency = decision time - last packet arrival."""
    pk = []
    for n, lim in mix:
        for i, p in enumerate(iter_packets(os.path.join(pdir, n + ".200k.pcap"))):
            if i >= lim: break
            pk.append(p)
    rng = np.random.default_rng(0); order = rng.permutation(len(pk) // WIN)       # shuffle whole windows, keep window integrity
    pk = [pk[w * WIN + k] for w in order for k in range(WIN)]
    res = {"packets_available": len(pk), "explain": explain, "rates": {}}
    # 1) max sustainable throughput (unpaced)
    fx = WindowFeatureExtractor(window_seconds=1e9, window_packets=WIN); t0 = time.perf_counter(); nwin = 0; lat = []
    for p in pk[:60000]:
        v = fx.push(p)
        if v is not None:
            t1 = time.perf_counter(); eng.decide(v[None, :], explain_top=5 if explain else 0); lat.append((time.perf_counter() - t1) * 1000); nwin += 1
    el = time.perf_counter() - t0
    res["unpaced"] = {"packets": 60000, "seconds": el, "pps_max": 60000 / el, "windows": nwin, "decide_ms_p50": float(np.percentile(lat, 50)), "decide_ms_p99": float(np.percentile(lat, 99))}
    # 2) paced replay
    for rate in rates:
        n = min(len(pk), rate * seconds); fx = WindowFeatureExtractor(window_seconds=1e9, window_packets=WIN)
        e2e, backlog_max, t_start = [], 0.0, time.perf_counter(); dt = 1.0 / rate
        for i in range(n):
            due = t_start + i * dt
            now = time.perf_counter()
            if now < due:
                while time.perf_counter() < due: pass                                   # busy-wait for pacing accuracy
            arr = max(due, now)                                                          # nominal arrival time
            v = fx.push(pk[i])
            if v is not None:
                eng.decide(v[None, :], explain_top=5 if explain else 0)
                e2e.append((time.perf_counter() - arr) * 1000)
            backlog_max = max(backlog_max, time.perf_counter() - due)
        el = time.perf_counter() - t_start
        res["rates"][str(rate)] = {"packets": n, "seconds": el, "achieved_pps": n / el, "windows": len(e2e),
                                   "e2e_ms_p50": float(np.percentile(e2e, 50)), "e2e_ms_p95": float(np.percentile(e2e, 95)), "e2e_ms_p99": float(np.percentile(e2e, 99)), "e2e_ms_max": float(max(e2e)),
                                   "max_backlog_ms": backlog_max * 1000, "kept_up": n / el >= 0.98 * rate}
    return res

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--pcaps", required=True); ap.add_argument("--out", default="results/at_run"); ap.add_argument("--model-dir", default="models"); ap.add_argument("--mode", default="HYB-AE+XGB"); ap.add_argument("--seconds", type=int, default=20)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    attacks = ["ARP_Spoofing_test", "MQTT-Malformed_Data_test", "MQTT-DoS-Connect_Flood_test", "MQTT-DDoS-Connect_Flood_test", "MQTT-DoS-Publish_Flood_test",
               "Recon-Port_Scan_test", "Recon-OS_Scan_test", "Recon-VulScan_test", "Recon-Ping_Sweep_test",
               "TCP_IP-DoS-SYN_test", "TCP_IP-DoS-UDP_test", "TCP_IP-DoS-ICMP_test", "TCP_IP-DoS-TCP_test",
               "TCP_IP-DDoS-SYN_test", "TCP_IP-DDoS-UDP1_test", "TCP_IP-DDoS-ICMP1_test", "TCP_IP-DDoS-TCP_test"]
    eng = Engine(a.model_dir, a.mode, os.path.join(a.out, "alerts.sqlite"))
    R = {"host": host_info(), "started": time.strftime("%Y-%m-%d %H:%M:%S"), "window_packets": WIN, "model_mode": a.mode}
    t = time.time(); R["AT1"] = at1(a.pcaps, ["Benign_test"] + attacks); R["AT1"]["seconds"] = time.time() - t; print("AT1 done", json.dumps({k: round(v, 3) if v else None for k, v in R["AT1"]["pooled_r"].items()}))
    t = time.time(); R["AT2"] = at2(a.pcaps, eng, attacks); R["AT2"]["seconds"] = time.time() - t; print("AT2 done", {k: R["AT2"][k] for k in ["fpr_frozen_tau", "fpr_refrozen_tau_holdout", "recall_frozen_tau_macro", "recall_refrozen_tau_macro"]})
    mix = [("Benign_test", 60000), ("TCP_IP-DoS-SYN_test", 20000), ("MQTT-DoS-Connect_Flood_test", 10000), ("Recon-Port_Scan_test", 10000), ("TCP_IP-DDoS-UDP1_test", 20000)]
    t = time.time(); R["AT3"] = at3(a.pcaps, eng, mix, seconds=a.seconds, explain=True); R["AT3"]["seconds"] = time.time() - t; print("AT3 done", R["AT3"]["unpaced"], {k: (v["e2e_ms_p99"], v["kept_up"]) for k, v in R["AT3"]["rates"].items()})
    t = time.time(); R["AT3_no_explain"] = at3(a.pcaps, eng, mix, rates=(5000,), seconds=a.seconds, explain=False); print("AT3 (no SHAP) done", R["AT3_no_explain"]["unpaced"])
    R["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
    json.dump(R, open(os.path.join(a.out, "at1_at3_results.json"), "w"), indent=1)
    print("written", os.path.join(a.out, "at1_at3_results.json"))
