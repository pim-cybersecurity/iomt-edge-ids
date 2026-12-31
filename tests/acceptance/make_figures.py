"""Figures for the acceptance-test report (reads results/at_x86/*.json)."""
import json, os, sys, numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
R = sys.argv[1] if len(sys.argv) > 1 else "results/at_x86"; os.makedirs(os.path.join(R, "figures"), exist_ok=True)
A = json.load(open(f"{R}/at1_at3_results.json")); B = json.load(open(f"{R}/at2_pcap_domain.json")); PJ = json.load(open(f"{R}/at3_projection_pi5_jetson.json"))
plt.rcParams.update({"font.family": ["Loma", "DejaVu Sans"], "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
# AT1
r = A["AT1"]["pooled_r"]; items = sorted([(k, v) for k, v in r.items() if v is not None], key=lambda x: -x[1])
fig, ax = plt.subplots(figsize=(8, 4.2)); cols = ["#2e86ab" if v >= 0.95 else ("#f6ae2d" if v >= 0.8 else "#c0392b") for _, v in items]
ax.bar(range(len(items)), [v for _, v in items], color=cols); ax.axhline(0.95, ls="--", c="k", lw=0.8); ax.text(len(items) - 0.5, 0.96, "เกณฑ์ r ≥ 0.95", ha="right", fontsize=8)
ax.set_xticks(range(len(items))); ax.set_xticklabels([k for k, _ in items], rotation=75, ha="right", fontsize=7); ax.set_ylabel("Pearson r (extractor vs CIC CSV)"); ax.set_ylim(-0.2, 1.05)
ax.set_title("AT1 feature fidelity: 10-packet windows from pcap vs official CICIoMT2024 CSV rows (21 files, pooled)"); fig.tight_layout(); fig.savefig(f"{R}/figures/at1_fidelity.png", dpi=180); plt.close(fig)
# AT2
th = B["temporal_holdout"]; types = list(th["XGB"]["recall_by_type"].keys()); x = np.arange(len(types)); w = 0.27
fig, ax = plt.subplots(figsize=(8, 4)); 
for i, (m, c) in enumerate([("XGB", "#1f4e79"), ("AE", "#f6ae2d"), ("HYB-AE+XGB", "#2e86ab")]):
    ax.bar(x + (i - 1) * w, [th[m]["recall_by_type"][t] for t in types], w, label=f"{m}: FPR {th[m]['fpr']*100:.1f}%", color=c)
    ax.plot(x + (i - 1) * w, [B["loto_zero_day_recall"][t][m] for t in types], "v", color="k", ms=4, mfc=c)
ax.axhline(0.95, ls="--", c="k", lw=0.8); ax.set_xticks(x); ax.set_xticklabels(types, rotation=20); ax.set_ylabel("recall ที่ τ ตรึง (α = 1 %)"); ax.set_ylim(0, 1.05); ax.legend(loc="lower left", fontsize=8)
ax.set_title("AT2 (pcap domain): recall by attack type — bars: temporal holdout, ▼: LOTO zero-day"); fig.tight_layout(); fig.savefig(f"{R}/figures/at2_recall.png", dpi=180); plt.close(fig)
# AT3
rates = [1000, 2000, 5000]; x86 = [A["AT3"]["rates"][str(k)]["e2e_ms_p99"] for k in rates]
fig, ax = plt.subplots(figsize=(7.5, 3.8)); ax.plot(rates, x86, "o-", c="#1f4e79", label="x86 reference (measured, SHAP on)")
for dev, c, lab in [("pi5", "#2e86ab", "Raspberry Pi 5 (projected)"), ("jetson", "#f6ae2d", "Jetson Orin Nano Super (projected)")]:
    p = [PJ[dev][str(k)]["e2e_ms_p99"] for k in rates]; ax.plot(rates, [v[0] for v in p], "s--", c=c, label=lab); ax.fill_between(rates, [v[1] for v in p], [v[2] for v in p], color=c, alpha=0.15)
ax.axhline(50, ls=":", c="k", lw=0.8); ax.text(1050, 46, "งบ p99 ≤ 50 ms (AT3)", fontsize=8); ax.set_yscale("log"); ax.set_ylim(0.5, 80); ax.set_xticks(rates); ax.set_xlabel("อัตราแพ็กเก็ตที่ป้อน (pps)"); ax.set_ylabel("end-to-end latency p99 (ms)")
ax.set_title("AT3 latency: measured on x86 vs analytical projection (Geekbench 6 × κ)"); ax.legend(fontsize=8); fig.tight_layout(); fig.savefig(f"{R}/figures/at3_latency.png", dpi=180); plt.close(fig)
# AT4 (if finished)
if os.path.exists(f"{R}/soak_samples.csv"):
    import csv; rows = list(csv.DictReader(open(f"{R}/soak_samples.csv")))
    if len(rows) > 3:
        t = [float(r["t_min"]) for r in rows]; fig, ax = plt.subplots(3, 1, figsize=(8, 6), sharex=True)
        ax[0].plot(t, [float(r["rss_mb"]) for r in rows], c="#1f4e79"); ax[0].set_ylabel("RSS (MB)")
        ax[1].plot(t, [float(r["decide_p99_ms"]) for r in rows], c="#2e86ab"); ax[1].set_ylabel("decide p99 (ms)")
        ax[2].bar(t, [float(r["alert_rate_phase"]) * 100 for r in rows], width=0.45, color=["#c0392b" if r["phase"] == "attack" else "#2e86ab" for r in rows]); ax[2].set_ylabel("alert rate (%)"); ax[2].set_xlabel("นาที"); 
        for a_ in ax: 
            for r in rows:
                if r["phase"] == "attack": a_.axvspan(float(r["t_min"]) - 0.5, float(r["t_min"]), color="#c0392b", alpha=0.08)
        ax[0].set_title(f"AT4 soak ({t[-1]:.0f} min @ 1,000 pps, attack burst 1 min / 10 min): memory, latency, alert rate"); fig.tight_layout(); fig.savefig(f"{R}/figures/at4_soak.png", dpi=180); plt.close(fig)
print("figures written")
