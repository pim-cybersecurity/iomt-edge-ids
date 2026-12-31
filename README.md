<div align="center">

# 🏥 IoMT Edge IDS

**Edge-oriented, explainable intrusion detection for Internet-of-Medical-Things networks**
Flask API · streaming detector · Node-RED real-time dashboard · ESP32 sensor node

[![CI](https://github.com/pim-cybersecurity/iomt-edge-ids/actions/workflows/ci.yml/badge.svg)](https://github.com/pim-cybersecurity/iomt-edge-ids/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/API-Flask-000000.svg?logo=flask)](https://flask.palletsprojects.com/)
[![Node-RED](https://img.shields.io/badge/dashboard-Node--RED-8F0000.svg?logo=nodered&logoColor=white)](https://nodered.org/)
[![XGBoost](https://img.shields.io/badge/model-XGBoost%20%2B%20Autoencoder-orange.svg)](#model-bundle-fidelity-test-sample-266204-windows)
[![Live dashboard](https://img.shields.io/badge/live%20dashboard-GitHub%20Pages-0ea5e9.svg?logo=github)](https://pim-cybersecurity.github.io/iomt-edge-ids/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dataset: CICIoMT2024](https://img.shields.io/badge/dataset-CICIoMT2024-6f42c1.svg)](https://www.unb.ca/cic/datasets/iomt-dataset-2024.html)

</div>

---

Reference implementation of the research project
*Edge-Oriented Comparative Analysis of Supervised and Unsupervised Models for Zero-Day and Cross-Protocol
Attack Detection in IoMT* — Panyapiwat Institute of Management (PIM), Faculty of Engineering and Technology,
Cybersecurity program. Research grant contract **L2(PIM) 017/2568**; PI: Assoc. Prof. Dr. Annop Monsakul.

The gateway scores each traffic window with the models and the **FPR-anchored frozen threshold** from the
report (eq. 3.4–3.8): XGBoost, a small Autoencoder, or the recommended **HYB-AE+XGB max-fusion**
(recall 0.990, FPR 0.8 % under distribution shift, EZSI 0.864). Every alert carries the top-5 SHAP features,
so an operator sees *why* a window was flagged (typically `IAT` and `rst_count`).

## 🔴 Live dashboard (replay)
**https://pim-cybersecurity.github.io/iomt-edge-ids/** — a self-contained copy of the gateway dashboard (`docs/dashboard_replay.html`) that replays the
recorded 60-minute soak run and real HYB-AE+XGB decisions with SHAP on CICIoMT2024 windows (tabs: live monitor, alerts + SHAP, AT1–AT4 results).
Only the clock and the ESP32 vitals are simulated; no detection figure is invented. The real Node-RED dashboard runs on the gateway at `http://<gateway>:1880/ui`.

## Architecture

```mermaid
flowchart LR
    subgraph Sensors["IoMT devices"]
        E[ESP32-WROOM32<br/>vitals publisher]
        P[pcap replay /<br/>live NIC]
    end
    subgraph Gateway["Edge gateway (Raspberry Pi 5 / Jetson Orin Nano)"]
        M[(Mosquitto<br/>MQTT broker)]
        D["detector.detector<br/>45-feature window extractor<br/>→ XGB / AE / HYB → τ"]
        A["detector.api (Flask)<br/>REST + SSE"]
        S[(SQLite<br/>alert log)]
        N["Node-RED dashboard<br/>gauges · score chart · alert table · vitals"]
    end
    E -- iomt/vitals/# --> M
    P --> D
    D -- iomt/metrics, iomt/alerts --> M
    D -- POST /alerts --> A
    A --> S
    M --> N
    A -. /stream SSE .-> N
    N -. LINE / e-mail notify .-> O((Operator))
```

### Detection pipeline (per window)

```mermaid
flowchart LR
    W[packet window<br/>Δt = 1 s or 100 pkts] --> F[45 features<br/>CICIoMT2024 schema]
    F --> X[XGBoost p̂]
    F --> AE[Autoencoder<br/>reconstruction MSE → u_AE]
    X --> H{"max(p̂, u_AE) ≥ τ ?"}
    AE --> H
    H -- yes --> AL[alert + SHAP top-5<br/>→ API · MQTT · SQLite]
    H -- no --> B[benign · metrics only]
```

## Repository layout
| Path | Purpose |
|---|---|
| `detector/features.py` | 45 CICIoMT2024-style features per packet window (time or count based) |
| `detector/ae_numpy.py` | numpy-only Autoencoder inference (no scikit-learn needed on the gateway) |
| `detector/engine.py` | model bundle loader, frozen-threshold decision, SHAP explanations, SQLite log, metrics |
| `detector/api.py` | Flask API: `/health /model /metrics /alerts /score /config/refreeze /stream` |
| `detector/detector.py` | streaming detector: live interface, pcap replay or CSV windows → MQTT + API |
| `detector/simulate.py` | simulated ESP32 vitals, MQTT publish flood, window replay from `bench_data.npz` |
| `detector/train_export.py` | re-train XGB + AE with the research protocol and export the bundle |
| `models/` | `xgb.json`, `ae.npz`, `config.json` (τ per model, AE percentile reference, fidelity report) |
| `node-red/flows.json` | dashboard: gauges (alert rate, p99 latency, CPU temp), score chart, alert table with SHAP, vitals |
| `esp32/iomt_sensor.ino` | ESP32-WROOM32 sketch publishing vitals; serial `F` starts a publish-flood test |
| `scripts/` | `setup_pi.sh` (Raspberry Pi 5 / Jetson), `replay.sh` (tcpreplay), `mosquitto.conf` |
| `tests/` | API + feature extractor tests (`pytest -q`) |
| `data/sample_windows.csv` | 700 labelled windows for the no-hardware demo |

## Quick start (laptop or gateway, Docker)
```bash
git clone https://github.com/pim-cybersecurity/iomt-edge-ids.git && cd iomt-edge-ids
docker compose up --build          # Mosquitto :1883, API :5000, Node-RED :1880, CSV stream demo
# Dashboard: http://localhost:1880/ui   (import node-red/flows.json the first time: Menu → Import)
# API:       curl localhost:5000/metrics ; curl "localhost:5000/alerts?n=5"
```

## Bare metal on Raspberry Pi 5 / Jetson Orin Nano Super
```bash
bash scripts/setup_pi.sh
source ~/ids-env/bin/activate
python3 -m detector.api &                                            # REST + SSE on :5000
sudo -E python3 -m detector.detector --iface wlan0 --mqtt localhost --api http://localhost:5000
# or replay the CICIoMT2024 test pcap at 1000 pps on another host:  sudo ./scripts/replay.sh test.pcap eth0 1000
```
Re-freeze the threshold on a locally recorded benign window set (eq. 3.4):
`curl -X POST localhost:5000/config/refreeze -d '{"benign_features":[[...45 floats...], ...]}' -H 'content-type: application/json'`

## Demo without hardware
```bash
python3 -m detector.api &                       # terminal 1
python3 -m detector.simulate --windows --n 200  # terminal 2: benign/attack windows → alerts with SHAP
python3 -m detector.simulate --vitals           # ESP32 stand-in publishing vitals to MQTT
python3 -m detector.simulate --flood --rate 500 # MQTT publish flood → alert on the dashboard
```

## Model bundle fidelity (test sample, 266,204 windows)
| model | AUROC | recall @ τ | FPR @ τ |
|---|---|---|---|
| XGB | 0.9996 | 0.996 | 0.037 |
| AE (numpy) | 0.984 | 0.594 | 0.008 |
| **HYB-AE+XGB** | 0.998 | **0.990** | **0.008** |

Re-create the bundle from the research sample: `python3 detector/train_export.py --data data/bench_data.npz --out models`
(`bench_data.npz` is produced by `Edge_Bench/prep_bench_data.py` from the CICIoMT2024 CSVs; not committed).

## Acceptance tests (Appendix ฉ of the report)
AT1 feature fidelity vs CICIoMT2024 CSV · AT2 detection on replayed attack pcaps (recall ≥ 0.95, FPR ≤ 2 %) ·
AT3 p99 ≤ 50 ms at 1,000–5,000 pps · AT4 72 h soak with ESP32 traffic. `tests/` covers the API and extractor;
AT1–AT4 are run on the gateway with `scripts/replay.sh`.

## Acceptance tests (Appendix ฉ) — reference run
`tests/acceptance/` contains the runnable acceptance tests; `results/at_x86/` holds a complete reference run
(Intel Xeon 2.3 GHz, 2 vCPU) on 200k-packet slices of the CICIoMT2024 *test* pcaps plus a 60-minute soak.

| test | what is measured | x86 reference result |
|---|---|---|
| AT1 `run_at.py` | 10-packet windows from pcap vs official CSV rows (Pearson r, 21 files) | 4/30 features ≥ 0.95 → CSV-trained models **cannot** be used on live traffic directly |
| AT2 `run_at.py`, `refit_pcap_domain.py` | recall / FPR on replayed attack pcaps; models re-fitted in the pcap domain (`models_pcap/`) | HYB: recall 97.6 % (micro), FPR 1.8 %; DoS/DDoS/Recon ≥ 95 % incl. LOTO zero-day; ARP-spoofing / MQTT-malformed below |
| AT3 `run_at.py` | end-to-end latency at paced 1k / 2k / 5k pps, max sustainable rate | p99 ≈ 2 ms (SHAP on every alert), 6.4k pps max with SHAP, 33k pps without |
| AT4 `soak.py` | continuous run, RSS / CPU / p99 / API availability, attack bursts | see `results/at_x86/at4_soak_summary.json` |

Projected Pi 5 / Jetson figures in `results/at_x86/at3_projection_pi5_jetson.json` are **analytical projections** (Geekbench 6 ratio × κ, same
method as the report) — replace them by running the same scripts on the device:
```bash
python3 tests/acceptance/run_at.py --pcaps /path/to/at_pcaps --out results/at_pi5
python3 tests/acceptance/refit_pcap_domain.py --pcaps /path/to/at_pcaps --out results/at_pi5
python3 tests/acceptance/soak.py --pcaps /path/to/at_pcaps --minutes 4320 --model-dir models_pcap --out results/at_pi5
```
`at_pcaps/` = first 200,000 packets of each CICIoMT2024 test pcap (`tcpdump -r X.pcap -w X.200k.pcap -c 200000`) and the first 4,000 rows of each CSV in `csv_head/`.
For deployment use `--model-dir models_pcap` (gateway-extractor domain) and re-freeze τ on local benign traffic (`POST /config/refreeze`).

## Data & ethics
Only the public CICIoMT2024 dataset (Canadian Institute for Cybersecurity) and simulated sensors are used.
No patient data leaves the gateway; see the data-governance plan (Appendix ง of the report).

## Licence
MIT for the code in this repository. CICIoMT2024 is subject to the CIC data licence.

## Citation
If you use this code or the measurement protocol, please cite the research report / forthcoming article
(see `CITATION.cff`):

> Monsakul, A. (2026). *Edge-Oriented Comparative Analysis of Supervised and Unsupervised Models for Zero-Day
> and Cross-Protocol Attack Detection in IoMT.* Research report, Panyapiwat Institute of Management.

## สรุปภาษาไทย
โค้ดชุดนี้เป็นต้นแบบระบบตรวจจับการบุกรุกสำหรับเครือข่าย IoMT บนอุปกรณ์ Edge ตามรายงานวิจัยทุนภายใน PIM
ปีการศึกษา 2568 ประกอบด้วยตัวสกัดคุณลักษณะ 45 ตัวจากแพ็กเก็ต โมเดล XGBoost/Autoencoder/ไฮบริดที่ตรึงค่าขีดแบ่ง
ตาม FPR เป้าหมาย API แบบ Flask ตัวตรวจจับแบบสตรีม (live/pcap/CSV → MQTT) แดชบอร์ด Node-RED แบบเรียลไทม์
และสเกตช์ ESP32 สำหรับจำลองอุปกรณ์การแพทย์ ใช้ได้ทั้งแบบ Docker บนโน้ตบุ๊กและแบบติดตั้งตรงบน Raspberry Pi 5 /
Jetson Orin Nano Super (`scripts/setup_pi.sh`) ดูรายละเอียดข้อกำหนดและการทดสอบการยอมรับ AT1–AT4 ในภาคผนวก ฉ ของรายงาน
