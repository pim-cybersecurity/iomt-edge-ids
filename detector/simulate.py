"""Simulated IoMT devices + traffic for demos without hardware.
  --vitals : publish synthetic vitals (SpO2, HR, temperature, ECG summary) to MQTT like the ESP32 sketch does
  --flood  : MQTT publish flood (DoS-like) to make the detector alert
  --windows: stream benign/attack windows sampled from bench_data.npz straight to the API (no packets needed)"""
from __future__ import annotations
import argparse, json, random, time
import numpy as np

def vitals(mq, dev_id, period):
    t = 0
    while True:
        msg = {"device": dev_id, "ts": time.time(), "spo2": round(random.gauss(97, 0.8), 1), "hr": int(random.gauss(76, 4)), "temp_c": round(random.gauss(36.7, 0.2), 2), "ecg_rr_ms": int(random.gauss(790, 25))}
        mq.publish(f"iomt/vitals/{dev_id}", json.dumps(msg)); t += 1; time.sleep(period)

def flood(mq, dev_id, rate, seconds):
    end = time.time() + seconds; n = 0
    while time.time() < end:
        mq.publish(f"iomt/vitals/{dev_id}", "X" * 64); n += 1; time.sleep(1.0 / rate)
    print("flood packets", n)

def windows(api, data, n, attack_frac):
    import requests
    D = np.load(data, allow_pickle=True); X, y = D["Xte"], D["yte"]; rng = np.random.default_rng(0)
    for i in range(n):
        lab = 1 if rng.random() < attack_frac else 0; idx = rng.choice(np.where(y == lab)[0])
        r = requests.post(api.rstrip("/") + "/score", json={"features": [X[idx].tolist()], "source": "simulate"}, timeout=5).json()[0]
        print(f"{i:4d} true={'attack' if lab else 'benign'} score={r['score']:.3f} alert={r['alert']} lat={r['latency_ms']:.2f}ms"); time.sleep(0.2)

if __name__ == "__main__":
    p = argparse.ArgumentParser(); g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--vitals", action="store_true"); g.add_argument("--flood", action="store_true"); g.add_argument("--windows", action="store_true")
    p.add_argument("--mqtt", default="localhost"); p.add_argument("--device", default="esp32-sim-01"); p.add_argument("--period", type=float, default=1.0)
    p.add_argument("--rate", type=float, default=500); p.add_argument("--seconds", type=float, default=20)
    p.add_argument("--api", default="http://localhost:5000"); p.add_argument("--data", default="data/bench_data.npz"); p.add_argument("--n", type=int, default=100); p.add_argument("--attack-frac", type=float, default=0.3)
    a = p.parse_args()
    if a.windows: windows(a.api, a.data, a.n, a.attack_frac)
    else:
        import paho.mqtt.client as mqtt
        c = mqtt.Client(client_id=a.device); c.connect(a.mqtt, 1883, 60); c.loop_start()
        vitals(c, a.device, a.period) if a.vitals else flood(c, a.device, a.rate, a.seconds)
