"""Streaming detector for the Edge Gateway (Algorithm ฉ.1 of the report).
Sources: live capture (--iface), pcap replay (--pcap), or pre-extracted CSV windows (--csv).
Publishes every decision to MQTT (iomt/metrics) and alerts to iomt/alerts for the Node-RED dashboard,
and POSTs alerts to the Flask API so the SSE stream and SQLite log stay in sync.

Examples
  sudo python3 -m detector.detector --iface wlan0 --mqtt localhost
  python3 -m detector.detector --pcap data/test.pcap --mqtt localhost --speed 1.0
  python3 -m detector.detector --csv data/sample_windows.csv --mqtt localhost
"""
from __future__ import annotations
import argparse, json, time, csv, os
import numpy as np
from .engine import Engine
from .features import WindowFeatureExtractor, from_scapy, FEATURES

def mqtt_client(host, port):
    if not host: return None
    import paho.mqtt.client as mqtt
    c = mqtt.Client(client_id="iomt-detector"); c.connect(host, port, 60); c.loop_start(); return c

def emit(mq, api, eng, res, source):
    eng.log(res, source)
    for r in res:
        payload = json.dumps(r)
        if mq: mq.publish("iomt/metrics", json.dumps({**eng.metrics(), "last_score": r["score"], "last_alert": r["alert"]}))
        if r["alert"]:
            if mq: mq.publish("iomt/alerts", payload, qos=1)
            if api:
                try:
                    import requests; requests.post(api.rstrip("/") + "/score", json={"features": [r.pop("_x")], "source": source}, timeout=2)
                except Exception: pass
        r.pop("_x", None)

def run(a):
    eng = Engine(a.model_dir, a.mode, a.db); mq = mqtt_client(a.mqtt, a.mqtt_port)
    print(f"[detector] mode={eng.mode} tau={eng.tau:.4f} source={'iface:'+a.iface if a.iface else a.pcap or a.csv}")
    if a.csv:   # windows already extracted (e.g. CICIoMT2024 CSV rows) -> replay as a stream
        with open(a.csv) as f:
            rd = csv.DictReader(f)
            for row in rd:
                x = np.array([float(row.get(k, 0) or 0) for k in FEATURES], dtype=np.float32)
                res = eng.decide(x[None, :]); res[0]["_x"] = x.tolist(); emit(mq, a.api, eng, res, "csv")
                time.sleep(a.interval)
        return
    from scapy.all import sniff, PcapReader
    fx = WindowFeatureExtractor(window_seconds=a.window, window_packets=a.packets, src_hint=a.src)
    def handle(pkt):
        p = from_scapy(pkt)
        if p is None: return
        v = fx.push(p)
        if v is not None:
            res = eng.decide(v[None, :]); res[0]["_x"] = v.tolist(); emit(mq, a.api, eng, res, "live" if a.iface else "pcap")
            if res[0]["alert"]: print(f"[ALERT] score={res[0]['score']:.3f} top={[e['feature'] for e in res[0].get('explanation', [])][:3]}")
    if a.iface: sniff(iface=a.iface, prn=handle, store=False)
    else:
        t_prev = None
        for pkt in PcapReader(a.pcap):
            if a.speed > 0 and t_prev is not None:
                dt = (float(pkt.time) - t_prev) / a.speed
                if 0 < dt < 5: time.sleep(dt)
            t_prev = float(pkt.time); handle(pkt)
        v = fx.flush()
        if v is not None: emit(mq, a.api, eng, eng.decide(v[None, :]), "pcap")
    print(json.dumps(eng.metrics(), indent=1))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    src = p.add_mutually_exclusive_group(required=True); src.add_argument("--iface"); src.add_argument("--pcap"); src.add_argument("--csv")
    p.add_argument("--model-dir", default="models"); p.add_argument("--mode", default="HYB-AE+XGB"); p.add_argument("--db", default="data/alerts.sqlite")
    p.add_argument("--mqtt", default=None); p.add_argument("--mqtt-port", type=int, default=1883); p.add_argument("--api", default=None, help="Flask API base URL, e.g. http://localhost:5000")
    p.add_argument("--window", type=float, default=1.0); p.add_argument("--packets", type=int, default=100); p.add_argument("--src", default=None, help="gateway/device IP to split Srate/Drate")
    p.add_argument("--speed", type=float, default=0.0, help="pcap replay speed factor (0 = as fast as possible)"); p.add_argument("--interval", type=float, default=0.05)
    run(p.parse_args())
