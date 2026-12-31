"""Flask REST + Server-Sent-Events API for the IoMT Edge IDS.
Endpoints: GET /health, GET /model, GET /metrics, GET /alerts?n=50, POST /score, POST /config/refreeze, GET /stream (SSE)
Run:  python3 -m detector.api --model-dir models --mode HYB-AE+XGB --port 5000"""
from __future__ import annotations
import argparse, json, os, queue, threading, time
import numpy as np
from flask import Flask, Response, jsonify, request
from .engine import Engine

def create_app(model_dir="models", mode="HYB-AE+XGB", db_path="data/alerts.sqlite") -> Flask:
    app = Flask(__name__); eng = Engine(model_dir, mode, db_path); app.config["ENGINE"] = eng
    subscribers: list[queue.Queue] = []; app.config["SUBS"] = subscribers
    def publish(ev):
        for q in list(subscribers):
            try: q.put_nowait(ev)
            except queue.Full: pass
    app.config["PUBLISH"] = publish

    @app.get("/health")
    def health(): return jsonify(status="ok", mode=eng.mode, tau=eng.tau, uptime_s=time.time() - eng.started)
    @app.get("/model")
    def model(): return jsonify(mode=eng.mode, tau=eng.cfg["tau"], features=eng.features, trained_at=eng.cfg["trained_at"], fidelity=eng.cfg.get("fidelity_test_sample"))
    @app.get("/metrics")
    def metrics(): return jsonify(eng.metrics())
    @app.get("/alerts")
    def alerts(): return jsonify(eng.recent_alerts(int(request.args.get("n", 50))))
    @app.post("/score")
    def score():
        """Body: {"features": [[45 floats], ...]} or {"rows": [{"Rate":..., ...}, ...]}"""
        body = request.get_json(force=True)
        if "rows" in body: X = np.array([[float(r.get(f, 0.0)) for f in eng.features] for r in body["rows"]], dtype=np.float32)
        else: X = np.array(body["features"], dtype=np.float32)
        res = eng.decide(X); eng.log(res, source=body.get("source", "api"))
        for r in res:
            if r["alert"]: publish(r)
        return jsonify(res)
    @app.post("/config/refreeze")
    def refreeze():
        body = request.get_json(force=True); X = np.array(body["benign_features"], dtype=np.float32)
        return jsonify(tau=eng.refreeze(X, body.get("alpha")))
    @app.get("/stream")
    def stream():
        q: queue.Queue = queue.Queue(maxsize=500); subscribers.append(q)
        def gen():
            try:
                yield "retry: 2000\n\n"
                while True:
                    try: ev = q.get(timeout=15); yield f"data: {json.dumps(ev)}\n\n"
                    except queue.Empty: yield ": keep-alive\n\n"
            finally:
                subscribers.remove(q)
        return Response(gen(), mimetype="text/event-stream")
    return app

if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("--model-dir", default="models"); p.add_argument("--mode", default="HYB-AE+XGB"); p.add_argument("--port", type=int, default=5000); p.add_argument("--db", default="data/alerts.sqlite")
    a = p.parse_args(); create_app(a.model_dir, a.mode, a.db).run(host="0.0.0.0", port=a.port, threaded=True)
