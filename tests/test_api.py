import json, os, numpy as np, pytest
pytestmark = pytest.mark.skipif(not (os.path.exists("models/xgb.json") and os.path.exists("data/bench_data.npz")), reason="model bundle or bench_data.npz not present")
from detector.api import create_app
@pytest.fixture(scope="module")
def client():
    app = create_app("models", "HYB-AE+XGB", "data/test_alerts.sqlite"); app.testing = True
    with app.test_client() as c: yield c
def test_health(client):
    r = client.get("/health"); assert r.status_code == 200 and r.get_json()["status"] == "ok"
def test_score_benign_and_attack(client):
    D = np.load("data/bench_data.npz", allow_pickle=True); X, y = D["Xte"], D["yte"]
    rng = np.random.default_rng(0); b = X[rng.choice(np.where(y == 0)[0], 300, replace=False)]; a = X[rng.choice(np.where(y == 1)[0], 300, replace=False)]
    rb = client.post("/score", json={"features": b.tolist()}).get_json(); ra = client.post("/score", json={"features": a.tolist()}).get_json()
    fpr = np.mean([r["alert"] for r in rb]); rec = np.mean([r["alert"] for r in ra])
    assert rec > 0.9 and fpr < 0.1
def test_metrics_and_alerts(client):
    m = client.get("/metrics").get_json(); assert m["windows"] >= 400 and m["latency_ms_p99"] < 50
    assert isinstance(client.get("/alerts?n=5").get_json(), list)
