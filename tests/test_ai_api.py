"""AI Monitor API."""
import pytest

from app import app, AI


@pytest.fixture
def client():
    app.config["TESTING"] = True
    AI["sessions"], AI["results"] = [], []
    return app.test_client()


def test_page_loads(client):
    r = client.get("/ai")
    assert r.status_code == 200 and b"Model Control" in r.data


def test_metrics_for_both_models(client):
    d = client.get("/api/ai/metrics").get_json()
    assert set(d["metrics"]) == {"isolation_forest", "rules"}
    assert "Simulated" in d["data"]["note"]


def test_scan_needs_activity(client):
    r = client.post("/api/ai/scan", json={"model": "isolation_forest"})
    assert r.status_code == 400


def test_simulate_then_scan(client):
    assert client.post("/api/ai/simulate", json={"n": 40}).get_json()["added"] == 40
    d = client.post("/api/ai/scan", json={"model": "isolation_forest"}).get_json()
    assert d["summary"]["total"] == 40
    assert len(d["timeline"]) == 6
    assert d["stats"]["suspicious"] == d["summary"]["flagged"]
    assert all(t["status"] == "Flagged" for t in d["threats"])


def test_unknown_model(client):
    client.post("/api/ai/simulate", json={})
    assert client.post("/api/ai/scan", json={"model": "magic"}).status_code == 400
