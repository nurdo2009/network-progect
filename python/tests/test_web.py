from __future__ import annotations

import csv
import io
import json

from app import create_app
from database import db


def test_reports_filter_mode_and_export_formats(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "test.db")
    app = create_app({"TESTING": True})
    client = app.test_client()
    db.insert_packets([
        {
            "timestamp": "2026-01-02T10:00:00+00:00",
            "src_ip": "192.168.1.2",
            "src_port": 50000,
            "dst_ip": "8.8.8.8",
            "dst_port": 443,
            "protocol": "HTTPS",
            "size": 512,
            "direction": "outgoing",
            "dns_query": None,
            "tls_sni": "example.org",
            "mode": "DEMO",
        },
        {
            "timestamp": "2026-01-02T10:00:00+00:00",
            "src_ip": "192.168.1.2",
            "src_port": 50000,
            "dst_ip": "8.8.8.8",
            "dst_port": 443,
            "protocol": "HTTPS",
            "size": 512,
            "direction": "outgoing",
            "dns_query": None,
            "tls_sni": "example.org",
            "mode": "LIVE",
        },
    ])

    json_response = client.get("/api/reports?mode=DEMO&format=json&start=2026-01-02")
    result = json.loads(json_response.get_data(as_text=True))
    assert json_response.status_code == 200
    assert len(result["packets"]) == 1
    assert result["packets"][0]["mode"] == "DEMO"
    assert result["packets"][0]["tls_sni"] == "example.org"

    csv_response = client.get("/api/reports?mode=DEMO&format=csv")
    rows = list(csv.DictReader(io.StringIO(csv_response.get_data(as_text=True))))
    assert csv_response.mimetype == "text/csv"
    assert len(rows) == 1
    assert rows[0]["destination_port"] == "443"


def test_api_validates_filters_and_requires_live_authorization(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "validation.db")
    app = create_app({"TESTING": True})
    client = app.test_client()

    assert client.get("/api/packets?ip=not-an-ip").status_code == 400
    assert client.get("/api/packets?port=70000").status_code == 400
    assert client.get("/api/reports?mode=OTHER").status_code == 400
    assert client.post(
        "/api/capture/start",
        json={"mode": "LIVE", "interface": "anything", "authorized": False},
    ).status_code == 403
    assert client.post(
        "/api/capture/stop",
        environ_base={"REMOTE_ADDR": "192.0.2.5"},
        json={},
    ).status_code == 403
    assert client.post("/api/capture/stop", data="mode=LIVE").status_code == 415


def test_demo_capture_persists_packets_and_all_alert_levels(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(db, "DATABASE_PATH", tmp_path / "demo.db")
    app = create_app({"TESTING": True})
    service = app.extensions["traffic_service"]
    service.start("DEMO")
    try:
        import time

        deadline = time.monotonic() + 3
        alerts = []
        while time.monotonic() < deadline:
            time.sleep(0.1)
            alerts = db.list_alerts("DEMO")
            if {alert["level"] for alert in alerts} >= {"Low", "Medium", "High"}:
                break
        service.stop()
        assert db.dashboard_stats("DEMO")["counters"]["total"] >= 3
        assert {alert["level"] for alert in db.list_alerts("DEMO")} >= {
            "Low", "Medium", "High"
        }
        assert db.dashboard_stats("LIVE")["counters"]["total"] == 0
    finally:
        service.shutdown()
