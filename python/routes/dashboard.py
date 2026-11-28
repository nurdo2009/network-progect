"""Dashboard page and summary API."""

from flask import Blueprint, current_app, jsonify, render_template, request

from analyzer.ip_analyzer import classify_ip
from database.db import dashboard_stats, ip_activity

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/")
def index():
    """Render the main SOC-style dashboard."""
    return render_template("index.html")


@dashboard_bp.get("/api/dashboard")
def dashboard_api():
    """Return dashboard aggregates for the active mode."""
    service = current_app.extensions["traffic_service"]
    data = dashboard_stats(service.mode)
    data["mode"] = service.mode
    data["top_ips"] = [
        {
            "ip": item["ip"],
            "count": item["packets"],
            "connections": item["connections"],
            "type": classify_ip(item["ip"]),
        }
        for item in ip_activity(service.mode, limit=10)
    ]
    return jsonify(data)


@dashboard_bp.get("/api/ips")
def ips_api():
    """Return per-IP packet and observed-flow counts for the active mode."""
    service = current_app.extensions["traffic_service"]
    items = ip_activity(service.mode)
    for item in items:
        item["type"] = classify_ip(item["ip"])
    return jsonify(items=items)


@dashboard_bp.get("/api/status")
def status_api():
    """Return current capture status and mode."""
    service = current_app.extensions["traffic_service"]
    return jsonify(service.status())


@dashboard_bp.post("/api/mode")
def set_mode_api():
    """Switch selected mode only when capture is stopped."""
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode")
    if mode not in {"LIVE", "DEMO"}:
        return jsonify(error="Mode must be LIVE or DEMO."), 400
    service = current_app.extensions["traffic_service"]
    try:
        service.set_mode(mode)
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 409
    return jsonify(service.status())
