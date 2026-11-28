"""Security alert views and API."""

from flask import Blueprint, current_app, jsonify, render_template

from database.db import list_alerts

security_bp = Blueprint("security", __name__)


@security_bp.get("/security")
def security_page():
    """Render current alert history."""
    return render_template("security.html")


@security_bp.get("/api/alerts")
def alerts_api():
    """List recent alerts for the active mode."""
    service = current_app.extensions["traffic_service"]
    return jsonify(alerts=list_alerts(service.mode))
