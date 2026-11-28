"""Validated packet and alert report exports."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime

from flask import Blueprint, current_app, jsonify, make_response, render_template, request

from config import MAX_EXPORT_ROWS
from database.db import report_rows

reports_bp = Blueprint("reports", __name__)
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _csv_safe(value: object) -> object:
    """Prevent spreadsheet applications from evaluating exported text as formulas."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _validate_date(value: str | None) -> str | None:
    """Validate a YYYY-MM-DD filter and normalize it for SQLite comparisons."""
    if value is None or value == "":
        return None
    if not DATE_PATTERN.fullmatch(value):
        raise ValueError("Dates must use YYYY-MM-DD format.")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError("Invalid calendar date.") from exc
    return parsed.isoformat()[:10]


@reports_bp.get("/reports")
def reports_page():
    """Render report filters and export actions."""
    return render_template("reports.html")


@reports_bp.get("/api/reports")
def reports_api():
    """Export bounded report rows as CSV or JSON."""
    service = current_app.extensions["traffic_service"]
    requested_mode = request.args.get("mode", service.mode).upper()
    export_format = request.args.get("format", "json").lower()
    if requested_mode not in {"LIVE", "DEMO"}:
        return jsonify(error="Mode must be LIVE or DEMO."), 400
    if export_format not in {"csv", "json"}:
        return jsonify(error="Format must be CSV or JSON."), 400
    try:
        start = _validate_date(request.args.get("start"))
        end = _validate_date(request.args.get("end"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    if start and end and start > end:
        return jsonify(error="Start date must not be after end date."), 400
    if end:
        end = end + "T23:59:59.999999"
    records = report_rows(requested_mode, start, end, MAX_EXPORT_ROWS)
    if export_format == "json":
        response = make_response(json.dumps(records, ensure_ascii=False))
        response.mimetype = "application/json"
    else:
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(("record_type", "id", "timestamp", "mode", "protocol", "source_ip",
                         "source_port", "destination_ip", "destination_port", "size",
                         "direction", "level", "rule", "message", "dns_query", "tls_sni"))
        for packet in records["packets"]:
            writer.writerow(tuple(_csv_safe(value) for value in ("packet", packet["id"], packet["timestamp"], packet["mode"],
                             packet["protocol"], packet["src_ip"], packet["src_port"],
                             packet["dst_ip"], packet["dst_port"], packet["size"],
                             packet["direction"], "", "", "", packet["dns_query"], packet["tls_sni"])))
        for alert in records["alerts"]:
            writer.writerow(tuple(_csv_safe(value) for value in ("alert", alert["id"], alert["timestamp"], alert["mode"], "",
                             alert["source_ip"], "", "", "", "", "", alert["level"],
                             alert["rule"], alert["message"], "", "")))
        response = make_response(output.getvalue())
        response.mimetype = "text/csv"
    response.headers["Content-Disposition"] = (
        f"attachment; filename=network-traffic-{requested_mode.lower()}.{export_format}"
    )
    return response
