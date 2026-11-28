"""Packet analyzer pages and capture controls."""

import ipaddress

from flask import Blueprint, current_app, jsonify, render_template, request

from analyzer.packet_capture import available_interfaces
from config import PACKET_PAGE_SIZE
from database.db import list_packets

traffic_bp = Blueprint("traffic", __name__)
VALID_PROTOCOLS = {"TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS", "OTHER"}


@traffic_bp.get("/traffic")
def traffic_page():
    """Render the packet analyzer."""
    return render_template("traffic.html")


@traffic_bp.get("/api/interfaces")
def interfaces_api():
    """List local capture interfaces if Scapy is installed."""
    try:
        return jsonify(interfaces=available_interfaces())
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 503


@traffic_bp.post("/api/capture/start")
def start_capture_api():
    """Start selected mode, requiring permission confirmation for LIVE."""
    payload = request.get_json(silent=True) or {}
    service = current_app.extensions["traffic_service"]
    mode = payload.get("mode", service.mode)
    interface = payload.get("interface")
    if mode == "LIVE" and payload.get("authorized") is not True:
        return jsonify(error="Confirm that you are authorized to monitor this network."), 403
    if mode not in {"LIVE", "DEMO"}:
        return jsonify(error="Mode must be LIVE or DEMO."), 400
    if mode == "LIVE":
        if not isinstance(interface, str) or not interface or len(interface) > 256:
            return jsonify(error="Choose a valid network interface."), 400
    try:
        service.start(mode, interface)
    except (RuntimeError, ValueError) as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(service.status()), 202


@traffic_bp.post("/api/capture/stop")
def stop_capture_api():
    """Stop capture and flush pending metadata."""
    service = current_app.extensions["traffic_service"]
    service.stop()
    return jsonify(service.status())


@traffic_bp.get("/api/packets")
def packets_api():
    """Return a validated, paginated packet list."""
    service = current_app.extensions["traffic_service"]
    ip = request.args.get("ip", "").strip() or None
    protocol = request.args.get("protocol", "").strip().upper() or None
    port_text = request.args.get("port", "").strip()
    page_text = request.args.get("page", "1")
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return jsonify(error="Invalid IP address."), 400
    if protocol and protocol not in VALID_PROTOCOLS:
        return jsonify(error="Unsupported protocol filter."), 400
    port = None
    if port_text:
        if not port_text.isdecimal() or not 1 <= int(port_text) <= 65535:
            return jsonify(error="Port must be an integer from 1 to 65535."), 400
        port = int(port_text)
    if not page_text.isdecimal() or not 1 <= int(page_text) <= 100000:
        return jsonify(error="Page must be an integer from 1 to 100000."), 400
    return jsonify(list_packets(
        service.mode, ip=ip, port=port, protocol=protocol,
        page=int(page_text), page_size=PACKET_PAGE_SIZE,
    ))
