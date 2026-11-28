"""Tunable thresholds and built-in defensive detection rules."""

from config import (
    ALERT_COOLDOWN_SECONDS,
    ALLOWED_PORTS,
    CONNECTION_THRESHOLD,
    CONNECTION_WINDOW_SECONDS,
    DNS_BLOCKLIST,
    DNS_MAX_LENGTH,
    DNS_REQUEST_THRESHOLD,
    DNS_REQUEST_WINDOW_SECONDS,
    REQUEST_THRESHOLD,
    REQUEST_WINDOW_SECONDS,
)

RULES = {
    "connection_threshold": CONNECTION_THRESHOLD,
    "connection_window_seconds": CONNECTION_WINDOW_SECONDS,
    "request_threshold": REQUEST_THRESHOLD,
    "request_window_seconds": REQUEST_WINDOW_SECONDS,
    "alert_cooldown_seconds": ALERT_COOLDOWN_SECONDS,
    "allowed_ports": ALLOWED_PORTS,
    "dns_blocklist": DNS_BLOCKLIST,
    "dns_max_length": DNS_MAX_LENGTH,
    "dns_request_threshold": DNS_REQUEST_THRESHOLD,
    "dns_request_window_seconds": DNS_REQUEST_WINDOW_SECONDS,
}

