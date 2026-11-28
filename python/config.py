"""Application configuration for the Network Traffic Analyzer."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATABASE_PATH = Path(os.getenv("NTA_DATABASE_PATH", DATA_DIR / "traffic.db"))
LOG_PATH = Path(os.getenv("NTA_LOG_PATH", DATA_DIR / "app.log"))

APP_MODE = os.getenv("NTA_MODE", "DEMO").upper()
if APP_MODE not in {"DEMO", "LIVE"}:
    raise ValueError("NTA_MODE must be DEMO or LIVE.")

HOST = "127.0.0.1"
PORT = int(os.getenv("NTA_PORT", "5000"))
DEBUG = False
SECRET_KEY = os.getenv("NTA_SECRET_KEY") or os.urandom(32)

PACKET_BATCH_SIZE = 50
PACKET_BATCH_INTERVAL_SECONDS = 1.0
DEMO_INTERVAL_SECONDS = 0.35
LIVE_SOCKET_FILTER = "ip or ip6"
CONNECTION_WINDOW_SECONDS = 10
CONNECTION_THRESHOLD = 30
REQUEST_WINDOW_SECONDS = 10
REQUEST_THRESHOLD = 100
ALERT_COOLDOWN_SECONDS = 60
ALLOWED_PORTS = {
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 445, 465, 587, 993, 995,
    3306, 3389, 5432, 8080, 8443,
}
DNS_BLOCKLIST = {"malware.example", "phishing.example"}
DNS_MAX_LENGTH = 100
DNS_REQUEST_WINDOW_SECONDS = 10
DNS_REQUEST_THRESHOLD = 30
PACKET_PAGE_SIZE = 50
MAX_EXPORT_ROWS = 10000

