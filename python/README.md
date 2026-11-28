# Network Traffic Analyzer

A local-first SOC dashboard for viewing packet metadata, protocol/IP activity, and simple rule-based security alerts. The application never stores packet payloads and does not decrypt HTTPS. Use LIVE capture only on networks you own or are explicitly authorized to monitor.

## Requirements

- Windows 11
- Python 3.12 or newer
- Npcap for LIVE capture (DEMO does not need Npcap or administrator rights)
- Administrator terminal for LIVE packet capture on Windows

## Install and run

Open this folder in VS Code, then use PowerShell in the integrated terminal:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. The server binds to loopback only; do not expose it through a network-facing proxy. Debug mode is disabled.

If PowerShell prevents environment activation, either use `.\.venv\Scripts\python.exe app.py` directly or allow script activation for the current user according to your organization's policy.

## Modes

- **DEMO** is the default. Start capture from Packet Analyzer; generated records and alerts are always tagged `DEMO`. The demo stream exercises Low, Medium, and High alert rules.
- **LIVE** requires Npcap, an available interface, administrator privileges, and confirmation in the UI that you are authorized to monitor that network. Choose one interface; only that interface is sniffed. LIVE records contain observed metadata, not generated values.
- Stop capture before changing modes. Each database query, dashboard, alert list, and export is scoped to the selected mode.
- Set the startup mode with `NTA_MODE=DEMO` or `NTA_MODE=LIVE`. Startup selection does not start sniffing; the UI confirmation is still required.

## Npcap on Windows

1. Install Npcap from <https://npcap.com/#download>.
2. During setup, enable **Install Npcap in WinPcap API-compatible Mode** if offered.
3. Restart VS Code after installation if the network interfaces do not appear.
4. Open VS Code as Administrator only when starting an authorized LIVE capture.
5. In Packet Analyzer, refresh the interface list and select the interface connected to your own test network.

DEMO mode remains available if Npcap is missing or the process is not elevated.

## Configuration and data

- `config.py` contains local bind, batch size, demo interval, thresholds, allowed ports, DNS rules, and export bounds. Detection values can also be edited in `security/rules.py`.
- Environment variables: `NTA_MODE`, `NTA_PORT`, `NTA_SECRET_KEY`, `NTA_DATABASE_PATH`, `NTA_LOG_PATH`.
- SQLite database: `data/traffic.db` (WAL enabled; mode is stored on every packet and alert).
- Rotating log: `data/app.log` (up to 1 MB per file, three backups).
- Packet inserts are queued and written in batches on a background worker. If the bounded queue fills, the dashboard reports dropped records.
- HTTPS is metadata-only. The parser may record SNI when it is present in a visible TLS ClientHello; it does not decrypt TLS or retain payload bytes.

## Dashboard and API

- Dashboard updates over Socket.IO about every 1.5 seconds and shows packet counters, protocol mix, active IPs, traffic history, and recent alerts.
- Packet Analyzer supports validated IP/port/protocol filters, pagination, interface selection, and start/stop controls.
- Security Alerts shows Low/Medium/High events with per-rule cooldowns.
- Reports exports bounded packet and alert history as CSV or JSON, filtered by mode and date.
- Read-only local endpoints include `/api/status`, `/api/dashboard`, `/api/ips`, `/api/packets`, and `/api/alerts`. Capture control endpoints are local-only and require JSON; LIVE start additionally requires an explicit authorization confirmation.

## Tests

```powershell
python -m pytest -q
```

## Troubleshooting

- **No interfaces / Npcap unavailable:** verify Npcap installation, restart VS Code, and use DEMO meanwhile.
- **Permission denied starting LIVE:** start VS Code as Administrator and confirm the selected adapter is enabled. Never run LIVE without authorization.
- **Capture starts but sees no traffic:** choose the active adapter; switched/Wi-Fi adapters may expose only traffic visible to that host.
- **Address already in use:** set `NTA_PORT` to another local port, then open the matching `127.0.0.1:<port>`.
- **Database or export error:** inspect `data/app.log`; close other programs holding the DB and confirm its directory is writable.
- **Socket.IO is offline:** reload the page after the server is ready; the dashboard also refreshes data through its HTTP APIs.

