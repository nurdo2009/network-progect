"""Metadata-based detection with per-mode alert cooldowns."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from database.models import AlertRecord
from security.rules import RULES


class Detector:
    """Detect simple traffic anomalies without inspecting payload bytes."""

    def __init__(self) -> None:
        self._connections: dict[
            tuple[str, str], deque[tuple[float, str]]
        ] = defaultdict(deque)
        self._requests: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._dns_requests: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._last_alert: dict[tuple[str, str, str], float] = {}

    def inspect(
        self,
        packet: dict[str, Any],
        *,
        monotonic_time: float | None = None,
    ) -> list[AlertRecord]:
        """Evaluate one packet and return any newly raised alert metadata."""
        now = time.monotonic() if monotonic_time is None else monotonic_time
        mode = str(packet["mode"])
        source_ip = str(packet["src_ip"])
        alerts: list[AlertRecord] = []
        if packet.get("protocol") in {"TCP", "UDP", "HTTP", "HTTPS"}:
            flow_key = "|".join(str(packet.get(key) or "") for key in (
                "protocol", "src_port", "dst_ip", "dst_port"
            ))
            connections = self._connections[(mode, source_ip)]
            self._record_flow_window(
                connections, flow_key, now,
                RULES["connection_window_seconds"],
            )
            if len({flow for _, flow in connections}) >= RULES["connection_threshold"]:
                alerts.append(self._alert(
                    mode, "High", "connection_rate", source_ip,
                    "High connection frequency from one source address.", now,
                ))
        self._record_window(
            self._requests[(mode, source_ip)], now,
            RULES["request_window_seconds"],
        )
        if len(self._requests[(mode, source_ip)]) >= RULES["request_threshold"]:
            alerts.append(self._alert(
                mode, "Medium", "request_rate", source_ip,
                "High packet request rate from one source address.", now,
            ))

        destination_port = packet.get("dst_port")
        if destination_port is not None and destination_port not in RULES["allowed_ports"]:
            alerts.append(self._alert(
                mode, "Low", "unusual_port", source_ip,
                f"Traffic observed on destination port {destination_port}.", now,
            ))

        query = str(packet.get("dns_query") or "").rstrip(".").lower()
        if query:
            dns_window = self._dns_requests[(mode, source_ip)]
            self._record_window(
                dns_window, now, RULES["dns_request_window_seconds"]
            )
            if len(dns_window) >= RULES["dns_request_threshold"]:
                alerts.append(self._alert(
                    mode, "Medium", "dns_query_rate", source_ip,
                    "High DNS query frequency from one source address.", now,
                ))
            if query in RULES["dns_blocklist"] or any(
                query.endswith("." + domain) for domain in RULES["dns_blocklist"]
            ):
                alerts.append(self._alert(
                    mode, "High", "dns_blocklist", source_ip,
                    f"DNS query matched a configured blocklist rule: {query}", now,
                ))
            try:
                valid_dns = len(query) <= RULES["dns_max_length"] and all(
                    len(label) <= 63 for label in query.split(".")
                )
                ipaddress.ip_address(source_ip)
            except ValueError:
                valid_dns = False
            if not valid_dns:
                alerts.append(self._alert(
                    mode, "Medium", "dns_name_length", source_ip,
                    "DNS query has an invalid or unusually long name.", now,
                ))

        return [alert for alert in alerts if alert]

    @staticmethod
    def _record_window(window: deque[float], now: float, seconds: int) -> None:
        """Append the current event and discard timestamps outside a time window."""
        window.append(now)
        while window and now - window[0] > seconds:
            window.popleft()

    @staticmethod
    def _record_flow_window(
        window: deque[tuple[float, str]], flow_key: str, now: float, seconds: int
    ) -> None:
        """Track unique observed flows and discard those outside the time window."""
        window.append((now, flow_key))
        while window and now - window[0][0] > seconds:
            window.popleft()

    def _alert(
        self, mode: str, level: str, rule: str, source_ip: str, message: str, now: float
    ) -> AlertRecord | None:
        """Build an alert unless its per-mode rule cooldown is still active."""
        key = (mode, source_ip, rule)
        cooldown = float(RULES["alert_cooldown_seconds"])
        if now - self._last_alert.get(key, float("-inf")) < cooldown:
            return None
        self._last_alert[key] = now
        return AlertRecord(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            level=level,
            rule=rule,
            source_ip=source_ip,
            message=message,
            mode=mode,
        )

