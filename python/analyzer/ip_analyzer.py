"""IP address classification and activity summaries."""

from __future__ import annotations

import ipaddress
from collections import Counter
from collections.abc import Iterable
from typing import Any


def classify_ip(address: str) -> str:
    """Classify an IPv4 or IPv6 address as local, external, or invalid."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "invalid"
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return "local"
    return "external"


def summarize_ips(packets: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Count packet appearances for source and destination IP addresses."""
    counts: Counter[str] = Counter()
    for packet in packets:
        counts[str(packet["src_ip"])] += 1
        counts[str(packet["dst_ip"])] += 1
    return [
        {"ip": address, "count": count, "type": classify_ip(address)}
        for address, count in counts.most_common()
    ]

