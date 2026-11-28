"""Protocol metadata classification utilities."""

from __future__ import annotations

from typing import Any


def protocol_details(packet: dict[str, Any]) -> dict[str, Any]:
    """Expose protocol-relevant metadata without packet contents."""
    protocol = str(packet.get("protocol", "OTHER"))
    details: dict[str, Any] = {
        "protocol": protocol,
        "src_ip": packet.get("src_ip"),
        "dst_ip": packet.get("dst_ip"),
        "src_port": packet.get("src_port"),
        "dst_port": packet.get("dst_port"),
        "size": packet.get("size", 0),
    }
    if protocol == "HTTPS":
        details["sni"] = packet.get("tls_sni")
    elif protocol == "DNS":
        details["dns_query"] = packet.get("dns_query")
    return details

