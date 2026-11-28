"""Convert observed packets into metadata-only records."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from database.models import PacketRecord

TCP_PORTS = {20, 21, 22, 23, 25, 80, 110, 143, 443, 465, 587, 993, 995, 8080, 8443}
UDP_PORTS = {53, 67, 68, 123, 161, 500, 1900, 5353}


def _layer(packet: Any, name: str) -> Any | None:
    """Find a Scapy layer without requiring Scapy at import time."""
    try:
        return packet.getlayer(name)
    except (AttributeError, IndexError, KeyError):
        return None


def _packet_size(packet: Any) -> int:
    """Return observed frame size without retaining its payload."""
    try:
        return max(0, int(len(packet)))
    except (TypeError, ValueError):
        return 0


def parse_packet(packet: Any, mode: str, local_ips: set[str] | None = None) -> PacketRecord | None:
    """Extract IP/transport/DNS metadata from a Scapy packet."""
    if mode not in {"LIVE", "DEMO"}:
        raise ValueError("mode must be LIVE or DEMO")
    ipv4 = _layer(packet, "IP")
    ipv6 = _layer(packet, "IPv6")
    ip_layer = ipv4 or ipv6
    if ip_layer is None:
        return None

    src_ip = str(getattr(ip_layer, "src", ""))
    dst_ip = str(getattr(ip_layer, "dst", ""))
    if not src_ip or not dst_ip:
        return None

    tcp = _layer(packet, "TCP")
    udp = _layer(packet, "UDP")
    icmp = _layer(packet, "ICMP") or _layer(packet, "ICMPv6EchoRequest") or _layer(packet, "ICMPv6EchoReply")
    dns = _layer(packet, "DNS")
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "OTHER"
    if tcp is not None:
        src_port, dst_port = int(tcp.sport), int(tcp.dport)
        protocol = "TCP"
        if dst_port == 443 or src_port == 443:
            protocol = "HTTPS"
        elif dst_port == 80 or src_port == 80:
            protocol = "HTTP"
    elif udp is not None:
        src_port, dst_port = int(udp.sport), int(udp.dport)
        protocol = "UDP"
    elif icmp is not None:
        protocol = "ICMP"

    dns_query: str | None = None
    if dns is not None:
        protocol = "DNS"
        try:
            question = dns.qd
            query_name = getattr(question, "qname", None)
            if query_name:
                dns_query = bytes(query_name).decode("ascii", errors="replace").rstrip(".")
        except (AttributeError, TypeError, UnicodeError):
            dns_query = None

    tls_sni: str | None = None
    if protocol == "HTTPS":
        try:
            hello = _layer(packet, "TLSClientHello")
            extensions = getattr(hello, "ext", []) if hello is not None else []
            for extension in extensions:
                server_names = getattr(extension, "servernames", [])
                if server_names:
                    name = getattr(server_names[0], "servername", b"")
                    tls_sni = bytes(name).decode("ascii", errors="replace")
                    break
        except (AttributeError, TypeError, UnicodeError):
            tls_sni = None

    local_addresses = local_ips or set()
    direction = "outgoing" if src_ip in local_addresses else "incoming"
    record = PacketRecord(
        timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        size=_packet_size(packet),
        direction=direction,
        dns_query=dns_query,
        mode=mode,
    )
    if tls_sni:
        record["tls_sni"] = tls_sni
    return record

