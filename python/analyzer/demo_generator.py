"""Deterministic and varied synthetic packet metadata for DEMO mode only."""

from __future__ import annotations

import random
from datetime import datetime, timezone
from typing import Iterator

from database.models import PacketRecord

DEMO_HOSTS = ("192.168.1.10", "192.168.1.24", "192.168.1.31")
DEMO_EXTERNALS = ("203.0.113.20", "198.51.100.45", "8.8.8.8")


def generate_demo_packet(index: int, rng: random.Random | None = None) -> PacketRecord:
    """Generate an explicitly labelled demo packet record."""
    source = rng or random.Random(index)
    src_ip = source.choice(DEMO_HOSTS)
    dst_ip = source.choice(DEMO_EXTERNALS)
    kind = source.choices(
        ("TCP", "UDP", "DNS", "HTTP", "HTTPS", "ICMP"),
        weights=(35, 18, 15, 12, 15, 5),
        k=1,
    )[0]
    port_map = {
        "TCP": (source.randint(1024, 65535), source.choice((22, 445, 3389, 8080, 9001))),
        "UDP": (source.randint(1024, 65535), source.choice((123, 500, 1900, 5353))),
        "DNS": (source.randint(1024, 65535), 53),
        "HTTP": (source.randint(1024, 65535), 80),
        "HTTPS": (source.randint(1024, 65535), 443),
        "ICMP": (None, None),
    }
    src_port, dst_port = port_map[kind]
    return PacketRecord(
        timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=kind,
        size=source.randint(64, 1500),
        direction="outgoing",
        dns_query="malware.example" if kind == "DNS" and index % 20 == 0 else (
            "updates.example.net" if kind == "DNS" else None
        ),
        mode="DEMO",
    )


def generate_demo_stream(seed: int = 0) -> Iterator[PacketRecord]:
    """Yield an unbounded stream of DEMO packet records."""
    rng = random.Random(seed)
    index = 0
    while True:
        if index % 20 == 0:
            packet = generate_demo_packet(index, rng)
            packet.update(protocol="DNS", dst_port=53, dns_query="malware.example")
            yield packet
        elif index % 20 == 1:
            packet = generate_demo_packet(index, rng)
            packet.update(protocol="DNS", dst_port=53, dns_query="x" * 101 + ".example")
            yield packet
        elif index % 20 == 2:
            packet = generate_demo_packet(index, rng)
            packet.update(protocol="TCP", dst_port=9001, dns_query=None)
            yield packet
        else:
            yield generate_demo_packet(index, rng)
        index += 1

