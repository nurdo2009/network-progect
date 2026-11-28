"""Typed data shapes shared by the database and analyzers."""

from __future__ import annotations

from typing import NotRequired, TypedDict


class PacketRecord(TypedDict):
    timestamp: str
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    size: int
    direction: str
    dns_query: str | None
    tls_sni: NotRequired[str | None]
    mode: str


class AlertRecord(TypedDict):
    timestamp: str
    level: str
    rule: str
    source_ip: str
    message: str
    mode: str

