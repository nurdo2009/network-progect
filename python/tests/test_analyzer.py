from __future__ import annotations

from types import SimpleNamespace

import pytest

from analyzer.demo_generator import generate_demo_stream
from analyzer.ip_analyzer import classify_ip
from analyzer.packet_parser import parse_packet
from security.detection import Detector
from security.rules import RULES


class FakePacket:
    def __init__(self, layers: dict[str, object], size: int = 128) -> None:
        self.layers = layers
        self.size = size

    def getlayer(self, name: str) -> object | None:
        return self.layers.get(name)

    def __len__(self) -> int:
        return self.size


def test_packet_parser_extracts_only_metadata() -> None:
    packet = FakePacket({
        "IP": SimpleNamespace(src="192.168.1.5", dst="8.8.8.8"),
        "UDP": SimpleNamespace(sport=53000, dport=53),
        "DNS": SimpleNamespace(qd=SimpleNamespace(qname=b"example.org.")),
    })

    result = parse_packet(packet, "LIVE", {"192.168.1.5"})

    assert result is not None
    assert result["src_ip"] == "192.168.1.5"
    assert result["dst_port"] == 53
    assert result["protocol"] == "DNS"
    assert result["dns_query"] == "example.org"
    assert result["direction"] == "outgoing"
    assert result["size"] == 128
    assert result["mode"] == "LIVE"
    assert "payload" not in result


def test_packet_parser_ignores_non_ip_and_rejects_unknown_mode() -> None:
    assert parse_packet(FakePacket({}), "DEMO") is None
    with pytest.raises(ValueError):
        parse_packet(FakePacket({}), "CAPTURE")


def test_packet_parser_extracts_tls_server_name_metadata() -> None:
    packet = FakePacket({
        "IP": SimpleNamespace(src="192.168.1.5", dst="93.184.216.34"),
        "TCP": SimpleNamespace(sport=51000, dport=443),
        "TLSClientHello": SimpleNamespace(
            ext=[SimpleNamespace(servernames=[
                SimpleNamespace(servername=b"example.org")
            ])]
        ),
    })

    result = parse_packet(packet, "LIVE", {"192.168.1.5"})

    assert result is not None
    assert result["protocol"] == "HTTPS"
    assert result["tls_sni"] == "example.org"


def test_demo_stream_generates_all_three_alert_levels(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RULES, "alert_cooldown_seconds", 0)
    packets = generate_demo_stream()
    detector = Detector()
    alerts = [
        alert
        for _ in range(3)
        for alert in detector.inspect(next(packets), monotonic_time=10 + _)
    ]

    assert {alert["level"] for alert in alerts} == {"Low", "Medium", "High"}
    assert all(alert["mode"] == "DEMO" for alert in alerts)


def test_connection_rate_threshold_and_cooldown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(RULES, "connection_threshold", 2)
    monkeypatch.setitem(RULES, "connection_window_seconds", 10)
    monkeypatch.setitem(RULES, "alert_cooldown_seconds", 30)
    detector = Detector()
    packet = {
        "mode": "LIVE",
        "src_ip": "192.168.1.2",
        "src_port": 50000,
        "dst_ip": "192.168.1.3",
        "dst_port": 443,
        "protocol": "TCP",
        "dns_query": None,
    }

    assert not detector.inspect(packet, monotonic_time=1)
    second_flow = {**packet, "dst_port": 80}
    alerts = detector.inspect(second_flow, monotonic_time=2)
    assert [alert["rule"] for alert in alerts] == ["connection_rate"]
    assert detector.inspect(second_flow, monotonic_time=3) == []


@pytest.mark.parametrize(
    ("address", "expected"),
    [("192.168.1.1", "local"), ("2001:4860:4860::8888", "external"), ("nope", "invalid")],
)
def test_ip_classification(address: str, expected: str) -> None:
    assert classify_ip(address) == expected

