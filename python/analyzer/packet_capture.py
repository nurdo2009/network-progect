"""Safe live packet metadata capture wrapper."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from analyzer.packet_parser import parse_packet
from config import LIVE_SOCKET_FILTER
from database.models import PacketRecord

LOGGER = logging.getLogger(__name__)


def available_interfaces() -> list[str]:
    """List interfaces exposed by Scapy, or raise a useful capture error."""
    try:
        from scapy.all import get_if_list
        from scapy.error import Scapy_Exception
    except ImportError as exc:
        raise RuntimeError(
            "Scapy/Npcap is unavailable. Install Npcap and Scapy to use LIVE mode."
        ) from exc
    try:
        return sorted(set(get_if_list()))
    except (OSError, Scapy_Exception) as exc:
        raise RuntimeError(
            "Scapy/Npcap is unavailable. Install Npcap and Scapy to use LIVE mode."
        ) from exc


class PacketCapture:
    """Run a single-interface Scapy sniffer in a stoppable background thread."""

    def __init__(
        self,
        on_packet: Callable[[PacketRecord], None],
        local_ips: set[str],
    ) -> None:
        self._on_packet = on_packet
        self._local_ips = local_ips
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error: str | None = None

    @property
    def error(self) -> str | None:
        """Return the last capture failure, if any."""
        return self._error

    def start(self, interface: str) -> None:
        """Start capture on exactly the selected interface."""
        if not interface or interface not in available_interfaces():
            raise ValueError("Select a valid capture interface.")
        if self._thread and self._thread.is_alive():
            raise RuntimeError("Packet capture is already running.")
        self._stop.clear()
        self._error = None
        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(interface,),
            name="packet-capture",
            daemon=True,
        )
        self._thread.start()

    def _capture_loop(self, interface: str) -> None:
        """Run Scapy sniff and emit parsed metadata to the caller."""
        try:
            from scapy.all import sniff
            from scapy.error import Scapy_Exception
        except ImportError as exc:
            self._error = (
                "Capture failed because Scapy is unavailable. Install Scapy and Npcap."
            )
            LOGGER.exception("Scapy could not be imported")
            return
        try:
            def handle(packet: Any) -> None:
                record = parse_packet(packet, "LIVE", self._local_ips)
                if record is not None:
                    self._on_packet(record)

            while not self._stop.is_set():
                sniff(
                    iface=interface,
                    filter=LIVE_SOCKET_FILTER,
                    prn=handle,
                    store=False,
                    timeout=1,
                )
        except (ImportError, OSError, RuntimeError, Scapy_Exception, TypeError, ValueError) as exc:
            self._error = (
                "Capture failed. Check Npcap installation, administrator permission, "
                f"and interface availability ({exc})."
            )
            LOGGER.exception("Live packet capture failed on interface %s", interface)

    def stop(self) -> None:
        """Request capture shutdown and wait briefly for the sniffer thread."""
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)

