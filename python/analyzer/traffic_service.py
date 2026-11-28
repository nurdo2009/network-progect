"""Coordinate capture, DEMO generation, detection, and batched SQLite writes."""

from __future__ import annotations

import ipaddress
import logging
import queue
import socket
import threading
import time
from typing import Any

from analyzer.demo_generator import generate_demo_stream
from analyzer.packet_capture import PacketCapture
from config import DEMO_INTERVAL_SECONDS, PACKET_BATCH_INTERVAL_SECONDS, PACKET_BATCH_SIZE
from database import db
from database.models import AlertRecord, PacketRecord
from security.detection import Detector

LOGGER = logging.getLogger(__name__)
QueueItem = tuple[str, dict[str, Any]]


def get_local_ips() -> set[str]:
    """Return local IPv4/IPv6 addresses known to the operating system."""
    addresses = {"127.0.0.1", "::1"}
    try:
        host_name = socket.gethostname()
        for result in socket.getaddrinfo(host_name, None):
            address = result[4][0]
            try:
                addresses.add(str(ipaddress.ip_address(address)))
            except ValueError:
                LOGGER.debug("Ignoring invalid local interface address")
    except OSError:
        LOGGER.exception("Unable to enumerate local addresses")
    return addresses


class TrafficService:
    """Own runtime mode, capture worker, and asynchronous persistence queue."""

    def __init__(self, initial_mode: str = "DEMO") -> None:
        if initial_mode not in {"DEMO", "LIVE"}:
            raise ValueError("initial_mode must be DEMO or LIVE")
        self.mode = initial_mode
        self.running = False
        self.interface: str | None = None
        self.last_error: str | None = None
        self._queue: queue.Queue[QueueItem] = queue.Queue(maxsize=5000)
        self._stop = threading.Event()
        self._writer_shutdown = threading.Event()
        self._writer: threading.Thread | None = None
        self._producer: threading.Thread | None = None
        self._capture: PacketCapture | None = None
        self._detector = Detector()
        self._local_ips = get_local_ips()
        self._lock = threading.RLock()
        self._dropped = 0

    @property
    def dropped_packets(self) -> int:
        """Return the number of records dropped because the queue was full."""
        return self._dropped

    def start_writer(self) -> None:
        """Start the single batched database writer."""
        self._stop.clear()
        if self._writer and self._writer.is_alive():
            return
        self._writer = threading.Thread(
            target=self._writer_loop, name="database-writer", daemon=True
        )
        self._writer.start()

    def set_mode(self, mode: str) -> None:
        """Switch data source while capture is stopped."""
        if mode not in {"DEMO", "LIVE"}:
            raise ValueError("Mode must be DEMO or LIVE.")
        with self._lock:
            if self.running:
                raise RuntimeError("Stop capture before switching mode.")
            self.mode = mode
            self.last_error = None

    def start(self, mode: str, interface: str | None = None) -> None:
        """Start DEMO or LIVE ingestion, rejecting conflicting transitions."""
        self.set_mode(mode)
        with self._lock:
            if self.running:
                raise RuntimeError("Capture is already running.")
            self._stop.clear()
            self.start_writer()
            self.last_error = None
            self.running = True
            if mode == "DEMO":
                self._producer = threading.Thread(
                    target=self._demo_loop, name="demo-generator", daemon=True
                )
                self._producer.start()
                return
            if not interface:
                self.running = False
                raise ValueError("Choose a network interface before starting LIVE capture.")
            self.interface = interface
            self._capture = PacketCapture(self._enqueue_packet, self._local_ips)
            try:
                self._capture.start(interface)
            except (RuntimeError, ValueError) as exc:
                self.running = False
                self._capture = None
                raise RuntimeError(str(exc)) from exc

    def stop(self) -> None:
        """Stop the active producer/capture without discarding queued records."""
        with self._lock:
            self.running = False
            self._stop.set()
            producer = self._producer
            capture = self._capture
        if capture:
            capture.stop()
            if capture.error:
                self.last_error = capture.error
        if producer and producer.is_alive():
            producer.join(timeout=3)
        self._flush_queue()
        self._producer = None
        self._capture = None

    def shutdown(self) -> None:
        """Stop capture and drain the writer during application shutdown."""
        self.stop()
        self._writer_shutdown.set()
        if self._writer and self._writer.is_alive():
            self._writer.join(timeout=3)

    def status(self) -> dict[str, Any]:
        """Return status fields safe to expose in the local UI."""
        capture_error = self._capture.error if self._capture else None
        if capture_error:
            self.last_error = capture_error
            self.running = False
        return {
            "mode": self.mode,
            "running": self.running,
            "interface": self.interface,
            "error": self.last_error,
            "dropped_packets": self._dropped,
            "queue_size": self._queue.qsize(),
        }

    def _enqueue_packet(self, packet: PacketRecord) -> None:
        """Queue packet and detector results without blocking capture."""
        try:
            self._queue.put_nowait(("packet", packet))
            for alert in self._detector.inspect(packet):
                try:
                    self._queue.put_nowait(("alert", alert))
                except queue.Full:
                    self._dropped += 1
        except queue.Full:
            self._dropped += 1

    def _demo_loop(self) -> None:
        """Generate records only while the selected runtime mode is DEMO."""
        for packet in generate_demo_stream():
            if self._stop.is_set() or not self.running or self.mode != "DEMO":
                break
            self._enqueue_packet(packet)
            self._stop.wait(DEMO_INTERVAL_SECONDS)

    def _writer_loop(self) -> None:
        """Persist small batches and report database errors to the UI."""
        while not self._writer_shutdown.is_set() or not self._queue.empty():
            batch: list[QueueItem] = []
            try:
                batch.append(self._queue.get(timeout=PACKET_BATCH_INTERVAL_SECONDS))
            except queue.Empty:
                continue
            deadline = time.monotonic() + PACKET_BATCH_INTERVAL_SECONDS
            while len(batch) < PACKET_BATCH_SIZE and time.monotonic() < deadline:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            self._persist(batch)

    def _flush_queue(self) -> None:
        """Wait briefly for queued packets to reach SQLite."""
        self._queue.join()

    def _persist(self, batch: list[QueueItem]) -> None:
        """Write packets and alerts from one drained queue batch."""
        packets = [item for kind, item in batch if kind == "packet"]
        alerts = [item for kind, item in batch if kind == "alert"]
        try:
            db.insert_packets(packets)  # type: ignore[arg-type]
            for alert in alerts:
                db.insert_alert(alert)  # type: ignore[arg-type]
            self.last_error = None
        except Exception as exc:
            self.last_error = f"Database write failed: {exc}"
            LOGGER.exception("Failed to persist traffic batch")
        finally:
            for _ in batch:
                self._queue.task_done()

