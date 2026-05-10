from __future__ import annotations

from datetime import datetime, timezone
import socket
import threading
from typing import Callable

import pandas as pd

try:
    from scapy.all import DNS, ICMP, IP, TCP, UDP, sniff
except Exception:  # pragma: no cover - Scapy may require elevated OS permissions.
    DNS = ICMP = IP = TCP = UDP = None
    sniff = None


def local_interface_metadata() -> dict:
    """Return basic host network metadata using socket programming."""
    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except socket.gaierror:
        local_ip = "127.0.0.1"
    return {"hostname": hostname, "local_ip": local_ip}


def packet_to_metadata(packet) -> dict | None:
    """Convert a Scapy packet into safe metadata without reading payload content."""
    if IP is None or IP not in packet:
        return None

    protocol = "OTHER"
    src_port = None
    dst_port = None
    if TCP in packet:
        protocol = "TCP"
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        if dst_port in [80, 8080]:
            protocol = "HTTP"
        elif dst_port in [443, 8443]:
            protocol = "HTTPS"
    elif UDP in packet:
        protocol = "UDP"
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
        if DNS in packet or dst_port == 53:
            protocol = "DNS"
    elif ICMP in packet:
        protocol = "ICMP"

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "source_ip": packet[IP].src,
        "destination_ip": packet[IP].dst,
        "protocol": protocol,
        "source_port": src_port,
        "destination_port": dst_port,
        "packet_size": int(len(packet)),
        "latency_ms": 0.0,
        "tcp_flags": str(packet[TCP].flags) if TCP in packet else "",
        "metadata": "captured_metadata_only",
    }


def capture_packets(count: int = 100, timeout: int = 15) -> pd.DataFrame:
    """Capture packet metadata with Scapy. Requires supported OS permissions."""
    if sniff is None:
        return pd.DataFrame()
    packets = sniff(count=count, timeout=timeout, store=True)
    rows = [packet_to_metadata(packet) for packet in packets]
    rows = [row for row in rows if row is not None]
    return pd.DataFrame(rows)


class PacketCaptureWorker:
    """Background capture helper for optional live packet metadata collection."""

    def __init__(self, on_packet_batch: Callable[[pd.DataFrame], None], count: int = 100):
        self.on_packet_batch = on_packet_batch
        self.count = count
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        frame = capture_packets(count=self.count)
        if not frame.empty:
            self.on_packet_batch(frame)
