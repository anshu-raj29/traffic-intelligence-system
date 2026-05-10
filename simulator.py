from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import random

import numpy as np
import pandas as pd

from utils.config import (
    COMMON_PORTS,
    ENTERPRISE_SUBNETS,
    EXTERNAL_SUBNETS,
    PROTOCOLS,
    RANDOM_SEED,
)


@dataclass
class TrafficScenario:
    name: str
    burst_probability: float
    port_scan_probability: float
    latency_spike_probability: float
    icmp_spike_probability: float


SCENARIOS = {
    "Normal Operations": TrafficScenario("Normal Operations", 0.06, 0.02, 0.05, 0.03),
    "Traffic Spike": TrafficScenario("Traffic Spike", 0.32, 0.04, 0.14, 0.05),
    "Suspicious Burst": TrafficScenario("Suspicious Burst", 0.22, 0.28, 0.18, 0.16),
    "Congestion Event": TrafficScenario("Congestion Event", 0.18, 0.05, 0.38, 0.08),
}


def _ip_from_subnet(subnet: str) -> str:
    return f"{subnet}.{random.randint(2, 254)}"


def _protocol_port(protocol: str) -> tuple[int | None, int | None]:
    if protocol == "ICMP":
        return None, None
    if protocol == "DNS":
        return random.randint(1024, 65535), 53
    if protocol == "HTTP":
        return random.randint(1024, 65535), random.choice([80, 8080])
    if protocol == "HTTPS":
        return random.randint(1024, 65535), random.choice([443, 8443])
    return random.randint(1024, 65535), random.choice(COMMON_PORTS)


def generate_packet_batch(
    count: int = 220,
    scenario_name: str = "Normal Operations",
    seed: int | None = None,
) -> pd.DataFrame:
    """Generate metadata-only packet records for infrastructure traffic analysis."""
    if seed is not None:
        random.seed(seed)
        np.random.seed(seed)
    else:
        random.seed(RANDOM_SEED + random.randint(1, 100000))

    scenario = SCENARIOS.get(scenario_name, SCENARIOS["Normal Operations"])
    now = datetime.now(timezone.utc)
    rows: list[dict] = []
    scanner_ip = _ip_from_subnet(random.choice(EXTERNAL_SUBNETS))
    burst_src = _ip_from_subnet(random.choice(ENTERPRISE_SUBNETS))

    for idx in range(count):
        is_port_scan = random.random() < scenario.port_scan_probability
        is_burst = random.random() < scenario.burst_probability
        protocol = random.choices(
            PROTOCOLS,
            weights=[42, 22, 7, 11, 8, 10],
            k=1,
        )[0]

        if random.random() < scenario.icmp_spike_probability:
            protocol = "ICMP"

        src_ip = scanner_ip if is_port_scan else _ip_from_subnet(random.choice(ENTERPRISE_SUBNETS))
        if is_burst:
            src_ip = burst_src

        dst_ip = _ip_from_subnet(random.choice(EXTERNAL_SUBNETS + ENTERPRISE_SUBNETS))
        src_port, dst_port = _protocol_port(protocol)
        if is_port_scan and protocol != "ICMP":
            dst_port = random.randint(1, 1024)

        base_size = {
            "TCP": 950,
            "UDP": 620,
            "ICMP": 92,
            "DNS": 180,
            "HTTP": 1200,
            "HTTPS": 1350,
        }[protocol]
        packet_size = int(max(64, np.random.normal(base_size, base_size * 0.28)))

        latency_ms = float(max(1.0, np.random.normal(28, 12)))
        if random.random() < scenario.latency_spike_probability:
            latency_ms += float(np.random.uniform(120, 460))

        timestamp = now + timedelta(milliseconds=idx * random.randint(18, 95))
        timestamp_text = timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        rows.append(
            {
                "timestamp": timestamp_text,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "protocol": protocol,
                "source_port": src_port,
                "destination_port": dst_port,
                "packet_size": packet_size,
                "latency_ms": round(latency_ms, 2),
                "tcp_flags": random.choice(["SYN", "ACK", "PSH-ACK", "FIN", ""]) if protocol == "TCP" else "",
                "metadata": _metadata_for_protocol(protocol, dst_port),
            }
        )

    return pd.DataFrame(rows)


def _metadata_for_protocol(protocol: str, dst_port: int | None) -> str:
    if protocol == "DNS":
        return "query=service.internal"
    if protocol == "HTTP":
        return "method=GET path=/health"
    if protocol == "HTTPS":
        return "tls_sni=service.edge"
    if protocol == "TCP":
        return f"dst_port={dst_port}"
    if protocol == "UDP":
        return f"udp_service={dst_port}"
    return "icmp_type=echo"
