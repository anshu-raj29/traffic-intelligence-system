from __future__ import annotations

import logging
from pathlib import Path

import pandas as pd

from utils.config import ALERT_LOG_PATH, LOGS_DIR, TRAFFIC_LOG_PATH


def setup_logging() -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=TRAFFIC_LOG_PATH,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        force=True,
    )


def write_packet_log(df: pd.DataFrame, path: Path = TRAFFIC_LOG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        for row in df.tail(50).itertuples(index=False):
            file.write(
                f"{row.timestamp} | {row.source_ip} -> {row.destination_ip} | "
                f"{row.protocol} | size={row.packet_size} | latency={row.latency_ms}ms\n"
            )


def write_alert_log(alerts: list[dict], path: Path = ALERT_LOG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        for alert in alerts:
            file.write(
                f"[{alert['severity']}] {alert['message']} | "
                f"signal={alert['signal']} | value={alert['value']}\n"
            )
