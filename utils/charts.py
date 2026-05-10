from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

from anomaly_detector import detect_ml_anomalies
from traffic_analyzer import (
    protocol_distribution,
    suspicious_heatmap_frame,
    top_destination_ports,
    top_sources,
    traffic_summary,
    traffic_trend,
)


def set_chart_style() -> None:
    sns.set_theme(style="darkgrid", context="notebook")
    plt.rcParams["figure.facecolor"] = "#07111f"
    plt.rcParams["axes.facecolor"] = "#0d1b2f"
    plt.rcParams["axes.edgecolor"] = "#1f9cf0"
    plt.rcParams["axes.labelcolor"] = "#dbeafe"
    plt.rcParams["xtick.color"] = "#dbeafe"
    plt.rcParams["ytick.color"] = "#dbeafe"
    plt.rcParams["text.color"] = "#f8fafc"


def save_protocol_pie(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    dist = protocol_distribution(df)
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.pie(dist["packets"], labels=dist["protocol"], autopct="%1.1f%%", startangle=140)
    ax.set_title("Protocol Distribution")
    _save(fig, output)


def save_traffic_trend(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    trend = traffic_trend(df)
    fig, ax = plt.subplots(figsize=(11, 5))
    ax.plot(trend["time_bucket"], trend["packets"], color="#22d3ee", linewidth=2.5, label="Packets")
    ax2 = ax.twinx()
    ax2.plot(trend["time_bucket"], trend["avg_latency_ms"], color="#a78bfa", linewidth=2.0, label="Latency")
    ax.set_title("Packet Frequency and Latency Trend")
    ax.set_xlabel("Time Bucket")
    ax.set_ylabel("Packets")
    ax2.set_ylabel("Avg Latency (ms)")
    fig.autofmt_xdate()
    _save(fig, output)


def save_top_sources(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    top = top_sources(df, limit=10)
    fig, ax = plt.subplots(figsize=(10, 6))
    sns.barplot(data=top, y="source_ip", x="packets", ax=ax, color="#38bdf8")
    ax.set_title("Top Source IPs by Packet Volume")
    ax.set_xlabel("Packets")
    ax.set_ylabel("Source IP")
    _save(fig, output)


def save_top_ports(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    ports = top_destination_ports(df, limit=10)
    fig, ax = plt.subplots(figsize=(9, 5))
    sns.barplot(data=ports, x="destination_port", y="packets", ax=ax, color="#818cf8")
    ax.set_title("Top Destination Ports")
    ax.set_xlabel("Destination Port")
    ax.set_ylabel("Packets")
    _save(fig, output)


def save_latency_distribution(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    fig, ax = plt.subplots(figsize=(10, 5))
    sns.histplot(data=df, x="latency_ms", hue="protocol", bins=35, element="step", ax=ax)
    ax.set_title("Latency Distribution by Protocol")
    ax.set_xlabel("Latency (ms)")
    _save(fig, output)


def save_suspicious_heatmap(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    heatmap = suspicious_heatmap_frame(df)
    fig, ax = plt.subplots(figsize=(9, 6))
    sns.heatmap(heatmap, annot=True, fmt="d", cmap="mako", ax=ax)
    ax.set_title("Protocol vs Latency-Band Heatmap")
    _save(fig, output)


def save_anomaly_scatter(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    scored = detect_ml_anomalies(df)
    fig, ax = plt.subplots(figsize=(10, 6))
    sns.scatterplot(
        data=scored,
        x="packet_size",
        y="latency_ms",
        hue="ml_anomaly",
        palette={0: "#22d3ee", 1: "#ef4444"},
        alpha=0.75,
        ax=ax,
    )
    ax.set_title("Isolation Forest Traffic Anomaly View")
    ax.set_xlabel("Packet Size")
    ax.set_ylabel("Latency (ms)")
    _save(fig, output)


def save_dashboard_overview(df: pd.DataFrame, output: Path) -> None:
    set_chart_style()
    summary = traffic_summary(df)
    dist = protocol_distribution(df)
    trend = traffic_trend(df)
    alerts = int(df.get("ml_anomaly", pd.Series(dtype=int)).sum())

    fig = plt.figure(figsize=(15, 9), facecolor="#07111f", constrained_layout=True)
    grid = fig.add_gridspec(3, 4, height_ratios=[0.8, 1.25, 1.25], hspace=0.45, wspace=0.35)
    fig.suptitle("Traffic Intelligence System - Operations Overview", fontsize=18, fontweight="bold")

    metrics = [
        ("Packets", f"{summary['total_packets']:,}"),
        ("Connections", f"{summary['active_connections']:,}"),
        ("Avg Latency", f"{summary['avg_latency_ms']} ms"),
        ("ML Anomalies", f"{alerts:,}"),
    ]
    for idx, (label, value) in enumerate(metrics):
        ax = fig.add_subplot(grid[0, idx])
        ax.set_facecolor("#0d1b2f")
        ax.text(0.06, 0.66, label, color="#93c5fd", fontsize=11, transform=ax.transAxes)
        ax.text(0.06, 0.24, value, color="#f8fafc", fontsize=24, fontweight="bold", transform=ax.transAxes)
        ax.set_xticks([])
        ax.set_yticks([])
        for spine in ax.spines.values():
            spine.set_edgecolor("#22d3ee")
            spine.set_alpha(0.35)

    ax_protocol = fig.add_subplot(grid[1:, 0:2])
    ax_protocol.set_facecolor("#0d1b2f")
    ax_protocol.pie(dist["packets"], labels=dist["protocol"], autopct="%1.1f%%", startangle=145)
    ax_protocol.set_title("Protocol Share")

    ax_trend = fig.add_subplot(grid[1, 2:])
    ax_trend.set_facecolor("#0d1b2f")
    ax_trend.plot(trend["time_bucket"], trend["packets"], color="#22d3ee", linewidth=2.4)
    ax_trend.set_title("Packet Trend")
    ax_trend.tick_params(axis="x", rotation=20)

    ax_latency = fig.add_subplot(grid[2, 2:])
    ax_latency.set_facecolor("#0d1b2f")
    ax_latency.plot(trend["time_bucket"], trend["avg_latency_ms"], color="#a78bfa", linewidth=2.2)
    ax_latency.set_title("Latency Trend")
    ax_latency.tick_params(axis="x", rotation=20)

    _save(fig, output)


def save_all_charts(df: pd.DataFrame, output_dir: Path) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    chart_map = {
        "protocol_distribution.png": save_protocol_pie,
        "traffic_trend.png": save_traffic_trend,
        "top_source_ips.png": save_top_sources,
        "top_destination_ports.png": save_top_ports,
        "latency_distribution.png": save_latency_distribution,
        "suspicious_heatmap.png": save_suspicious_heatmap,
        "anomaly_scatter.png": save_anomaly_scatter,
        "dashboard_overview.png": save_dashboard_overview,
    }
    paths = []
    for filename, func in chart_map.items():
        path = output_dir / filename
        func(df, path)
        paths.append(path)
    return paths


def _save(fig, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    if not fig.get_constrained_layout():
        fig.tight_layout()
    fig.savefig(output, dpi=170, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
