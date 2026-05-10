from __future__ import annotations

import pandas as pd


def enrich_packets(df: pd.DataFrame) -> pd.DataFrame:
    """Add time buckets and derived traffic metrics to packet metadata."""
    data = df.copy()
    data["timestamp_dt"] = pd.to_datetime(data["timestamp"], utc=True)
    data["time_bucket"] = data["timestamp_dt"].dt.floor("5s")
    data["bandwidth_kbps"] = (data["packet_size"] * 8) / 1000
    data["connection_key"] = (
        data["source_ip"].astype(str)
        + " -> "
        + data["destination_ip"].astype(str)
        + ":"
        + data["destination_port"].fillna(0).astype(int).astype(str)
    )
    return data


def traffic_summary(df: pd.DataFrame) -> dict:
    data = enrich_packets(df)
    return {
        "total_packets": int(len(data)),
        "active_connections": int(data["connection_key"].nunique()),
        "avg_latency_ms": round(float(data["latency_ms"].mean()), 2),
        "p95_latency_ms": round(float(data["latency_ms"].quantile(0.95)), 2),
        "total_bandwidth_kbps": round(float(data["bandwidth_kbps"].sum()), 2),
        "unique_sources": int(data["source_ip"].nunique()),
        "unique_destinations": int(data["destination_ip"].nunique()),
    }


def protocol_distribution(df: pd.DataFrame) -> pd.DataFrame:
    counts = df["protocol"].value_counts().rename_axis("protocol").reset_index(name="packets")
    counts["percentage"] = (counts["packets"] / counts["packets"].sum() * 100).round(2)
    return counts


def top_sources(df: pd.DataFrame, limit: int = 10) -> pd.DataFrame:
    return (
        df.groupby("source_ip")
        .agg(packets=("source_ip", "size"), avg_latency_ms=("latency_ms", "mean"))
        .sort_values("packets", ascending=False)
        .head(limit)
        .reset_index()
    )


def top_destination_ports(df: pd.DataFrame, limit: int = 10) -> pd.DataFrame:
    port_df = df.dropna(subset=["destination_port"]).copy()
    port_df["destination_port"] = port_df["destination_port"].astype(int)
    return (
        port_df.groupby("destination_port")
        .agg(packets=("destination_port", "size"), avg_size=("packet_size", "mean"))
        .sort_values("packets", ascending=False)
        .head(limit)
        .reset_index()
    )


def traffic_trend(df: pd.DataFrame) -> pd.DataFrame:
    data = enrich_packets(df)
    return (
        data.groupby("time_bucket")
        .agg(
            packets=("protocol", "size"),
            bandwidth_kbps=("bandwidth_kbps", "sum"),
            avg_latency_ms=("latency_ms", "mean"),
        )
        .reset_index()
    )


def suspicious_heatmap_frame(df: pd.DataFrame) -> pd.DataFrame:
    data = df.copy()
    data["latency_band"] = pd.cut(
        data["latency_ms"],
        bins=[0, 50, 100, 200, 500, 1000],
        labels=["0-50", "50-100", "100-200", "200-500", "500+"],
    )
    return pd.crosstab(data["protocol"], data["latency_band"])
