from __future__ import annotations

import time

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
import streamlit as st

from anomaly_detector import alert_frame, detect_ml_anomalies, detect_threshold_alerts
from logger import setup_logging, write_alert_log, write_packet_log
from packet_capture import local_interface_metadata
from simulator import SCENARIOS, generate_packet_batch
from traffic_analyzer import (
    protocol_distribution,
    suspicious_heatmap_frame,
    top_destination_ports,
    top_sources,
    traffic_summary,
    traffic_trend,
)
from utils.config import DEFAULT_PACKET_BATCH, MAX_PACKET_HISTORY, ensure_directories


st.set_page_config(
    page_title="Traffic Intelligence System",
    page_icon="TIS",
    layout="wide",
    initial_sidebar_state="expanded",
)


def inject_theme() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background: radial-gradient(circle at top left, #0b2447 0, #07111f 32%, #050914 100%);
            color: #e5f3ff;
        }
        [data-testid="stSidebar"] {
            background: #07111f;
            border-right: 1px solid rgba(56, 189, 248, 0.22);
        }
        .metric-card {
            padding: 18px 20px;
            border: 1px solid rgba(56, 189, 248, 0.24);
            border-radius: 12px;
            background: linear-gradient(145deg, rgba(15, 23, 42, 0.94), rgba(8, 47, 73, 0.62));
            box-shadow: 0 0 28px rgba(34, 211, 238, 0.10);
        }
        .metric-label {
            color: #93c5fd;
            font-size: 13px;
            letter-spacing: .06em;
            text-transform: uppercase;
        }
        .metric-value {
            color: #f8fafc;
            font-size: 30px;
            font-weight: 750;
            margin-top: 4px;
        }
        .alert-critical {
            border-left: 4px solid #ef4444;
            background: rgba(127, 29, 29, 0.26);
            padding: 12px 14px;
            border-radius: 9px;
            margin-bottom: 8px;
        }
        .alert-warning {
            border-left: 4px solid #f59e0b;
            background: rgba(120, 53, 15, 0.22);
            padding: 12px 14px;
            border-radius: 9px;
            margin-bottom: 8px;
        }
        .alert-normal {
            border-left: 4px solid #22c55e;
            background: rgba(20, 83, 45, 0.22);
            padding: 12px 14px;
            border-radius: 9px;
            margin-bottom: 8px;
        }
        h1, h2, h3 {
            color: #f8fafc;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def init_state() -> None:
    ensure_directories()
    setup_logging()
    if "packets" not in st.session_state:
        st.session_state.packets = pd.DataFrame()
    if "last_refresh" not in st.session_state:
        st.session_state.last_refresh = time.time()


def append_packets(frame: pd.DataFrame) -> None:
    combined = pd.concat([st.session_state.packets, frame], ignore_index=True)
    st.session_state.packets = combined.tail(MAX_PACKET_HISTORY).reset_index(drop=True)
    write_packet_log(frame)


def metric_card(label: str, value: str) -> None:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def plot_protocol_pie(df: pd.DataFrame):
    dist = protocol_distribution(df)
    fig, ax = plt.subplots(figsize=(5.8, 4.8), facecolor="#07111f")
    ax.set_facecolor("#07111f")
    ax.pie(dist["packets"], labels=dist["protocol"], autopct="%1.1f%%", startangle=140)
    ax.set_title("Protocol Distribution", color="#f8fafc")
    return fig


def plot_trend(df: pd.DataFrame):
    trend = traffic_trend(df)
    fig, ax = plt.subplots(figsize=(9, 4.5), facecolor="#07111f")
    ax.set_facecolor("#0d1b2f")
    ax.plot(trend["time_bucket"], trend["packets"], color="#22d3ee", linewidth=2.4)
    ax.set_title("Packet Frequency", color="#f8fafc")
    ax.set_ylabel("Packets", color="#dbeafe")
    ax.tick_params(colors="#dbeafe")
    fig.autofmt_xdate()
    return fig


def plot_latency(df: pd.DataFrame):
    fig, ax = plt.subplots(figsize=(9, 4.5), facecolor="#07111f")
    ax.set_facecolor("#0d1b2f")
    sns.lineplot(data=traffic_trend(df), x="time_bucket", y="avg_latency_ms", ax=ax, color="#a78bfa")
    ax.set_title("Latency Trend", color="#f8fafc")
    ax.set_ylabel("Avg Latency (ms)", color="#dbeafe")
    ax.tick_params(colors="#dbeafe")
    fig.autofmt_xdate()
    return fig


def plot_heatmap(df: pd.DataFrame):
    heatmap = suspicious_heatmap_frame(df)
    fig, ax = plt.subplots(figsize=(8, 4.8), facecolor="#07111f")
    ax.set_facecolor("#0d1b2f")
    sns.heatmap(heatmap, annot=True, fmt="d", cmap="mako", ax=ax)
    ax.set_title("Protocol vs Latency Band", color="#f8fafc")
    ax.tick_params(colors="#dbeafe")
    return fig


def render_alerts(alerts: list[dict]) -> None:
    if not alerts:
        st.markdown('<div class="alert-normal">No active suspicious traffic alerts.</div>', unsafe_allow_html=True)
        return
    for alert in alerts:
        css_class = "alert-critical" if alert["severity"] == "CRITICAL" else "alert-warning"
        st.markdown(
            f'<div class="{css_class}"><b>[{alert["severity"]}]</b> {alert["message"]}<br>'
            f'<small>Signal: {alert["signal"]} | Value: {alert["value"]}</small></div>',
            unsafe_allow_html=True,
        )


def main() -> None:
    inject_theme()
    init_state()

    st.sidebar.title("Traffic Intelligence")
    scenario = st.sidebar.selectbox("Traffic scenario", list(SCENARIOS.keys()), index=0)
    batch_size = st.sidebar.slider("Packets per refresh", 80, 500, DEFAULT_PACKET_BATCH, step=20)
    auto_refresh = st.sidebar.toggle("Auto refresh", value=True)
    refresh_seconds = st.sidebar.slider("Refresh interval seconds", 2, 10, 4)

    host_meta = local_interface_metadata()
    st.sidebar.caption(f"Host: {host_meta['hostname']}")
    st.sidebar.caption(f"Local IP: {host_meta['local_ip']}")

    if st.sidebar.button("Generate traffic batch") or st.session_state.packets.empty:
        append_packets(generate_packet_batch(batch_size, scenario))

    if auto_refresh and time.time() - st.session_state.last_refresh >= refresh_seconds:
        append_packets(generate_packet_batch(batch_size, scenario))
        st.session_state.last_refresh = time.time()
        st.rerun()

    df = st.session_state.packets.copy()
    df = detect_ml_anomalies(df)
    alerts = detect_threshold_alerts(df)
    write_alert_log(alerts)
    summary = traffic_summary(df)

    st.title("Traffic Intelligence System")
    st.caption("Metadata-only network traffic monitoring, protocol analytics, anomaly scoring, and alert intelligence.")

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        metric_card("Packets", f"{summary['total_packets']:,}")
    with c2:
        metric_card("Connections", f"{summary['active_connections']:,}")
    with c3:
        metric_card("Alerts", f"{len(alerts):,}")
    with c4:
        metric_card("Avg Latency", f"{summary['avg_latency_ms']} ms")
    with c5:
        metric_card("Bandwidth", f"{summary['total_bandwidth_kbps']:,.0f} kb")

    st.divider()

    left, right = st.columns([1.25, 0.75])
    with left:
        st.subheader("Live Packet Log")
        st.dataframe(
            df[
                [
                    "timestamp",
                    "source_ip",
                    "destination_ip",
                    "protocol",
                    "source_port",
                    "destination_port",
                    "packet_size",
                    "latency_ms",
                    "ml_anomaly",
                ]
            ].tail(160),
            use_container_width=True,
            height=390,
        )
    with right:
        st.subheader("Alert Panel")
        render_alerts(alerts)
        st.subheader("Protocol Share")
        st.pyplot(plot_protocol_pie(df), use_container_width=True)

    chart_a, chart_b = st.columns(2)
    with chart_a:
        st.subheader("Traffic Trend")
        st.pyplot(plot_trend(df), use_container_width=True)
    with chart_b:
        st.subheader("Latency Trend")
        st.pyplot(plot_latency(df), use_container_width=True)

    chart_c, chart_d = st.columns(2)
    with chart_c:
        st.subheader("Suspicious Traffic Heatmap")
        st.pyplot(plot_heatmap(df), use_container_width=True)
    with chart_d:
        st.subheader("Top Destination Ports")
        st.dataframe(top_destination_ports(df), use_container_width=True, height=245)
        st.subheader("Top Source IPs")
        st.dataframe(top_sources(df), use_container_width=True, height=245)

    st.subheader("Current Alert Records")
    st.dataframe(alert_frame(alerts), use_container_width=True)


if __name__ == "__main__":
    main()
