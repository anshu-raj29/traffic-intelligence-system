from __future__ import annotations

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline

from utils.config import RANDOM_SEED


def detect_threshold_alerts(df: pd.DataFrame) -> list[dict]:
    """Detect deterministic traffic conditions that operators care about."""
    alerts: list[dict] = []
    protocol_counts = df["protocol"].value_counts()

    udp_ratio = protocol_counts.get("UDP", 0) / max(len(df), 1)
    icmp_ratio = protocol_counts.get("ICMP", 0) / max(len(df), 1)

    if udp_ratio > 0.34:
        alerts.append(_alert("WARNING", "High UDP traffic burst detected", "UDP", udp_ratio))
    if icmp_ratio > 0.14:
        alerts.append(_alert("CRITICAL", "Unusual ICMP traffic spike", "ICMP", icmp_ratio))

    high_latency = df[df["latency_ms"] > 180]
    if len(high_latency) > max(8, len(df) * 0.08):
        alerts.append(_alert("WARNING", "Abnormal latency event detected", "LATENCY", len(high_latency)))

    source_port_counts = (
        df.dropna(subset=["destination_port"])
        .groupby("source_ip")["destination_port"]
        .nunique()
        .sort_values(ascending=False)
    )
    if not source_port_counts.empty and int(source_port_counts.iloc[0]) >= 18:
        alerts.append(
            _alert(
                "ALERT",
                "Possible port scanning activity",
                str(source_port_counts.index[0]),
                int(source_port_counts.iloc[0]),
            )
        )

    burst_sources = df["source_ip"].value_counts()
    if not burst_sources.empty and int(burst_sources.iloc[0]) > max(35, len(df) * 0.16):
        alerts.append(
            _alert(
                "WARNING",
                "Packet burst from single source",
                str(burst_sources.index[0]),
                int(burst_sources.iloc[0]),
            )
        )

    return alerts


def _alert(severity: str, message: str, signal: str, value) -> dict:
    return {
        "severity": severity,
        "message": message,
        "signal": signal,
        "value": value,
    }


def build_anomaly_pipeline() -> Pipeline:
    numeric_features = ["packet_size", "latency_ms", "source_port", "destination_port"]
    categorical_features = ["protocol"]
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), numeric_features),
            ("cat", OneHotEncoder(handle_unknown="ignore"), categorical_features),
        ]
    )
    return Pipeline(
        steps=[
            ("preprocess", preprocessor),
            (
                "model",
                IsolationForest(
                    n_estimators=180,
                    contamination=0.08,
                    random_state=RANDOM_SEED,
                ),
            ),
        ]
    )


def detect_ml_anomalies(df: pd.DataFrame) -> pd.DataFrame:
    """Run lightweight Isolation Forest anomaly detection on traffic metadata."""
    data = df.copy()
    model_frame = data[["packet_size", "latency_ms", "source_port", "destination_port", "protocol"]].copy()
    model_frame[["source_port", "destination_port"]] = model_frame[
        ["source_port", "destination_port"]
    ].fillna(0)

    pipeline = build_anomaly_pipeline()
    pipeline.fit(model_frame)
    predictions = pipeline.predict(model_frame)
    scores = pipeline.named_steps["model"].decision_function(
        pipeline.named_steps["preprocess"].transform(model_frame)
    )
    data["ml_anomaly"] = (predictions == -1).astype(int)
    data["anomaly_score"] = (-scores).round(4)
    return data


def alert_frame(alerts: list[dict]) -> pd.DataFrame:
    if not alerts:
        return pd.DataFrame(columns=["severity", "message", "signal", "value"])
    return pd.DataFrame(alerts)
