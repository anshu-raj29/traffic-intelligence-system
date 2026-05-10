from __future__ import annotations

import shutil

from anomaly_detector import alert_frame, detect_ml_anomalies, detect_threshold_alerts
from logger import write_alert_log, write_packet_log
from simulator import generate_packet_batch
from traffic_analyzer import (
    protocol_distribution,
    top_destination_ports,
    top_sources,
    traffic_summary,
    traffic_trend,
)
from utils.charts import save_all_charts
from utils.config import (
    ALERT_REPORT_PATH,
    CHARTS_DIR,
    DATA_DIR,
    DEMO_OUTPUT_DIR,
    PACKET_REPORT_PATH,
    REPORTS_DIR,
    SCREENSHOTS_DIR,
    TXT_REPORT_PATH,
    ensure_directories,
)


def main() -> None:
    ensure_directories()
    packets = generate_packet_batch(count=800, scenario_name="Suspicious Burst", seed=501)
    packets = detect_ml_anomalies(packets)
    alerts = detect_threshold_alerts(packets)

    packets.to_csv(DATA_DIR / "sample_traffic_packets.csv", index=False)
    protocol_distribution(packets).to_csv(REPORTS_DIR / "protocol_distribution.csv", index=False)
    top_sources(packets).to_csv(REPORTS_DIR / "top_source_ips.csv", index=False)
    top_destination_ports(packets).to_csv(REPORTS_DIR / "top_destination_ports.csv", index=False)
    traffic_trend(packets).to_csv(REPORTS_DIR / "traffic_trend.csv", index=False)
    packets.to_csv(PACKET_REPORT_PATH, index=False)
    alert_frame(alerts).to_csv(ALERT_REPORT_PATH, index=False)
    write_packet_log(packets)
    write_alert_log(alerts)

    chart_paths = save_all_charts(packets, CHARTS_DIR)
    for chart in chart_paths:
        shutil.copy2(chart, SCREENSHOTS_DIR / chart.name)
        shutil.copy2(chart, DEMO_OUTPUT_DIR / chart.name)

    summary = traffic_summary(packets)
    with TXT_REPORT_PATH.open("w", encoding="utf-8") as report:
        report.write("Traffic Intelligence System - Demo Report\n")
        report.write("=" * 48 + "\n\n")
        for key, value in summary.items():
            report.write(f"{key}: {value}\n")
        report.write("\nAlerts\n")
        report.write("-" * 16 + "\n")
        for alert in alerts:
            report.write(f"[{alert['severity']}] {alert['message']} | {alert['signal']}={alert['value']}\n")

    print("Demo outputs generated.")
    print(f"Packets: {len(packets)}")
    print(f"Alerts: {len(alerts)}")
    print(f"Charts: {len(chart_paths)}")


if __name__ == "__main__":
    main()
