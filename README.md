# Traffic Intelligence System

Traffic Intelligence System is a metadata-only network monitoring and analytics project for infrastructure traffic analysis. It combines packet simulation, optional Scapy-based packet metadata capture, protocol analytics, alert detection, anomaly scoring, logging, and a Streamlit operations dashboard.

The project focuses on network observability concepts used in infrastructure and operations environments: protocol distribution, packet frequency, latency behavior, bandwidth trends, port activity, source IP concentration, and suspicious traffic indicators.

## Features

- Live packet metadata monitoring
- Synthetic traffic simulation with normal, spike, congestion, and suspicious scenarios
- TCP, UDP, ICMP, DNS, HTTP, and HTTPS metadata analysis
- Packet burst, ICMP spike, high latency, and port scan detection
- Isolation Forest anomaly detection
- Streamlit dashboard with dark operations-style UI
- CSV reports, TXT report, packet logs, alert logs, and saved chart outputs
- Socket-based host network metadata
- Optional Scapy packet capture module for environments with permissions

## Architecture

```text
traffic-intelligence-system/
├── app.py
├── packet_capture.py
├── traffic_analyzer.py
├── anomaly_detector.py
├── simulator.py
├── logger.py
├── generate_demo_outputs.py
├── requirements.txt
├── README.md
├── screenshots/
├── demo_output/
├── reports/
├── logs/
├── charts/
├── data/
└── utils/
```

## Networking Concepts Used

- Packet metadata analysis
- Protocol classification
- Source and destination IP analysis
- TCP/UDP/ICMP/DNS/HTTP/HTTPS traffic profiling
- Destination port intelligence
- Traffic burst detection
- Latency anomaly detection
- Port scan pattern detection
- Bandwidth estimation from packet sizes
- Metadata-only monitoring to avoid private payload inspection

## Screenshots and Outputs

### Dashboard Overview

![Dashboard Overview](screenshots/dashboard_overview.png)

### Protocol Distribution

![Protocol Distribution](screenshots/protocol_distribution.png)

### Traffic Trend

![Traffic Trend](screenshots/traffic_trend.png)

### Suspicious Traffic Heatmap

![Suspicious Heatmap](screenshots/suspicious_heatmap.png)

### Anomaly Scatter

![Anomaly Scatter](screenshots/anomaly_scatter.png)

### Top Source IPs

![Top Source IPs](screenshots/top_source_ips.png)

## Setup

Use Python 3.12 for the smoothest local setup.

```powershell
cd D:\project\traffic-intelligence-system
py -3.12 -m venv .venv
.\.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run Dashboard

```powershell
streamlit run app.py
```

Open:

```text
http://localhost:8501
```

## Generate Reports and Images

```powershell
python generate_demo_outputs.py
```

Generated outputs:

- `data/sample_traffic_packets.csv`
- `reports/packet_summary.csv`
- `reports/alert_summary.csv`
- `reports/traffic_intelligence_report.txt`
- `reports/protocol_distribution.csv`
- `reports/top_source_ips.csv`
- `reports/top_destination_ports.csv`
- `reports/traffic_trend.csv`
- `logs/traffic_events.log`
- `logs/security_alerts.log`
- `charts/*.png`
- `screenshots/*.png`
- `demo_output/*.png`

## Sample Alerts

```text
[WARNING] Packet burst from single source
[ALERT] Possible port scanning activity
[CRITICAL] Unusual ICMP traffic spike
[WARNING] Abnormal latency event detected
```

## Technical Highlights

- Modular traffic simulation and analytics engine
- Metadata-only packet capture design
- Isolation Forest anomaly scoring
- Threshold-based network alerting
- Thread-ready Scapy capture worker
- Streamlit UI designed for monitoring workflows
- Persistent reports and logs for offline review

## Future Enhancements

- PCAP file import
- NetFlow-style aggregation
- Per-subnet policy rules
- Long-running time-series storage
- Alert severity tuning profiles
- Exportable HTML/PDF traffic reports
