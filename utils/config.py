from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
REPORTS_DIR = PROJECT_ROOT / "reports"
LOGS_DIR = PROJECT_ROOT / "logs"
CHARTS_DIR = PROJECT_ROOT / "charts"
SCREENSHOTS_DIR = PROJECT_ROOT / "screenshots"
DEMO_OUTPUT_DIR = PROJECT_ROOT / "demo_output"

TRAFFIC_LOG_PATH = LOGS_DIR / "traffic_events.log"
ALERT_LOG_PATH = LOGS_DIR / "security_alerts.log"
PACKET_REPORT_PATH = REPORTS_DIR / "packet_summary.csv"
ALERT_REPORT_PATH = REPORTS_DIR / "alert_summary.csv"
TXT_REPORT_PATH = REPORTS_DIR / "traffic_intelligence_report.txt"

RANDOM_SEED = 42
DEFAULT_PACKET_BATCH = 220
MAX_PACKET_HISTORY = 2500

PROTOCOLS = ["TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS"]
ENTERPRISE_SUBNETS = ["10.12.4", "10.18.8", "172.16.20", "192.168.40"]
EXTERNAL_SUBNETS = ["34.117.12", "52.94.76", "104.18.24", "8.8.8"]
COMMON_PORTS = [22, 53, 80, 123, 443, 500, 993, 1433, 3306, 5060, 8080, 8443]


def ensure_directories() -> None:
    for directory in [
        DATA_DIR,
        REPORTS_DIR,
        LOGS_DIR,
        CHARTS_DIR,
        SCREENSHOTS_DIR,
        DEMO_OUTPUT_DIR,
    ]:
        directory.mkdir(parents=True, exist_ok=True)
