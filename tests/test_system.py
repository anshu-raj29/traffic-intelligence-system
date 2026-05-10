import unittest

from anomaly_detector import detect_ml_anomalies, detect_threshold_alerts
from simulator import generate_packet_batch
from traffic_analyzer import (
    protocol_distribution,
    top_destination_ports,
    top_sources,
    traffic_summary,
    traffic_trend,
)


class TrafficIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.df = generate_packet_batch(180, "Suspicious Burst", seed=101)

    def test_simulator_outputs_required_metadata(self):
        required = {
            "timestamp",
            "source_ip",
            "destination_ip",
            "protocol",
            "source_port",
            "destination_port",
            "packet_size",
            "latency_ms",
        }
        self.assertTrue(required.issubset(self.df.columns))
        self.assertEqual(len(self.df), 180)

    def test_analytics_outputs_are_populated(self):
        summary = traffic_summary(self.df)
        self.assertGreater(summary["total_packets"], 0)
        self.assertGreater(summary["active_connections"], 0)
        self.assertFalse(protocol_distribution(self.df).empty)
        self.assertFalse(top_sources(self.df).empty)
        self.assertFalse(top_destination_ports(self.df).empty)
        self.assertFalse(traffic_trend(self.df).empty)

    def test_anomaly_detection_adds_scores(self):
        scored = detect_ml_anomalies(self.df)
        self.assertIn("ml_anomaly", scored.columns)
        self.assertIn("anomaly_score", scored.columns)
        self.assertGreaterEqual(scored["ml_anomaly"].sum(), 1)

    def test_threshold_alert_shape(self):
        alerts = detect_threshold_alerts(self.df)
        for alert in alerts:
            self.assertIn("severity", alert)
            self.assertIn("message", alert)
            self.assertIn("signal", alert)
            self.assertIn("value", alert)


if __name__ == "__main__":
    unittest.main()
