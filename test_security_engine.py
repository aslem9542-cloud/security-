import unittest

from security_engine import SecurityEngine


class SecurityEngineTest(unittest.TestCase):
    def test_records_events_and_updates_analysis(self) -> None:
        engine = SecurityEngine()

        engine.record_event("firewall", "scan_detected", 4)
        engine.record_event("ids", "brute_force", 9)

        self.assertEqual(
            engine.analyze_events(),
            {
                "total_events": 2,
                "high_risk_events": 1,
                "average_severity": 6.5,
            },
        )

    def test_average_severity_supports_fractional_values(self) -> None:
        engine = SecurityEngine()

        engine.record_event("firewall", "scan_detected", 3)
        engine.record_event("ids", "scan_detected", 4)

        self.assertEqual(engine.analyze_events()["average_severity"], 3.5)

    def test_returns_block_for_multiple_high_risk_events(self) -> None:
        engine = SecurityEngine()

        engine.record_event("waf", "sql_injection", 9)
        engine.record_event("waf", "xss_attempt", 8)

        self.assertEqual(engine.security_decision(), "BLOCK")

    def test_returns_monitor_for_single_high_risk_event(self) -> None:
        engine = SecurityEngine()

        engine.record_event("ids", "brute_force", 8)
        engine.record_event("firewall", "scan_detected", 3)

        self.assertEqual(engine.security_decision(), "MONITOR")

    def test_returns_allow_for_low_risk_events(self) -> None:
        engine = SecurityEngine()

        engine.record_event("firewall", "normal_traffic", 2)
        engine.record_event("waf", "low_signal", 3)

        self.assertEqual(engine.security_decision(), "ALLOW")

    def test_monitor_threshold_uses_fractional_average(self) -> None:
        engine = SecurityEngine()

        engine.record_event("firewall", "low_signal", 4)
        engine.record_event("waf", "low_signal", 5)
        self.assertEqual(engine.security_decision(), "ALLOW")

        engine.record_event("ids", "warning_signal", 6)
        self.assertEqual(engine.security_decision(), "MONITOR")

    def test_rejects_invalid_severity_values(self) -> None:
        engine = SecurityEngine()

        for invalid_severity in (0, 11, -1):
            with self.assertRaisesRegex(ValueError, "severity must be between 1 and 10"):
                engine.record_event("ids", "invalid_event", invalid_severity)

    def test_accepts_boundary_severity_values(self) -> None:
        engine = SecurityEngine()

        engine.record_event("firewall", "low_boundary", 1)
        engine.record_event("ids", "high_boundary", 10)

        self.assertEqual(engine.analyze_events()["total_events"], 2)


if __name__ == "__main__":
    unittest.main()
