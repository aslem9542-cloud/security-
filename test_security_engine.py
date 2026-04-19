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
                "average_severity": 6,
            },
        )

    def test_returns_block_for_multiple_high_risk_events(self) -> None:
        engine = SecurityEngine()

        engine.record_event("waf", "sql_injection", 9)
        engine.record_event("waf", "xss_attempt", 8)

        self.assertEqual(engine.security_decision(), "BLOCK")


if __name__ == "__main__":
    unittest.main()
