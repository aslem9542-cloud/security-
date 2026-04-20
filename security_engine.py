from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, TypedDict


HIGH_RISK_SEVERITY_THRESHOLD = 8
BLOCK_HIGH_RISK_EVENTS_THRESHOLD = 2
MONITOR_HIGH_RISK_EVENTS_THRESHOLD = 1
BLOCK_AVERAGE_SEVERITY_THRESHOLD = 8
MONITOR_AVERAGE_SEVERITY_THRESHOLD = 5


class AnalysisResult(TypedDict):
    total_events: int
    high_risk_events: int
    average_severity: float


@dataclass(frozen=True)
class SecurityEvent:
    source: str
    event_type: str
    severity: int
    timestamp: datetime


@dataclass
class SecurityEngine:
    events: List[SecurityEvent] = field(default_factory=list)

    def record_event(self, source: str, event_type: str, severity: int) -> SecurityEvent:
        """Create and store a security event.

        Severity must be in range 1..10.
        Returns the created event.
        """
        if not (1 <= severity <= 10):
            raise ValueError("severity must be between 1 and 10")

        event = SecurityEvent(
            source=source,
            event_type=event_type,
            severity=severity,
            timestamp=datetime.now(timezone.utc),
        )
        self.events.append(event)
        return event

    def analyze_events(self) -> AnalysisResult:
        """Return aggregate metrics for the recorded security events."""
        total_events = len(self.events)
        high_risk_events = 0
        total_severity = 0

        for event in self.events:
            total_severity += event.severity
            if event.severity >= HIGH_RISK_SEVERITY_THRESHOLD:
                high_risk_events += 1

        average_severity = (float(total_severity) / total_events) if total_events else 0.0
        return {
            "total_events": total_events,
            "high_risk_events": high_risk_events,
            "average_severity": average_severity,
        }

    def security_decision(self) -> str:
        """Map analyzed metrics to operational actions.

        Thresholds:
        - BLOCK: high_risk_events >= 2 or average_severity >= 8
        - MONITOR: high_risk_events >= 1 or average_severity >= 5
        - ALLOW: low-risk baseline
        - With no events recorded, defaults to ALLOW
        """
        analysis = self.analyze_events()

        if (
            analysis["high_risk_events"] >= BLOCK_HIGH_RISK_EVENTS_THRESHOLD
            or analysis["average_severity"] >= BLOCK_AVERAGE_SEVERITY_THRESHOLD
        ):
            return "BLOCK"
        if (
            analysis["high_risk_events"] >= MONITOR_HIGH_RISK_EVENTS_THRESHOLD
            or analysis["average_severity"] >= MONITOR_AVERAGE_SEVERITY_THRESHOLD
        ):
            return "MONITOR"
        return "ALLOW"
