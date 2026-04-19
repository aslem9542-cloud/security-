from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List


@dataclass(frozen=True)
class SecurityEvent:
    source: str
    event_type: str
    severity: int
    timestamp: str


@dataclass
class SecurityEngine:
    events: List[SecurityEvent] = field(default_factory=list)

    def record_event(self, source: str, event_type: str, severity: int) -> SecurityEvent:
        if not (1 <= severity <= 10):
            raise ValueError("severity must be between 1 and 10")

        event = SecurityEvent(
            source=source,
            event_type=event_type,
            severity=severity,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self.events.append(event)
        return event

    def analyze_events(self) -> Dict[str, int]:
        high_risk_events = sum(1 for event in self.events if event.severity >= 8)
        average_severity = (
            int(sum(event.severity for event in self.events) / len(self.events))
            if self.events
            else 0
        )
        return {
            "total_events": len(self.events),
            "high_risk_events": high_risk_events,
            "average_severity": average_severity,
        }

    def security_decision(self) -> str:
        analysis = self.analyze_events()

        if analysis["high_risk_events"] >= 2 or analysis["average_severity"] >= 8:
            return "BLOCK"
        if analysis["high_risk_events"] >= 1 or analysis["average_severity"] >= 5:
            return "MONITOR"
        return "ALLOW"
