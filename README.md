# security-
ملف برامج امنية

## SecurityEngine
المشروع الآن يدعم:
- تسجيل الأحداث الأمنية
- تحليل شدة وعدد الأحداث
- إصدار قرار أمني: `ALLOW` أو `MONITOR` أو `BLOCK`

### مثال سريع
```python
from security_engine import SecurityEngine

engine = SecurityEngine()
event = engine.record_event("firewall", "scan_detected", 4)
engine.record_event("ids", "brute_force", 9)

print(event.timestamp)
print(engine.analyze_events())
print(engine.security_decision())
```
