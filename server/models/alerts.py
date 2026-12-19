from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Enum
from sqlalchemy.orm import relationship
from .base import Base


class AlertSeverity(Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class Alert(Base):
    """Уведомления и события"""
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True)
    device_ip = Column(String(45), ForeignKey("devices.ip_address"), nullable=True)
    report_id = Column(Integer, ForeignKey("scan_reports.id"), nullable=True)
    alert_type = Column(String(100), nullable=False)  # NEW_DEVICE, DEVICE_OFFLINE, IP_CONFLICT, etc.
    severity = Column(Enum(AlertSeverity), default=AlertSeverity.INFO)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    acknowledged = Column(Boolean, default=False)
    resolved_at = Column(DateTime, nullable=True)

    # Relationships
    device = relationship("Device", foreign_keys=[device_ip])
    report = relationship("ScanReport", foreign_keys=[report_id])

    def to_dict(self):
        return {
            "id": self.id,
            "device_ip": self.device_ip,
            "report_id": self.report_id,
            "alert_type": self.alert_type,
            "severity": self.severity.value,
            "message": self.message,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "acknowledged": self.acknowledged,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None
        }
