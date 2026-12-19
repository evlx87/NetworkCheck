from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey, Table
from sqlalchemy.orm import relationship
from .base import Base


# Association table for devices and snapshots
device_snapshots = Table(
    'device_snapshots',
    Base.metadata,
    Column('snapshot_id', Integer, ForeignKey('scan_reports.id'), primary_key=True),
    Column('device_ip', String(45), primary_key=True)
)


class ScanReport(Base):
    """Сканированный отчёт сети"""
    __tablename__ = "scan_reports"

    id = Column(Integer, primary_key=True)
    agent_id = Column(Integer, ForeignKey("agents.id"), nullable=False)
    subnet = Column(String(50), nullable=False)  # CIDR notation
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    scan_duration = Column(Float, nullable=True)  # seconds
    summary_data = Column(JSON, nullable=True)  # aggregated stats
    full_report = Column(JSON, nullable=True)  # complete report data
    
    # Relationships
    agent = relationship("Agent", back_populates="reports")
    devices = relationship("DeviceSnapshot", secondary=device_snapshots, back_populates="report")

    def to_dict(self):
        return {
            "id": self.id,
            "agent_id": self.agent_id,
            "subnet": self.subnet,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "scan_duration": self.scan_duration,
            "summary_data": self.summary_data,
            "full_report": self.full_report
        }


class DeviceSnapshot(Base):
    """Устройство в конкретном скане"""
    __tablename__ = "device_snapshots"

    snapshot_id = Column(Integer, ForeignKey("scan_reports.id"), primary_key=True)
    device_ip = Column(String(45), primary_key=True)
    data = Column(JSON, nullable=False)  # Complete device info from scan

    report = relationship("ScanReport", back_populates="devices")

    def to_dict(self):
        return {
            "snapshot_id": self.snapshot_id,
            "device_ip": self.device_ip,
            "data": self.data
        }
