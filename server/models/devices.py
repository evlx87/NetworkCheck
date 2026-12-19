from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey, Table
from sqlalchemy.orm import relationship
from .base import Base


# Association table for devices and reports
device_reports = Table(
    'device_reports',
    Base.metadata,
    Column('report_id', Integer, ForeignKey('scan_reports.id'), primary_key=True),
    Column('device_ip', String(45), primary_key=True)
)


class Device(Base):
    """Устройство сети (агрегированные данные)"""
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    mac_addresses = Column(JSON, nullable=True)  # Array of MAC addresses
    hostname = Column(String(255), nullable=True)
    vendor = Column(String(100), nullable=True)
    device_type = Column(String(50), nullable=True)  # workstation, router, switch, etc.
    os_version = Column(String(100), nullable=True)
    confidence_score = Column(Float, default=0.0)
    
    # Network information
    open_ports = Column(JSON, nullable=True)
    http_banner = Column(Text, nullable=True)
    tls_cert = Column(JSON, nullable=True)
    snmp_community = Column(String(50), nullable=True)
    smb_shares = Column(JSON, nullable=True)
    
    # Metadata
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    
    # Relationships
    history = relationship("DeviceHistory", back_populates="device")
    reports = relationship("ScanReport", secondary=device_reports, back_populates="devices")

    def to_dict(self):
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "mac_addresses": self.mac_addresses,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "device_type": self.device_type,
            "os_version": self.os_version,
            "confidence_score": self.confidence_score,
            "open_ports": self.open_ports,
            "http_banner": self.http_banner,
            "tls_cert": self.tls_cert,
            "snmp_community": self.snmp_community,
            "smb_shares": self.smb_shares,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None
        }


class DeviceHistory(Base):
    """История изменений устройства"""
    __tablename__ = "device_history"

    id = Column(Integer, primary_key=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    changes = Column(JSON, nullable=True)  # JSON with changed fields
    full_data = Column(JSON, nullable=True)  # Snapshot of device at that moment

    device = relationship("Device", back_populates="history")

    def to_dict(self):
        return {
            "id": self.id,
            "device_id": self.device_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "changes": self.changes,
            "full_data": self.full_data
        }
