from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, Boolean
from sqlalchemy.orm import relationship
from .base import Base


class Agent(Base):
    """Управление агентами сканирования"""
    __tablename__ = "agents"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), unique=True, nullable=False)
    ip_address = Column(String(45), unique=True, nullable=False)  # IPv4 или IPv6
    status = Column(String(20), default="active", nullable=False)  # active, inactive, offline
    last_seen = Column(DateTime, default=datetime.utcnow)
    config = Column(JSON, nullable=True)
    last_report_id = Column(Integer, nullable=True)
    notes = Column(Text, nullable=True)
    
    # Relationships
    reports = relationship("ScanReport", back_populates="agent", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "ip_address": self.ip_address,
            "status": self.status,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "config": self.config,
            "last_report_id": self.last_report_id,
            "notes": self.notes
        }
