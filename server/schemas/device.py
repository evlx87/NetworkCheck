from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


class DeviceResponse(BaseModel):
    """Ответ с данными устройства"""
    ip_address: str
    mac_addresses: Optional[List[str]] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    device_type: Optional[str] = None
    os_version: Optional[str] = None
    confidence_score: float = 0.0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    open_ports: Optional[List[int]] = None

    class Config:
        from_attributes = True


class AlertResponse(BaseModel):
    """Ответ с уведомлениями"""
    id: int
    device_ip: Optional[str] = None
    alert_type: str
    severity: str
    message: str
    timestamp: str
    acknowledged: bool
    resolved_at: Optional[str] = None

    class Config:
        from_attributes = True
