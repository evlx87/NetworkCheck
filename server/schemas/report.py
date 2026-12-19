from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


class ReportCreate(BaseModel):
    """Создание отчёта сканирования"""
    subnet: str = Field(..., pattern=r"^\d+\.\d+\.\d+\.\d+/\d+$")
    devices: List[dict] = Field(..., description="Array of device data")
    summary_data: Optional[dict] = None
    scan_duration: Optional[float] = None


class ReportResponse(BaseModel):
    """Ответ с данными отчёта"""
    id: int
    agent_id: int
    subnet: str
    timestamp: str
    scan_duration: Optional[float]
    summary_data: Optional[dict]
    device_count: int

    class Config:
        from_attributes = True


class ReportSummary(BaseModel):
    """Сводка отчёта"""
    total_hosts: int
    online: int
    offline: int
    passive_only: int
    conflicts: int
    free_addresses: int
