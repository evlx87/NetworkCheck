from pydantic import BaseModel, Field
from typing import Optional


class AgentCreate(BaseModel):
    """Создание нового агента"""
    name: str = Field(..., min_length=1, max_length=100)
    ip_address: str = Field(..., description="Agent IP address")
    notes: Optional[str] = Field(None, max_length=500)


class AgentUpdate(BaseModel):
    """Обновление агента"""
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    status: Optional[str] = Field(None, pattern=r"^(active|inactive|offline)$")
    config: Optional[dict] = None
    notes: Optional[str] = Field(None, max_length=500)


class AgentResponse(BaseModel):
    """Ответ с данными агента"""
    id: int
    name: str
    ip_address: str
    status: str
    last_seen: Optional[str]
    config: Optional[dict]
    last_report_id: Optional[int]
    notes: Optional[str]

    class Config:
        from_attributes = True
