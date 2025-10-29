from pydantic import BaseModel
from typing import Optional, Dict
from datetime import datetime

class EventIn(BaseModel):
    ts: datetime
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    user: Optional[str] = None
    event_type: str
    raw: Dict = {}

class AnomalyOut(BaseModel):
    id: str
    ts: datetime
    src_ip: Optional[str]
    description: str
    severity: int
    score: float
