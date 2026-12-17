from pydantic import BaseModel, field_validator
from typing import List, Optional, Dict, Any
from datetime import datetime
from uuid import UUID

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

class UIPreferences(BaseModel):
    theme: str = "dark"
    refresh_rate: int = 15
    compact_mode: bool = False

class UserProfile(BaseModel):
    id: UUID
    username: str
    role: str
    ui_preferences: Dict[str, Any]

class AgentRegisterRequest(BaseModel):
    enrollment_token: str
    machine_id: str
    hostname: str
    os_type: str
    os_version: str
    kernel_version: str = ""

class AgentRegisterResponse(BaseModel):
    asset_id: UUID
    api_key: str

class PortItem(BaseModel):
    port: int
    ip: str = "0.0.0.0"
    proto: str = "tcp"
    pid: int = 0
    process: str = ""

class ConnectionItem(BaseModel):
    local: str = ""
    remote: str = ""
    status: str = ""
    pid: int = 0
    process: str = ""

class AuthLogItem(BaseModel):
    username: str
    source_ip: Optional[str] = None
    logon_type: str = "INTERACTIVE"
    status: str = "SUCCESS"
    event_time: datetime

class SoftwareItem(BaseModel):
    name: str
    version: Optional[str] = None
    publisher: Optional[str] = None

class TelemetryPayload(BaseModel):
    uptime_seconds: int = 0
    ip_addresses: Optional[List[str]] = None
    mac_addresses: Optional[List[str]] = None
    firewall_enabled: bool = False
    open_ports: Optional[List[PortItem]] = None
    active_connections: Optional[List[ConnectionItem]] = None
    auth_logs: Optional[List[AuthLogItem]] = None
    installed_software: Optional[List[SoftwareItem]] = None

    @field_validator("ip_addresses", "mac_addresses", "open_ports", "active_connections", "auth_logs", mode="before")
    @classmethod
    def clean_none(cls, v):
        return list() if v is None else v
