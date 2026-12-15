from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from uuid import UUID

# --- Авторизация и Настройки UI ---
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

class UIPreferences(BaseModel):
    theme: str = "dark"          # dark | light | slate
    refresh_rate: int = 15       # секунды
    compact_mode: bool = False

class UserProfile(BaseModel):
    id: UUID
    username: str
    role: str
    ui_preferences: Dict[str, Any]

# --- Регистрация Агента ---
class AgentRegisterRequest(BaseModel):
    enrollment_token: str
    machine_id: str
    hostname: str
    os_type: str
    os_version: str
    kernel_version: str

class AgentRegisterResponse(BaseModel):
    asset_id: UUID
    api_key: str

# --- Телеметрия от Агента ---
class PortItem(BaseModel):
    port: int
    ip: str
    proto: str
    pid: int
    process: str

class ConnectionItem(BaseModel):
    local: str
    remote: str
    status: str
    pid: int
    process: str

class AuthLogItem(BaseModel):
    username: str
    source_ip: Optional[str] = None
    logon_type: str
    status: str                  # SUCCESS | FAILED
    event_time: datetime

class SoftwareItem(BaseModel):
    name: str
    version: Optional[str] = None
    publisher: Optional[str] = None

class TelemetryPayload(BaseModel):
    uptime_seconds: int
    ip_addresses: List[str]
    mac_addresses: List[str]
    firewall_enabled: bool
    open_ports: List[PortItem] = []
    active_connections: List[ConnectionItem] = []
    auth_logs: List[AuthLogItem] = []
    installed_software: Optional[List[SoftwareItem]] = None
