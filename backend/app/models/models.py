import uuid
from datetime import datetime
from sqlalchemy import Column, String, BigInteger, Boolean, DateTime, ForeignKey, Numeric, Text, Integer
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.sql import func
from app.core.database import Base

class User(Base):
    __tablename__ = "users"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), default="ADMIN")
    ui_preferences = Column(JSONB, default={"theme": "dark", "refresh_rate": 15, "compact_mode": False})
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Asset(Base):
    __tablename__ = "assets"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    machine_id = Column(String(255), unique=True, nullable=False)
    hostname = Column(String(255), nullable=False)
    os_type = Column(String(50), nullable=False)
    os_version = Column(String(255))
    kernel_version = Column(String(255))
    uptime_seconds = Column(BigInteger, default=0)
    ip_addresses = Column(JSONB, default=list)
    mac_addresses = Column(JSONB, default=list)
    firewall_enabled = Column(Boolean, default=False)
    api_key_hash = Column(String(255), nullable=False)
    status = Column(String(20), default="ONLINE")
    risk_score = Column(Integer, default=0)
    threat_level = Column(String(20), default="SAFE")
    ai_verdict = Column(Text, default="Отклонений не выявлено")
    criticality_level = Column(String(20), default="MEDIUM")
    asset_role = Column(String(50), default="WORKSTATION")
    risk_breakdown = Column(JSONB, default=dict)
    last_seen = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class AuthLog(Base):
    __tablename__ = "auth_logs"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    username = Column(String(255), nullable=False)
    source_ip = Column(String(100))
    logon_type = Column(String(50))
    status = Column(String(20), nullable=False)
    ai_anomaly_score = Column(Numeric(4, 3))
    ml_features = Column(JSONB)
    is_anomaly = Column(Boolean, default=False)
    event_time = Column(DateTime(timezone=True), nullable=False)

class InstalledSoftware(Base):
    __tablename__ = "installed_software"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    name = Column(String(255), nullable=False)
    version = Column(String(100))
    publisher = Column(String(255))
    updated_at = Column(DateTime(timezone=True), server_default=func.now())

class NetworkState(Base):
    __tablename__ = "network_state"
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    open_ports = Column(JSONB, default=list)
    active_connections = Column(JSONB, default=list)
    updated_at = Column(DateTime(timezone=True), server_default=func.now())

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    source = Column(String(50), nullable=False)
    rule_code = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text)
    details = Column(JSONB)
    status = Column(String(20), default="OPEN")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    resolved_at = Column(DateTime(timezone=True))

class AssetVulnerability(Base):
    __tablename__ = "asset_vulnerabilities"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    software_name = Column(String(255), nullable=False)
    software_version = Column(String(100))
    cve_id = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    summary = Column(Text)
    fixed_version = Column(String(100))
    detected_at = Column(DateTime(timezone=True), server_default=func.now())

class FstecBduCatalog(Base):
    __tablename__ = "fstec_bdu_catalog"
    bdu_id = Column(String(50), primary_key=True)
    cve_id = Column(String(100))
    title = Column(String(500), nullable=False)
    software_keyword = Column(String(255), nullable=False)
    max_vulnerable_version = Column(String(100))
    severity = Column(String(20), nullable=False)
    description = Column(Text)
    remediation = Column(Text)
    updated_at = Column(DateTime(timezone=True), server_default=func.now())

class AssetFstecThreat(Base):
    __tablename__ = "asset_fstec_threats"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    bdu_id = Column(String(50), nullable=False)
    cve_id = Column(String(100))
    software_name = Column(String(255), nullable=False)
    software_version = Column(String(100))
    severity = Column(String(20), nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    remediation = Column(Text)
    detected_at = Column(DateTime(timezone=True), server_default=func.now())

class AssetHistory15d(Base):
    __tablename__ = "asset_history_15d"
    id = Column(BigInteger, primary_key=True, autoincrement=True)
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"))
    event_type = Column(String(50), nullable=False)
    threat_level = Column(String(20))
    risk_score = Column(Integer)
    summary = Column(Text, nullable=False)
    recorded_at = Column(DateTime(timezone=True), server_default=func.now())
