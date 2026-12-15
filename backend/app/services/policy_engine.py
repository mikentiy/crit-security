from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.models import Asset, Alert
from app.schemas.schemas import TelemetryPayload

DANGEROUS_PORTS = {
    21: ("HIGH", "Открыт небезопасный порт FTP (21)"),
    23: ("CRITICAL", "Открыт незашифрованный порт Telnet (23)"),
    445: ("CRITICAL", "Порт SMB (445) доступен извне — риск атак шифровальщиков"),
    3389: ("HIGH", "Порт RDP (3389) открыт на внешнем интерфейсе"),
}

SUSPICIOUS_PROCESSES = {"nc.exe", "ncat", "mimikatz.exe", "xmrig", "cryptominer"}

async def _upsert_alert(
    db: AsyncSession,
    asset_id,
    rule_code: str,
    severity: str,
    title: str,
    description: str,
    details: dict
):
    # Проверяем, есть ли уже открытый алерт по этому правилу для данного хоста
    stmt = select(Alert).where(
        Alert.asset_id == asset_id,
        Alert.rule_code == rule_code,
        Alert.status == "OPEN"
    )
    result = await db.execute(stmt)
    existing = result.scalar_one_or_none()

    if not existing:
        new_alert = Alert(
            asset_id=asset_id,
            source="POLICY_ENGINE",
            rule_code=rule_code,
            severity=severity,
            title=title,
            description=description,
            details=details,
            status="OPEN"
        )
        db.add(new_alert)

async def _resolve_alert_if_exists(db: AsyncSession, asset_id, rule_code: str):
    stmt = select(Alert).where(
        Alert.asset_id == asset_id,
        Alert.rule_code == rule_code,
        Alert.status == "OPEN"
    )
    result = await db.execute(stmt)
    existing = result.scalar_one_or_none()
    if existing:
        existing.status = "RESOLVED"
        existing.resolved_at = datetime.now(timezone.utc)

async def evaluate_policies(db: AsyncSession, asset: Asset, payload: TelemetryPayload):
    # 1. Проверка встроенного фаервола
    if not payload.firewall_enabled:
        await _upsert_alert(
            db, asset.id,
            rule_code="FIREWALL_DISABLED",
            severity="HIGH",
            title="Отключен встроенный межсетевой экран",
            description=f"На хосте {asset.hostname} ({asset.os_type}) отключен системный фаервол.",
            details={"os": asset.os_type}
        )
    else:
        await _resolve_alert_if_exists(db, asset.id, "FIREWALL_DISABLED")

    # 2. Проверка открытых портов на внешних интерфейсах (не 127.0.0.1 / ::1)
    active_port_rules = set()
    for p in payload.open_ports:
        if p.ip not in ("127.0.0.1", "::1", "localhost") and p.port in DANGEROUS_PORTS:
            severity, title = DANGEROUS_PORTS[p.port]
            rule_code = f"EXPOSED_PORT_{p.port}"
            active_port_rules.add(rule_code)
            await _upsert_alert(
                db, asset.id,
                rule_code=rule_code,
                severity=severity,
                title=title,
                description=f"Процесс '{p.process}' (PID {p.pid}) слушает порт {p.port}/{p.proto} на интерфейсе {p.ip}.",
                details=p.model_dump()
            )

    # Закрываем старые алерты по портам, которые больше не открыты
    for port in DANGEROUS_PORTS:
        r_code = f"EXPOSED_PORT_{port}"
        if r_code not in active_port_rules:
            await _resolve_alert_if_exists(db, asset.id, r_code)

    # 3. Проверка подозрительных процессов в сетевых соединениях
    for conn in payload.active_connections:
        if conn.process.lower() in SUSPICIOUS_PROCESSES:
            await _upsert_alert(
                db, asset.id,
                rule_code=f"SUSPICIOUS_PROC_{conn.process.upper()}",
                severity="CRITICAL",
                title=f"Обнаружен подозрительный сетевой процесс: {conn.process}",
                description=f"Процесс {conn.process} (PID {conn.pid}) установил соединение {conn.local} -> {conn.remote}.",
                details=conn.model_dump()
            )
