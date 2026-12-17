from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import (
    Alert, Asset, AssetFstecThreat, AssetVulnerability, AuthLog, InstalledSoftware, NetworkState
)

ATTACK_TACTICS_ORDER = [
    ("TA0001", "Initial Access (Первоначальный доступ)"),
    ("TA0002", "Execution (Выполнение)"),
    ("TA0004", "Privilege Escalation (Повышение привилегий)"),
    ("TA0005", "Defense Evasion (Предотвращение обнаружения)"),
    ("TA0006", "Credential Access (Доступ к учётным данным)"),
    ("TA0007", "Discovery (Обнаружение инфраструктуры)"),
    ("TA0008", "Lateral Movement (Перемещение внутри периметра)"),
    ("TA0040", "Impact (Деструктивное воздействие)"),
]

async def evaluate_asset_mitre(db: AsyncSession, asset: Asset) -> dict[str, Any]:
    fstec = (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset.id))).scalars().all()
    cves = (await db.execute(select(AssetVulnerability).where(AssetVulnerability.asset_id == asset.id))).scalars().all()
    sw = (await db.execute(select(InstalledSoftware).where(InstalledSoftware.asset_id == asset.id))).scalars().all()
    net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset.id))).scalar_one_or_none()
    alerts = (await db.execute(select(Alert).where(Alert.asset_id == asset.id, Alert.status == "OPEN"))).scalars().all()
    failed_auth = (await db.execute(select(AuthLog).where(AuthLog.asset_id == asset.id, AuthLog.status != "SUCCESS").limit(50))).scalars().all()

    ports = net.open_ports if (net and net.open_ports) else []
    p_nums = {p.get("port") for p in ports if isinstance(p, dict) and p.get("port")}
    sw_names = " ".join((s.name or "").lower() for s in sw)

    techniques: list[dict[str, Any]] = []

    # 1. T1190 — Exploit Public-Facing Application
    if fstec or cves:
        techniques.append({
            "tactic_id": "TA0001",
            "tactic": "Initial Access",
            "technique_id": "T1190",
            "name": "Exploit Public-Facing Application (Эксплуатация уязвимостей приложений)",
            "severity": "CRITICAL" if any((t.severity or "").upper() == "CRITICAL" for t in fstec) else "HIGH",
            "evidence": f"Обнаружено уязвимостей БДУ ФСТЭК: {len(fstec)}, CVE: {len(cves)} в установленном ПО.",
            "mitigation": "Установка обновлений безопасности (Меры ФСТЭК: АНЗ.1, ОЦЛ.3; MITRE M1051).",
        })

    # 2. T1133 — External Remote Services (RDP / SSH / WinRM)
    remote_ports = sorted(p_nums & {22, 3389, 5985, 5986})
    if remote_ports:
        techniques.append({
            "tactic_id": "TA0001",
            "tactic": "Initial Access",
            "technique_id": "T1133",
            "name": "External Remote Services (Службы удалённого доступа)",
            "severity": "HIGH",
            "evidence": f"Открыты порты удалённого управления: {remote_ports}.",
            "mitigation": "Фильтрация по IP-адресам администраторов, 2FA (Меры ФСТЭК: ИАФ.6, ЗСВ.1; MITRE M1032).",
        })

    # 3. T1562.004 — Impair Defenses: Disable or Modify System Firewall
    if not asset.firewall_enabled:
        techniques.append({
            "tactic_id": "TA0005",
            "tactic": "Defense Evasion",
            "technique_id": "T1562.004",
            "name": "Impair Defenses: Disable System Firewall (Отключён межсетевой экран)",
            "severity": "HIGH",
            "evidence": "Локальный межсетевой экран ОС находится в неактивном состоянии.",
            "mitigation": "Включить локальный МЭ и заблокировать неиспользуемые порты (Меры ФСТЭК: ЗСВ.1; MITRE M1030).",
        })

    # 4. T1110 — Brute Force & T1078 — Valid Accounts
    if len(failed_auth) >= 3 or any(a.rule_code == "ML_AUTH_ANOMALY" for a in alerts):
        techniques.append({
            "tactic_id": "TA0006",
            "tactic": "Credential Access",
            "technique_id": "T1110",
            "name": "Brute Force / Valid Accounts (Подбор и компрометация учётных записей)",
            "severity": "HIGH" if any(a.rule_code == "ML_AUTH_ANOMALY" for a in alerts) else "MEDIUM",
            "evidence": f"Зафиксировано неудачных входов: {len(failed_auth)}, ML-аномалий: {sum(1 for a in alerts if a.rule_code == 'ML_AUTH_ANOMALY')}.",
            "mitigation": "Блокировка учётных записей при переборе, смена паролей, аудит входа (Меры ФСТЭК: ИАФ.1, РСБ.3; MITRE M1036).",
        })

    # 5. T1021.001 / T1021.002 — Remote Services (RDP / SMB)
    lat_ports = sorted(p_nums & {135, 139, 445, 3389})
    if lat_ports:
        techniques.append({
            "tactic_id": "TA0008",
            "tactic": "Lateral Movement",
            "technique_id": "T1021",
            "name": "Remote Services: SMB / Windows Admin Shares / RDP (Перемещение внутри сети)",
            "severity": "MEDIUM",
            "evidence": f"Доступны сетевые службы горизонтального перемещения на портах {lat_ports}.",
            "mitigation": "Сегментация сети, отключение SMBv1 и ограничение административных шар (Меры ФСТЭК: ЗСВ.3; MITRE M1030).",
        })

    # 6. T1059 — Command and Scripting Interpreter (PowerShell / Bash)
    techniques.append({
        "tactic_id": "TA0002",
        "tactic": "Execution",
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter (Системные интерпретаторы команд)",
        "severity": "LOW",
        "evidence": f"Активная ОС ({asset.os_version}) содержит штатные интерпретаторы сценариев.",
        "mitigation": "Ограничение политик запуска скриптов и контроль целостности (Меры ФСТЭК: ОЦЛ.1, УПД.4; MITRE M1042).",
    })

    # 7. T1486 / T1490 — Impact (отсутствие СЗИ/резервирования или критические уязвимости)
    has_av = any(k in sw_names for k in ("kaspersky", "kesl", "drweb", "defender", "secret net"))
    if not has_av or any((t.severity or "").upper() == "CRITICAL" for t in fstec):
        techniques.append({
            "tactic_id": "TA0040",
            "tactic": "Impact",
            "technique_id": "T1486",
            "name": "Data Encrypted for Impact / System Disruption (Риск шифрования или остановки узла)",
            "severity": "HIGH" if not has_av else "MEDIUM",
            "evidence": "Не обнаружен активный агент антивирусной защиты в реестре ПО либо присутствуют критические RCE-уязвимости.",
            "mitigation": "Установка сертифицированного АВЗ и контроль резервного копирования (Меры ФСТЭК: АВЗ.1, ОЦЛ.7; MITRE M1053).",
        })

    tactic_counts = {tid: 0 for tid, _ in ATTACK_TACTICS_ORDER}
    for t in techniques:
        tactic_counts[t["tactic_id"]] = tactic_counts.get(t["tactic_id"], 0) + 1

    matrix_summary = [
        {"tactic_id": tid, "tactic_name": tname, "count": tactic_counts[tid]}
        for tid, tname in ATTACK_TACTICS_ORDER
    ]

    return {
        "asset_id": str(asset.id),
        "hostname": asset.hostname,
        "total_techniques": len(techniques),
        "matrix_summary": matrix_summary,
        "techniques": techniques,
    }
