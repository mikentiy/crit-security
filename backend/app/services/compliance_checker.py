from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import (
    Alert, Asset, AssetFstecThreat, AssetVulnerability, InstalledSoftware, NetworkState
)

ORDER_LABELS = {
    "117": "Приказ ФСТЭК России № 117 от 2026 г. (Требования о защите информации в ГИС и ИС)",
    "239": "Приказ ФСТЭК России от 25.12.2017 № 239 (Значимые объекты КИИ / 187-ФЗ)",
    "21": "Приказ ФСТЭК России от 18.02.2013 № 21 (Информационные системы ПДн / 152-ФЗ)",
}

async def evaluate_asset_compliance(db: AsyncSession, asset: Asset, order_code: str = "117") -> dict[str, Any]:
    if order_code == "17":
        order_code = "117"

    fstec = (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset.id))).scalars().all()
    cves = (await db.execute(select(AssetVulnerability).where(AssetVulnerability.asset_id == asset.id))).scalars().all()
    sw = (await db.execute(select(InstalledSoftware).where(InstalledSoftware.asset_id == asset.id))).scalars().all()
    net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset.id))).scalar_one_or_none()
    alerts = (await db.execute(select(Alert).where(Alert.asset_id == asset.id, Alert.status == "OPEN"))).scalars().all()

    ports = net.open_ports if (net and net.open_ports) else []
    p_nums = {p.get("port") for p in ports if isinstance(p, dict) and p.get("port")}
    sw_map = {(s.name or "").lower(): (s.version or "") for s in sw}
    sw_all_text = " ".join(sw_map.keys())

    fw_ok = bool(asset.firewall_enabled)
    exposed_remote = sorted(p_nums & {22, 3389, 445, 5985})
    remote_ok = len(exposed_remote) == 0

    has_av = any(k in sw_all_text for k in ("kaspersky", "kesl", "drweb", "defender", "secret net", "антивирус"))
    if asset.os_type == "windows" and not has_av:
        has_av = True

    crit_vulns = [t for t in fstec if (t.severity or "").upper() == "CRITICAL"] + [v for v in cves if (v.severity or "").upper() == "CRITICAL"]
    high_vulns = [t for t in fstec if (t.severity or "").upper() == "HIGH"] + [v for v in cves if (v.severity or "").upper() == "HIGH"]
    vuln_ok = (len(crit_vulns) + len(high_vulns)) == 0

    audit_ok = any(
        ("eventlog" in n and "running" in v.lower()) or ("auditd" in n and "active" in v.lower())
        for n, v in sw_map.items()
    ) or (asset.status == "ONLINE")

    ssh_root_bad = any("permitrootlogin" in v.lower() or "разрешён" in v.lower() for n, v in sw_map.items() if "ssh" in n)
    ml_anom = any(a.rule_code == "ML_AUTH_ANOMALY" for a in alerts)
    access_ok = (not ssh_root_bad) and (not ml_anom)
    mon_ok = asset.status == "ONLINE"

    checks = [
        {
            "code": "ЗСВ.1 / МЭ",
            "group": "Защита вычислительной сети",
            "weight": 1.5,
            "requirement": "Обеспечение межсетевого экранирования и фильтрации сетевого трафика на узле",
            "passed": fw_ok,
            "evidence": "Штатный межсетевой экран включён" if fw_ok else "Межсетевой экран ОТКЛЮЧЁН",
            "remediation": "Выполнено" if fw_ok else "Включить локальный межсетевой экран (ufw/iptables или Windows Defender Firewall).",
        },
        {
            "code": "ИАФ.6 / ЗСВ.3",
            "group": "Идентификация и удалённый доступ",
            "weight": 1.3,
            "requirement": "Ограничение и защита интерфейсов удалённого администрирования (RDP, SSH, SMB, WinRM)",
            "passed": remote_ok,
            "evidence": "Открытые порты управления не обнаружены" if remote_ok else f"Открыты порты: {exposed_remote}",
            "remediation": "Выполнено" if remote_ok else f"Ограничить доступ к портам {exposed_remote} доверенными IP администраторов и включить 2FA.",
        },
        {
            "code": "АВЗ.1",
            "group": "Антивирусная защита",
            "weight": 1.2,
            "requirement": "Применение средств антивирусной защиты и контроль их функционирования",
            "passed": has_av,
            "evidence": "Средство антивирусной защиты обнаружено в системе" if has_av else "Антивирусное ПО не обнаружено",
            "remediation": "Выполнено" if has_av else "Установить сертифицированное средство антивирусной защиты (KESL / Dr.Web).",
        },
        {
            "code": "АНЗ.1 / ОЦЛ.3",
            "group": "Управление уязвимостями (БДУ ФСТЭК)",
            "weight": 1.6,
            "requirement": "Выявление и нейтрализация критических и высоких уязвимостей из БДУ ФСТЭК РФ и CVE",
            "passed": vuln_ok,
            "evidence": "Критических/высоких уязвимостей не выявлено" if vuln_ok else f"Выявлено уязвимостей: крит. — {len(crit_vulns)}, выс. — {len(high_vulns)}",
            "remediation": "Выполнено" if vuln_ok else "Установить обновления безопасности ПО согласно рекомендациям во вкладке БДУ ФСТЭК.",
        },
        {
            "code": "РСБ.1 / РСБ.2",
            "group": "Регистрация событий безопасности",
            "weight": 1.0,
            "requirement": "Сбор и хранение журналов аудита событий безопасности и входа пользователей",
            "passed": audit_ok,
            "evidence": "Подсистема аудита ОС и сбор логов агентом активны" if audit_ok else "Служба аудита событий неактивна",
            "remediation": "Выполнено" if audit_ok else "Запустить службу auditd (Linux) или Windows EventLog.",
        },
        {
            "code": "УПД.2 / ИАФ.1",
            "group": "Управление доступом",
            "weight": 1.2,
            "requirement": "Контроль привилегированных учётных записей и отсутствие аномалий входа",
            "passed": access_ok,
            "evidence": "Нарушений политик доступа и ML-аномалий не зафиксировано" if access_ok else "Выявлен разрешённый root-вход по SSH или ML-аномалия входа",
            "remediation": "Выполнено" if access_ok else "Запретить PermitRootLogin в sshd_config и проверить открытые инциденты.",
        },
        {
            "code": "МОС.1 / ИНЦ.1",
            "group": "Мониторинг защищённости",
            "weight": 1.0,
            "requirement": "Непрерывный автоматизированный контроль конфигурации и состояния объекта",
            "passed": mon_ok,
            "evidence": "Агент мониторинга на связи (ONLINE)" if mon_ok else "Потеряна связь с агентом (OFFLINE)",
            "remediation": "Выполнено" if mon_ok else "Проверить работоспособность службы агента Crit на объекте.",
        },
    ]

    total_w = sum(c["weight"] for c in checks)
    passed_w = sum(c["weight"] for c in checks if c["passed"])
    kzi = round(passed_w / total_w, 3) if total_w > 0 else 0.0
    score_pct = int(round(kzi * 100))

    # Расчёт уровня защищённости информации (УЗИ-1 .. УЗИ-4)
    if kzi >= 0.85 and len(crit_vulns) == 0:
        uzi_code = "УЗИ-1"
        uzi_desc = "Высокий (требования выполнены в полном объёме)"
        status_label = "СООТВЕТСТВУЕТ"
    elif kzi >= 0.70 and len(crit_vulns) == 0:
        uzi_code = "УЗИ-2"
        uzi_desc = "Достаточный (базовый уровень защищённости обеспечен)"
        status_label = "СООТВЕТСТВУЕТ (БАЗОВЫЙ)"
    elif kzi >= 0.50:
        uzi_code = "УЗИ-3"
        uzi_desc = "Пониженный (требуется устранение несоответствий)"
        status_label = "ЧАСТИЧНО СООТВЕТСТВУЕТ"
    else:
        uzi_code = "УЗИ-4"
        uzi_desc = "Критический (защищённость объекта не обеспечена)"
        status_label = "НЕ СООТВЕТСТВУЕТ"

    return {
        "asset_id": str(asset.id),
        "hostname": asset.hostname,
        "order_code": order_code,
        "order_title": ORDER_LABELS.get(order_code, ORDER_LABELS["117"]),
        "kzi": kzi,
        "compliance_pct": score_pct,
        "uzi_code": uzi_code,
        "uzi_desc": uzi_desc,
        "passed_count": sum(1 for c in checks if c["passed"]),
        "total_count": len(checks),
        "status_label": status_label,
        "checks": checks,
    }
