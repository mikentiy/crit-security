from datetime import datetime, timezone
from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import (
    Alert, Asset, AssetFstecThreat, AssetVulnerability, InstalledSoftware, NetworkState
)
from app.services.compliance_checker import evaluate_asset_compliance
from app.services.fstec_template_data import (
    BASE_UBI_LIST, CONSEQUENCES_TABLE, TACTICS_CATALOG, TERMS_TABLE
)

SYSTEM_META = {
    "KII": {
        "type_label": "Объект КИИ",
        "purpose": "Обеспечение критических процессов субъекта КИИ",
        "laws": [
            "Федеральный закон от 26.07.2017 № 187-ФЗ «О безопасности критической информационной инфраструктуры Российской Федерации»",
            "Приказ ФСТЭК России от 25.12.2017 № 239 «Об утверждении Требований по обеспечению безопасности значимых объектов критической информационной инфраструктуры Российской Федерации»",
            "ГОСТ Р 51275-2006 «Защита информации. Объект информатизации. Факторы, воздействующие на информацию»",
            "Методический документ «Методика оценки угроз безопасности информации», утвержденный ФСТЭК России 05 февраля 2021 г.",
        ],
        "data_cat": "Технологическая и управляющая информация ОКИИ / Персональные данные",
        "intruder_pot": "Базовые повышенные возможности (Н2) / Средний потенциал (Н3)",
    },
    "GIS": {
        "type_label": "Государственная информационная система (ГИС / ИС)",
        "purpose": "Обработка и хранение информации в государственной / корпоративной ИС",
        "laws": [
            "Федеральный закон от 27.07.2006 года № 149-ФЗ «Об информации, информационных технологиях и о защите информации»",
            "Приказ ФСТЭК России № 117 от 2026 г. «Об утверждении Требований о защите информации, содержащейся в государственных и иных информационных системах»",
            "ГОСТ Р 51275-2006 «Защита информации. Объект информатизации. Факторы, воздействующие на информацию»",
            "Методический документ «Методика оценки угроз безопасности информации», утвержденный ФСТЭК России 05 февраля 2021 г.",
        ],
        "data_cat": "Служебная информация / Информация ограниченного доступа",
        "intruder_pot": "Базовые повышенные возможности (Н2)",
    },
    "ISPDN": {
        "type_label": "Информационная система персональных данных (ИСПДн)",
        "purpose": "Обработка и хранение персональных данных субъектов ПДн",
        "laws": [
            "Федеральный закон от 27.07.2006 № 152-ФЗ «О персональных данных»",
            "Приказ ФСТЭК России от 18.02.2013 № 21 «Об утверждении Состава и содержания организационных и технических мер по обеспечению безопасности персональных данных при их обработке в ИСПДн»",
            "Приказ ФСТЭК России № 117 от 2026 г. (в части общих требований защиты информации)",
            "Методический документ «Методика оценки угроз безопасности информации», утвержденный ФСТЭК России 05 февраля 2021 г.",
        ],
        "data_cat": "Персональные данные клиентов и работников — физических лиц",
        "intruder_pot": "Базовые возможности (Н1) / Базовые повышенные возможности (Н2)",
    },
}

async def build_threat_model_data(
    db: AsyncSession, asset: Asset, system_type: str = "KII",
    system_class: str = "1 категория значимости / УЗИ-1",
    org_name: str = "Наименование системы / Объекта защиты",
    approver_title: str = "Руководитель подразделения ИБ",
) -> dict[str, Any]:
    st_key = system_type.upper() if system_type.upper() in SYSTEM_META else "KII"
    meta = SYSTEM_META[st_key]
    order_code = "239" if st_key == "KII" else ("21" if st_key == "ISPDN" else "117")
    comp = await evaluate_asset_compliance(db, asset, order_code)

    fstec = (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset.id))).scalars().all()
    sw = (await db.execute(select(InstalledSoftware).where(InstalledSoftware.asset_id == asset.id).limit(80))).scalars().all()
    net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset.id))).scalar_one_or_none()
    ports = net.open_ports if (net and net.open_ports) else []

    intruders = [
        {"no": 1, "kind": "Бывшие работники (пользователи)", "type": "Внешний нарушитель", "pot": "Базовые возможности по реализации угроз безопасности информации (Н1)", "goals": "Месть; получение выгоды; неквалифицированные действия"},
        {"no": 2, "kind": "Отдельные физические лица (хакеры)", "type": "Внешний нарушитель", "pot": "Базовые повышенные возможности по реализации угроз безопасности информации (Н2)", "goals": "Любопытство; получение финансовой или иной выгоды"},
        {"no": 3, "kind": "Лица, привлекаемые для установки, настройки, испытаний и пусконаладочных работ", "type": "Внутренний нарушитель", "pot": "Базовые повышенные возможности по реализации угроз безопасности информации (Н2)", "goals": "Получение выгоды; непреднамеренные действия"},
        {"no": 4, "kind": "Лица, обеспечивающие функционирование систем и сетей (администрация, охрана и т.д.)", "type": "Внутренний нарушитель", "pot": "Базовые возможности по реализации угроз безопасности информации (Н1)", "goals": "Непреднамеренные, неосторожные действия"},
        {"no": 5, "kind": "Авторизованные пользователи систем и сетей", "type": "Внутренний нарушитель", "pot": "Базовые возможности по реализации угроз безопасности информации (Н1)", "goals": "Любопытство; непреднамеренные действия"},
        {"no": 6, "kind": "Системные администраторы и администраторы безопасности", "type": "Внутренний нарушитель", "pot": "Базовые повышенные возможности по реализации угроз безопасности информации (Н2)", "goals": "Получение выгоды; непреднамеренные ошибки конфигурации"},
    ]

    actual_ubi = [
        {"code": u[0], "category": u[1], "title": u[2], "scenarios": u[3], "remediation": "Применение организационно-технических мер по Приказу ФСТЭК № 117 от 2026 г. / № 239"}
        for u in BASE_UBI_LIST
    ]
    for t in fstec:
        actual_ubi.insert(0, {
            "code": t.bdu_id,
            "category": f"Уязвимость ПО «{t.software_name}» ({t.severity})",
            "title": t.title,
            "scenarios": "Т1.5. Эксплуатация уязвимостей ПО; Т2.5. Удалённая/локальная атака; Т3.5. RCE",
            "remediation": t.remediation or "Установка обновления безопасности ПО",
        })

    return {
        "generated_at": datetime.now(timezone.utc).astimezone().strftime("%d.%m.%Y"),
        "year": datetime.now().year,
        "org_name": org_name,
        "approver_title": approver_title,
        "system_type": st_key,
        "system_type_name": meta["type_label"],
        "system_purpose": meta["purpose"],
        "system_class": system_class,
        "data_category": meta["data_cat"],
        "laws": meta["laws"],
        "intruder_level": meta["intruder_pot"],
        "kzi": comp["kzi"],
        "compliance_pct": comp["compliance_pct"],
        "uzi_code": comp["uzi_code"],
        "uzi_desc": comp["uzi_desc"],
        "asset": {
            "id": str(asset.id), "hostname": asset.hostname,
            "os_version": asset.os_version or "Не определена",
            "ip_addresses": asset.ip_addresses or ["127.0.0.1"],
            "firewall_enabled": bool(asset.firewall_enabled),
            "risk_score": asset.risk_score or 0, "threat_level": asset.threat_level or "SAFE",
            "open_ports": ports, "software_count": len(sw),
            "software_sample": [f"{s.name} ({s.version or 'б/в'})" for s in sw[:30]],
        },
        "terms": TERMS_TABLE,
        "consequences": CONSEQUENCES_TABLE,
        "intruders": intruders,
        "tactics": TACTICS_CATALOG,
        "ubi_list": actual_ubi,
        "bdu_threats": actual_ubi,
        "attack_scenarios": [{"tactic": x[0], "mechanism": x[1], "measure": x[3]} for x in TACTICS_CATALOG[:6]],
    }
