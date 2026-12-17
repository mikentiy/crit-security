from typing import Any
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

BASELINE_NPA = [
    {
        "act_number": "Федеральный закон № 187-ФЗ (ред. 2025-2026)",
        "title": "О безопасности критической информационной инфраструктуры РФ (усиление контроля категорирования и импортозамещения)",
        "target_systems": ["KII", "ASUTP"],
        "summary": "Обязанность субъектов КИИ вести актуальный перечень объектов, обеспечивать взаимодействие с ГосСОПКА, применять доверенные ПАК и отечественное ПО.",
        "required_actions": "1. Проверить актуальность паспорта и Модели угроз ОКИИ. 2. Провести аудит иностранного ПО на узлах. 3. Настроить передачу инцидентов в НКЦКИ/ГосСОПКА.",
        "impact_level": "CRITICAL",
        "effective_date": "Действует",
    },
    {
        "act_number": "Приказ ФСТЭК России № 239 (актуальная редакция)",
        "title": "Требования по обеспечению безопасности значимых объектов КИИ (управление уязвимостями и МЭ)",
        "target_systems": ["KII", "ASUTP"],
        "summary": "Обязательное выявление и устранение уязвимостей из БДУ ФСТЭК РФ в регламентные сроки, межсетевое экранирование и контроль удалённого доступа.",
        "required_actions": "1. Устранить критические уязвимости БДУ ФСТЭК в течение 24-72 часов. 2. Включить локальный межсетевой экран на всех хостах. 3. Ограничить порты RDP/SSH.",
        "impact_level": "HIGH",
        "effective_date": "Действует",
    },
    {
        "act_number": "Указ Президента РФ № 250 / Приказ ФСТЭК России № 117 от 2026 г.",
        "title": "Дополнительные меры по обеспечению ИБ и оценка защищённости информационных систем",
        "target_systems": ["KII", "GIS"],
        "summary": "Персональная ответственность руководителя за ИБ, запрет на использование СЗИ из недружественных стран, регулярный мониторинг защищённости.",
        "required_actions": "1. Сформировать и утвердить у руководителя Модель угроз. 2. Проверить отсутствие несертифицированных средств защиты. 3. Обеспечить непрерывный мониторинг активов.",
        "impact_level": "HIGH",
        "effective_date": "Действует",
    },
    {
        "act_number": "Федеральный закон № 152-ФЗ / Приказ ФСТЭК № 21",
        "title": "Требования к защите персональных данных и уведомлению об инцидентах (утечках)",
        "target_systems": ["ISPDN"],
        "summary": "Обязательное уведомление Роскомнадзора и ГосСОПКА при компрометации баз ПДн, регистрация событий безопасности и контроль доступа.",
        "required_actions": "1. Включить регистрацию событий входа и аномалий (РСБ). 2. Провести оценку актуальности угроз ИСПДн. 3. Проверить права доступа к БД и файловым ресурсам.",
        "impact_level": "MEDIUM",
        "effective_date": "Действует",
    },
]

DOMAIN_PROFILES = {
    "KII": "критическая информационная инфраструктура окии субъект кии 187-фз приказ 239 госсопка нкцки значимый объект импортозамещение технологический",
    "ASUTP": "асу тп автоматизированная система управления технологическим процессом плк scada приказ 31 кии промышленный",
    "GIS": "государственная информационная система гис приказ 117 от 2026 149-фз указ 250 реестр ведомственный",
    "ISPDN": "персональные данные испдн 152-фз приказ 21 постановление 1119 роскомнадзор субъект пдн",
    "NET_FW": "межсетевой экран фильтрация трафика порт rdp ssh удаленный доступ сетевой периметр",
    "VULN_BDU": "уязвимость бду фстэк обновление патч программное обеспечение по эксплойт",
}

async def ensure_baseline_npa(db: AsyncSession) -> None:
    cnt = (await db.execute(text("SELECT COUNT(*) FROM public.regulatory_acts"))).scalar() or 0
    if cnt > 0:
        return
    import json
    for item in BASELINE_NPA:
        await db.execute(
            text("""
                INSERT INTO public.regulatory_acts (act_number, title, target_systems, summary, required_actions, impact_level, effective_date)
                VALUES (:act_number, :title, CAST(:target_systems AS jsonb), :summary, :required_actions, :impact_level, :effective_date)
            """),
            {**item, "target_systems": json.dumps(item["target_systems"], ensure_ascii=False)},
        )
    await db.commit()

def analyze_npa_text_ml(doc_text: str, assets_info: list[dict[str, Any]]) -> dict[str, Any]:
    """Семантический ML-анализ применимости текста НПА / поправки к защищаемым объектам."""
    corpus_keys = list(DOMAIN_PROFILES.keys())
    corpus_texts = [DOMAIN_PROFILES[k] for k in corpus_keys] + [doc_text.lower()]

    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))
    mat = vec.fit_transform(corpus_texts)
    sims = cosine_similarity(mat[-1], mat[:-1])[0]
    domain_scores = {corpus_keys[i]: float(sims[i]) for i in range(len(corpus_keys))}

    detected_domains = [k for k, v in domain_scores.items() if v >= 0.08]
    if not detected_domains:
        detected_domains = ["KII", "GIS", "ISPDN"]

    affected_assets = []
    for a in assets_info:
        sys_type = (a.get("system_type") or "KII").upper()
        base_rel = domain_scores.get(sys_type, 0.12)
        bonus = 0.0
        triggers = []

        if not a.get("firewall_enabled") and domain_scores.get("NET_FW", 0) >= 0.06:
            bonus += 0.25
            triggers.append("Отключён межсетевой экран (нарушение требований фильтрации)")
        if (a.get("fstec_count") or 0) > 0 and domain_scores.get("VULN_BDU", 0) >= 0.06:
            bonus += 0.30
            triggers.append(f"На объекте {a['fstec_count']} неустранённых угроз БДУ ФСТЭК")
        if sys_type in detected_domains:
            bonus += 0.35
            triggers.append(f"Прямое действие НПА на профиль системы ({sys_type})")

        relevance = min(99, max(15, int(round((base_rel * 180 + bonus * 100)))))
        if relevance >= 40 or sys_type in detected_domains:
            affected_assets.append({
                "asset_id": str(a["id"]),
                "hostname": a["hostname"],
                "os_version": a.get("os_version", ""),
                "system_type": sys_type,
                "relevance_pct": relevance,
                "triggers": triggers or ["Общие требования по защите информации и контролю конфигураций"],
            })

    affected_assets.sort(key=lambda x: x["relevance_pct"], reverse=True)

    # Формирование рекомендаций на основе выявленных акцентов в тексте закона
    actions = ["Актуализировать Модель угроз безопасности информации и нарушителя по затронутым объектам."]
    if domain_scores.get("VULN_BDU", 0) >= 0.06:
        actions.append("Провести внеочередную проверку уязвимостей по БДУ ФСТЭК РФ и установить обновления безопасности.")
    if domain_scores.get("NET_FW", 0) >= 0.06:
        actions.append("Проверить правила межсетевого экранирования и ограничить каналы удалённого администрирования (RDP/SSH).")
    if domain_scores.get("KII", 0) >= 0.07 or domain_scores.get("ASUTP", 0) >= 0.07:
        actions.append("Проверить готовность к передаче сведений об инцидентах в НКЦКИ / ГосСОПКА (187-ФЗ).")
    if domain_scores.get("ISPDN", 0) >= 0.07:
        actions.append("Проверить соответствие состава мер защиты ПДн Приказу ФСТЭК № 21 и 152-ФЗ.")

    return {
        "detected_domains": detected_domains,
        "domain_scores": {k: round(v, 3) for k, v in domain_scores.items()},
        "affected_count": len(affected_assets),
        "affected_assets": affected_assets,
        "recommended_actions": actions,
    }
