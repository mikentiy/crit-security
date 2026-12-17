import io, zipfile, httpx, xml.etree.ElementTree as ET
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from sqlalchemy.dialects.postgresql import insert
from app.models.models import Alert, Asset, InstalledSoftware, FstecBduCatalog, AssetFstecThreat, AssetHistory15d
from app.services.bdu_ml_matcher import bdu_matcher

FSTEC_URL = "https://fstec.ru"
BASE_BDU = [
    {"bdu_id":"BDU:2024-04812","cve_id":"CVE-2024-6387","title":"Уязвимость OpenSSH (regreSSHion), выполнение кода с правами root","software_keyword":"openssh","max_vulnerable_version":"9.8","severity":"CRITICAL","description":"Состояние гонки в sshd позволяет удаленному злоумышленнику выполнить код.","remediation":"Обновить openssh-server до версии 9.8p1+ или задать LoginGraceTime 0."},
    {"bdu_id":"BDU:2024-08915","cve_id":"CVE-2024-11477","title":"Уязвимость 7-Zip при обработке потоков Zstandard","software_keyword":"7-zip","max_vulnerable_version":"24.08","severity":"HIGH","description":"Переполнение буфера при распаковке архивов Zstandard.","remediation":"Обновить 7-Zip до версии 24.08 или выше."},
    {"bdu_id":"BDU:2023-05411","cve_id":"CVE-2023-38831","title":"Критическая уязвимость WinRAR при открытии ZIP/RAR-архивов","software_keyword":"winrar","max_vulnerable_version":"6.24","severity":"CRITICAL","description":"Маскировка и запуск вредоносных скриптов внутри архива.","remediation":"Обновить WinRAR до версии 6.24 или выше."},
    {"bdu_id":"BDU:2024-03904","cve_id":"CVE-2024-32002","title":"Уязвимость Git при клонировании репозиториев с подмодулями","software_keyword":"git","max_vulnerable_version":"2.45.1","severity":"CRITICAL","description":"Удаленное выполнение кода при git clone --recursive.","remediation":"Обновить Git до версии 2.45.1 или выше."},
    {"bdu_id":"BDU:2024-05519","cve_id":"CVE-2024-38077","title":"Уязвимость службы лицензирования RDP Windows (MadLicense)","software_keyword":"windows","max_vulnerable_version":"10.0.26200","severity":"HIGH","description":"Удаленное выполнение кода без аутентификации при открытом RDP.","remediation":"Установить обновления безопасности Windows и ограничить порт 3389."},
    {"bdu_id":"BDU:2024-06120","cve_id":"CVE-2024-5535","title":"Уязвимость OpenSSL в функции SSL_select_next_proto","software_keyword":"openssl","max_vulnerable_version":"3.3.2","severity":"MEDIUM","description":"Чтение за пределами буфера памяти при согласовании ALPN.","remediation":"Обновить пакеты openssl/libssl."}
]
last_fstec_sync = None

def _sev(s: str) -> str:
    s = (s or "").lower()
    if "критич" in s or "critical" in s: return "CRITICAL"
    if "высок" in s or "high" in s: return "HIGH"
    if "средн" in s or "medium" in s: return "MEDIUM"
    return "LOW"

async def sync_fstec_bdu_catalog(db: AsyncSession) -> dict:
    global last_fstec_sync
    cnt = 0
    for r in BASE_BDU:
        st = insert(FstecBduCatalog).values(**r, updated_at=datetime.now(timezone.utc)).on_conflict_do_update(
            index_elements=["bdu_id"], set_={"title":r["title"],"remediation":r["remediation"],"updated_at":datetime.now(timezone.utc)}
        )
        await db.execute(st); cnt += 1
    status = "baseline_local"
    try:
        async with httpx.AsyncClient(verify=False, timeout=25.0) as cl:
            resp = await cl.get(FSTEC_URL)
            if resp.status_code == 200 and len(resp.content) > 1000:
                with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                    xnames = [n for n in zf.namelist() if n.endswith(".xml")]
                    if xnames:
                        with zf.open(xnames[0]) as xf:
                            buf = []
                            for _, el in ET.iterparse(xf, events=("end",)):
                                if el.tag.endswith("vul"):
                                    bid = (el.findtext(".//{*}identifier") or "").strip()
                                    nm = (el.findtext(".//{*}name") or "").strip()
                                    ds = (el.findtext(".//{*}description") or "").strip()
                                    sv = (el.findtext(".//{*}severity") or "").strip()
                                    sl = (el.findtext(".//{*}solution") or "").strip()
                                    sn = (el.findtext(".//{*}soft/{*}name") or "").strip()
                                    sver = (el.findtext(".//{*}soft/{*}version") or "").strip()
                                    cid = next(((i.text or "").strip() for i in el.findall(".//{*}identifiers/{*}identifier") if (i.text or "").strip().startswith("CVE-")), "")
                                    if bid.startswith("BDU:") and len(sn) >= 3:
                                        buf.append({"bdu_id":bid[:48],"cve_id":cid[:95],"title":(nm or sn)[:490],"software_keyword":sn.lower()[:250],"max_vulnerable_version":sver[:95],"severity":_sev(sv),"description":ds[:900],"remediation":(sl or "Установить обновления безопасности ПО.")[:900]})
                                        if len(buf) > 5000: buf.pop(0)
                                    el.clear()
                            for r in buf:
                                st = insert(FstecBduCatalog).values(**r, updated_at=datetime.now(timezone.utc)).on_conflict_do_update(
                                    index_elements=["bdu_id"], set_={"title":r["title"],"remediation":r["remediation"],"updated_at":datetime.now(timezone.utc)}
                                )
                                await db.execute(st); cnt += 1
                            status = "synced_from_bdu_fstec_ru"
    except Exception as e:
        print("[FSTEC]", e)
    await db.commit()
    last_fstec_sync = datetime.now(timezone.utc)
    return {"status": status, "records_updated": cnt, "synced_at": last_fstec_sync.isoformat()}

async def evaluate_asset_fstec_threats(db: AsyncSession, asset: Asset):
    cat = (await db.execute(select(FstecBduCatalog))).scalars().all()
    if not cat: return []
    sws = (await db.execute(select(InstalledSoftware).where(InstalledSoftware.asset_id == asset.id))).scalars().all()
    prev = {t.bdu_id: t for t in (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset.id))).scalars().all()}
    matched = {}

    for it in cat:
        if it.software_keyword.lower() == "windows" and asset.os_type == "windows":
            matched[it.bdu_id] = AssetFstecThreat(asset_id=asset.id, bdu_id=it.bdu_id, cve_id=it.cve_id, software_name=asset.os_version or "Windows", software_version=asset.kernel_version, severity=it.severity, title=it.title, description=it.description, remediation=it.remediation)

    ml_pairs = bdu_matcher.match_catalog_to_software(cat, sws)
    for it, sw, sim_score in ml_pairs:
        if it.bdu_id not in matched:
            matched[it.bdu_id] = AssetFstecThreat(
                asset_id=asset.id, bdu_id=it.bdu_id, cve_id=it.cve_id,
                software_name=f"{sw.name} [ML: {int(sim_score*100)}%]",
                software_version=sw.version, severity=it.severity,
                title=it.title, description=it.description, remediation=it.remediation
            )

    for bid, t in matched.items():
        if bid not in prev:
            db.add(AssetHistory15d(asset_id=asset.id, event_type="FSTEC_DETECTED", threat_level=t.severity, risk_score=asset.risk_score, summary=f"Выявлена угроза БДУ ФСТЭК {bid} ({t.software_name}): {t.title}"))
            db.add(Alert(asset_id=asset.id, source="BDU_FSTEC_ML", rule_code=bid, severity=t.severity, title=f"Применима угроза БДУ ФСТЭК {bid} ({t.software_name})", description=f"{t.title}. Меры: {t.remediation}", details={"bdu_id": bid, "software": t.software_name}, status="OPEN"))
    for bid, ot in prev.items():
        if bid not in matched:
            db.add(AssetHistory15d(asset_id=asset.id, event_type="FSTEC_RESOLVED", threat_level="SAFE", risk_score=asset.risk_score, summary=f"Устранена угроза БДУ ФСТЭК {bid} ({ot.software_name})"))

    await db.execute(delete(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset.id))
    for t in matched.values(): db.add(t)
    return list(matched.values())
