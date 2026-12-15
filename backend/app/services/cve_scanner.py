import re
import httpx
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from app.models.models import Asset, InstalledSoftware, AssetVulnerability, Alert

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

def _normalize_name(raw_name: str) -> str:
    # Убираем разрядность и версии из названия (например: "7-Zip 23.01 (x64)" -> "7-zip")
    name = re.sub(r"\(.*?\)", "", raw_name)
    name = re.sub(r"\b\d+(\.\d+)+.*$", "", name)
    return name.strip().lower()

def _parse_semver(ver: str) -> tuple:
    nums = re.findall(r"\d+", ver or "")
    return tuple(int(x) for x in nums[:4]) if nums else (0,)

# Локальная база критических CVE для популярных приложений (дополняет OSV API)
KNOWN_CRITICAL_RULES = [
    {"kw": "winrar", "max_ver": (6, 23), "cve": "CVE-2023-38831", "sev": "CRITICAL", "fix": "6.24",
      "desc": "Удаленное выполнение кода (RCE) при открытии специально сформированного ZIP/RAR архива."},
    {"kw": "7-zip", "max_ver": (24, 7), "cve": "CVE-2024-11477", "sev": "HIGH", "fix": "24.08",
      "desc": "Целочисленное переполнение при распаковке Zstandard-архивов, позволяющее выполнить произвольный код."},
    {"kw": "git", "max_ver": (2, 45, 0), "cve": "CVE-2024-32002", "sev": "CRITICAL", "fix": "2.45.1",
      "desc": "RCE при клонировании репозиториев с подмодулями на файловых системах без учета регистра."},
    {"kw": "vlc media player", "max_ver": (3, 0, 20), "cve": "CVE-2024-46461", "sev": "HIGH", "fix": "3.0.21",
      "desc": "Переполнение буфера при обработке MMS-потоков, приводящее к выполнению кода."},
    {"kw": "openssh", "max_ver": (9, 7), "cve": "CVE-2024-6387", "sev": "CRITICAL", "fix": "9.8p1",
      "desc": "Уязвимость regreSSHion: удаленное выполнение кода от имени root без аутентификации (Linux)."},
]

def _extract_severity(vuln_obj: dict) -> str:
    db_spec = vuln_obj.get("database_specific", {})
    sev = str(db_spec.get("severity", "")).upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return sev
    for s in vuln_obj.get("severity", []):
        score_str = str(s.get("score", ""))
        if "CVSS:3" in score_str:
            # Грубая оценка по вектору, если нет числового балла
            if "/C:H/I:H/A:H" in score_str:
                return "CRITICAL"
            return "HIGH"
    return "MEDIUM"

async def scan_asset_vulnerabilities(db: AsyncSession, asset: Asset) -> dict:
    sw_res = await db.execute(select(InstalledSoftware).where(InstalledSoftware.asset_id == asset.id))
    software_list = sw_res.scalars().all()

    if not software_list:
        return {"scanned": 0, "found": 0}

    # Очищаем старые результаты перед свежим сканированием
    await db.execute(delete(AssetVulnerability).where(AssetVulnerability.asset_id == asset.id))

    found_vulns = []
    seen_pairs = set()

    # 1. Проверка по локальным сигнатурам (особенно актуально для Windows GUI-программ)
    for sw in software_list:
        norm = _normalize_name(sw.name)
        cur_ver = _parse_semver(sw.version)
        if cur_ver == (0,):
            continue
        for rule in KNOWN_CRITICAL_RULES:
            if rule["kw"] in norm and cur_ver < rule["max_ver"]:
                key = (sw.name, rule["cve"])
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    found_vulns.append(AssetVulnerability(
                        asset_id=asset.id,
                        software_name=sw.name,
                        software_version=sw.version,
                        cve_id=rule["cve"],
                        severity=rule["sev"],
                        summary=rule["desc"],
                        fixed_version=rule["fix"]
                    ))

    # 2. Пакетная проверка через OSV API (пачками по 80 пакетов)
    ecosystem = "Debian" if asset.os_type == "linux" else "OSS-Fuzz"
    batch_size = 80

    async with httpx.AsyncClient(timeout=15.0) as client:
        for i in range(0, min(len(software_list), 400), batch_size):
            chunk = software_list[i:i + batch_size]
            queries = []
            valid_sw = []

            for sw in chunk:
                if not sw.version:
                    continue
                pkg_name = sw.name.strip() if asset.os_type == "linux" else _normalize_name(sw.name)
                if len(pkg_name) < 2:
                    continue
                # Очищаем эпоху и ревизию Debian для точного матчинга (например "1:3.0.13-0ubuntu3" -> "3.0.13")
                clean_ver = re.sub(r"^\d+:", "", sw.version.split("-")[0]).strip()
                if not clean_ver:
                    continue
                queries.append({
                    "version": clean_ver,
                    "package": {"name": pkg_name, "ecosystem": ecosystem}
                })
                valid_sw.append(sw)

            if not queries:
                continue

            try:
                resp = await client.post(OSV_BATCH_URL, json={"queries": queries})
                if resp.status_code == 200:
                    results = resp.json().get("results", [])
                    for idx, item in enumerate(results):
                        vulns = item.get("vulns", [])
                        if not vulns:
                            continue
                        sw = valid_sw[idx]
                        # Берем до 3 самых свежих уязвимостей на пакет, чтобы не перегружать отчет
                        for v in vulns[:3]:
                            aliases = v.get("aliases", [])
                            cve_id = next((a for a in aliases if a.startswith("CVE-")), v.get("id", "UNKNOWN"))
                            key = (sw.name, cve_id)
                            if key in seen_pairs:
                                continue
                            seen_pairs.add(key)
                            sev = _extract_severity(v)
                            summary = v.get("summary") or v.get("details", "Известная уязвимость пакета")[:240]
                            found_vulns.append(AssetVulnerability(
                                asset_id=asset.id,
                                software_name=sw.name,
                                software_version=sw.version,
                                cve_id=cve_id,
                                severity=sev,
                                summary=summary[:500],
                                fixed_version="Обновить пакет"
                            ))
            except Exception as e:
                print(f"[CVE SCANNER] Ошибка запроса OSV API: {e}")

    for fv in found_vulns:
        db.add(fv)

    # 3. Если найдены CRITICAL или HIGH уязвимости — создаем сводный инцидент в системе Alerts
    crit_count = sum(1 for v in found_vulns if v.severity in ("CRITICAL", "HIGH"))
    if crit_count > 0:
        stmt = select(Alert).where(
            Alert.asset_id == asset.id,
            Alert.rule_code == "CVE_VULNERABILITIES_FOUND",
            Alert.status == "OPEN"
        )
        ex_res = await db.execute(stmt)
        existing_alert = ex_res.scalar_one_or_none()
        top_cves = ", ".join(list({v.cve_id for v in found_vulns if v.severity in ("CRITICAL", "HIGH")})[:5])
        desc = f"На активе {asset.hostname} выявлено {crit_count} критических/высоких уязвимостей ПО ({top_cves})."
        if existing_alert:
            existing_alert.description = desc
        else:
            db.add(Alert(
                asset_id=asset.id,
                source="CVE_SCANNER",
                rule_code="CVE_VULNERABILITIES_FOUND",
                severity="CRITICAL",
                title=f"Обнаружено уязвимое ПО ({crit_count} критических CVE)",
                description=desc,
                details={"critical_high_count": crit_count, "total_cves": len(found_vulns)},
                status="OPEN"
            ))

    await db.commit()
    return {"scanned": len(software_list), "found": len(found_vulns)}
