import sys
from pathlib import Path as _P
_BASE = _P(getattr(sys, "_MEIPASS", "/home/kubermike/crit"))
_FE_DIR = _BASE / "frontend" if (_BASE / "frontend").exists() else _P("/home/kubermike/crit/frontend")
from app.services.compliance_checker import evaluate_asset_compliance
from app.services.mitre_mapper import evaluate_asset_mitre
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete, desc, func
from app.core.config import settings
from app.core.database import get_db, AsyncSessionLocal
from app.core.security import get_password_hash, verify_password, create_access_token, get_current_admin, generate_agent_api_key, verify_agent_key
from app.models.models import User, Asset, AuthLog, InstalledSoftware, NetworkState, Alert, AssetVulnerability, AssetFstecThreat, AssetHistory15d
from app.schemas.schemas import Token, UIPreferences, UserProfile, AgentRegisterRequest, AgentRegisterResponse, TelemetryPayload
from app.services.policy_engine import evaluate_policies
from app.services.ai_analyzer import ai_analyzer
from app.services.cve_scanner import scan_asset_vulnerabilities
from app.services.fstec_service import sync_fstec_bdu_catalog, evaluate_asset_fstec_threats
import app.services.fstec_service as fstec_srv

async def fstec_daily_scheduler():
    while True:
        try:
            async with AsyncSessionLocal() as db:
                res = await sync_fstec_bdu_catalog(db)
                print(f"[FSTEC] База обновлена: {res['status']} ({res['records_updated']})")
                ml_res = await ai_analyzer.train_model(db)
                print(f"[ML] Isolation Forest: {ml_res}")
                for a in (await db.execute(select(Asset))).scalars().all():
                    await evaluate_asset_fstec_threats(db, a)
                    await ai_analyzer.evaluate_asset_threat_level(db, a)
                await db.commit()
        except Exception as e:
            print("[FSTEC ERR]", e)
        await asyncio.sleep(86400)

@asynccontextmanager
async def lifespan(app: FastAPI):
    async with AsyncSessionLocal() as db:
        if not (await db.execute(select(User).limit(1))).scalar_one_or_none():
            db.add(User(username="admin", password_hash=get_password_hash("admin123"), role="ADMIN"))
            await db.commit()
    task = asyncio.create_task(fstec_daily_scheduler())
    yield
    task.cancel()

app = FastAPI(title="Crit API", version="1.2.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.get("/threat_model.js"))
async def tm_js(): return FileResponse(str(_FE_DIR / "threat_model.js"))

from app.routers.npa import router as npa_router
app.include_router(npa_router, dependencies=[Depends(get_current_admin)])

@app.get("/npa_view.js"))
async def npa_js(): return FileResponse(str(_FE_DIR / "npa_view.js"))

@app.get("/mitre_view.js"))
async def mitre_js(): return FileResponse(str(_FE_DIR / "mitre_view.js"))

@app.get("/compliance_view.js"))
async def comp_js(): return FileResponse(str(_FE_DIR / "compliance_view.js"))

@app.get("/app.js"))
async def app_js(): return FileResponse(str(_FE_DIR / "app.js"))

@app.get("/")
async def serve_ui():
    return FileResponse(str(_FE_DIR / "index.html"))
@app.post("/api/v1/auth/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)):
    user = (await db.execute(select(User).where(User.username == form_data.username))).scalar_one_or_none()
    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    return {"access_token": create_access_token(data={"sub": user.username}), "token_type": "bearer"}

@app.get("/api/v1/users/me", response_model=UserProfile)
async def get_me(u: User = Depends(get_current_admin)): return u

@app.patch("/api/v1/users/me/preferences")
async def update_preferences(prefs: UIPreferences, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    u.ui_preferences = prefs.model_dump(); await db.commit()
    return {"status": "updated", "ui_preferences": u.ui_preferences}

@app.post("/api/v1/fstec/sync")
async def manual_fstec_sync(u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    res = await sync_fstec_bdu_catalog(db)
    for a in (await db.execute(select(Asset))).scalars().all():
        await evaluate_asset_fstec_threats(db, a)
        await ai_analyzer.evaluate_asset_threat_level(db, a)
    await db.commit()
    return res

@app.post("/api/v1/ml/train")
async def manual_ml_train(u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    return await ai_analyzer.train_model(db)

@app.post("/api/v1/agents/register", response_model=AgentRegisterResponse)
async def register_agent(req: AgentRegisterRequest, db: AsyncSession = Depends(get_db)):
    if req.enrollment_token != settings.AGENT_ENROLLMENT_TOKEN: raise HTTPException(status_code=403)
    raw_key, key_hash = generate_agent_api_key()
    asset = (await db.execute(select(Asset).where(Asset.machine_id == req.machine_id))).scalar_one_or_none()
    if asset:
        asset.hostname, asset.os_version, asset.kernel_version, asset.api_key_hash, asset.status, asset.last_seen = req.hostname, req.os_version, req.kernel_version, key_hash, "ONLINE", datetime.now(timezone.utc)
    else:
        asset = Asset(machine_id=req.machine_id, hostname=req.hostname, os_type=req.os_type.lower(), os_version=req.os_version, kernel_version=req.kernel_version, api_key_hash=key_hash, status="ONLINE")
        db.add(asset); await db.flush()
        db.add(AssetHistory15d(asset_id=asset.id, event_type="STATE_CHANGED", threat_level="SAFE", risk_score=0, summary=f"Актив {req.hostname} зарегистрирован в Crit."))
    await db.commit(); await db.refresh(asset)
    return {"asset_id": asset.id, "api_key": raw_key}
async def _bg_cve_scan(asset_id: UUID):
    try:
        async with AsyncSessionLocal() as db:
            a = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
            if a:
                await scan_asset_vulnerabilities(db, a)
                await evaluate_asset_fstec_threats(db, a)
                await ai_analyzer.evaluate_asset_threat_level(db, a)
                await db.commit()
    except Exception as e:
        print("[BG CVE ERR]", e)

@app.post("/api/v1/agents/telemetry")
async def ingest_telemetry(payload: TelemetryPayload, asset: Asset = Depends(verify_agent_key), db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    if asset.status == "OFFLINE": db.add(AssetHistory15d(asset_id=asset.id, event_type="STATE_CHANGED", threat_level=asset.threat_level, risk_score=asset.risk_score, summary="Агент снова ONLINE."))
    if asset.firewall_enabled != payload.firewall_enabled: db.add(AssetHistory15d(asset_id=asset.id, event_type="STATE_CHANGED", threat_level=asset.threat_level, risk_score=asset.risk_score, summary=f"Фаервол: {'ВКЛ' if payload.firewall_enabled else 'ОТКЛ'}."))
    asset.uptime_seconds, asset.ip_addresses, asset.mac_addresses, asset.firewall_enabled, asset.status, asset.last_seen = payload.uptime_seconds, payload.ip_addresses, payload.mac_addresses, payload.firewall_enabled, "ONLINE", now
    net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset.id))).scalar_one_or_none()
    pd, cd = [p.model_dump() for p in payload.open_ports], [c.model_dump() for c in payload.active_connections]
    if net: net.open_ports, net.active_connections, net.updated_at = pd, cd, now
    else: db.add(NetworkState(asset_id=asset.id, open_ports=pd, active_connections=cd))
    if payload.installed_software is not None:
        await db.execute(delete(InstalledSoftware).where(InstalledSoftware.asset_id == asset.id))
        for sw in payload.installed_software: db.add(InstalledSoftware(asset_id=asset.id, name=sw.name[:250], version=(sw.version or "")[:95], publisher=(sw.publisher or "")[:250]))
        await db.flush()
        asyncio.create_task(_bg_cve_scan(asset.id))
    await evaluate_asset_fstec_threats(db, asset)
    if payload.auth_logs: await ai_analyzer.analyze_auth_logs(db, asset, payload.auth_logs)
    await db.execute(delete(AuthLog).where(AuthLog.asset_id == asset.id, AuthLog.event_time < now - timedelta(days=15)))
    await evaluate_policies(db, asset, payload); await db.flush(); await ai_analyzer.evaluate_asset_threat_level(db, asset); await db.commit()
    return {"status": "ok"}

@app.get("/api/v1/dashboard/summary")
async def get_dashboard_summary(u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    assets = (await db.execute(select(Asset))).scalars().all()
    for a in assets:
        if a.status == "ONLINE" and a.last_seen and (now - a.last_seen).total_seconds() > 180:
            a.status = "OFFLINE"; db.add(AssetHistory15d(asset_id=a.id, event_type="STATE_CHANGED", threat_level=a.threat_level, risk_score=a.risk_score, summary="Потеряна связь (OFFLINE)."))
    await db.commit()
    f_map = {str(r[0]): r[1] for r in (await db.execute(select(AssetFstecThreat.asset_id, func.count(AssetFstecThreat.id)).group_by(AssetFstecThreat.asset_id))).all()}
    enriched, tot_f = [], 0
    for a in assets:
        fc = f_map.get(str(a.id), 0); tot_f += fc
        enriched.append({"id": a.id, "hostname": a.hostname, "os_type": a.os_type, "os_version": a.os_version, "ip_addresses": a.ip_addresses, "firewall_enabled": a.firewall_enabled, "uptime_seconds": a.uptime_seconds, "status": a.status, "risk_score": a.risk_score, "threat_level": a.threat_level, "fstec_threats_count": fc})
    alerts = (await db.execute(select(Alert).where(Alert.status == "OPEN").order_by(desc(Alert.created_at)))).scalars().all()
    return {"total_assets": len(assets), "online_assets": sum(1 for a in assets if a.status == "ONLINE"), "open_alerts_count": len(alerts), "critical_alerts_count": sum(1 for al in alerts if al.severity == "CRITICAL"), "total_fstec_threats": tot_f, "last_fstec_sync": fstec_srv.last_fstec_sync.isoformat() if fstec_srv.last_fstec_sync else None, "assets": enriched, "recent_alerts": alerts[:20]}

@app.get("/api/v1/assets/{asset_id}")
async def get_asset_details(asset_id: UUID, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(status_code=404)
    net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset_id))).scalar_one_or_none()
    sw = (await db.execute(select(InstalledSoftware).where(InstalledSoftware.asset_id == asset_id).order_by(InstalledSoftware.name))).scalars().all()
    logs = (await db.execute(select(AuthLog).where(AuthLog.asset_id == asset_id).order_by(desc(AuthLog.event_time)).limit(200))).scalars().all()
    alerts = (await db.execute(select(Alert).where(Alert.asset_id == asset_id).order_by(desc(Alert.created_at)))).scalars().all()
    vulns = (await db.execute(select(AssetVulnerability).where(AssetVulnerability.asset_id == asset_id).order_by(AssetVulnerability.severity))).scalars().all()
    fstec = (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset_id).order_by(AssetFstecThreat.severity))).scalars().all()
    hist = (await db.execute(select(AssetHistory15d).where(AssetHistory15d.asset_id == asset_id).order_by(desc(AssetHistory15d.recorded_at)).limit(150))).scalars().all()
    threats_now, recs = [], []
    for ft in fstec:
        threats_now.append(f"[{ft.bdu_id} / {ft.severity}] {ft.title} ({ft.software_name})")
        if ft.remediation and ft.remediation not in recs: recs.append(f"{ft.bdu_id} ({ft.software_name}): {ft.remediation}")
    for al in [x for x in alerts if x.status == "OPEN"]:
        threats_now.append(f"[{al.severity}] {al.title}")
        if al.rule_code == "FIREWALL_DISABLED": recs.append("Включить встроенный межсетевой экран ОС.")
        elif al.rule_code.startswith("EXPOSED_PORT_"): recs.append(f"Закрыть внешний доступ к порту ({al.title}).")
        elif al.source == "AI_ANALYTICS": recs.append("Передать данные об аномалии входа в SOC.")
    exec_sum = {"current_state": f"Статус: {asset.status} | Опасность: {asset.threat_level} ({asset.risk_score}/100) | Фаервол: {'Включен' if asset.firewall_enabled else 'ОТКЛЮЧЕН'}", "threats_now": threats_now or ["Актуальных угроз не зафиксировано."], "recommendations": recs or ["Поддерживать актуальность обновлений ОС и ПО."]}
    return {"asset": asset, "executive_summary": exec_sum, "network": net, "software": sw, "auth_logs": logs, "alerts": alerts, "vulnerabilities": vulns, "fstec_threats": fstec, "history_15d": hist}


from pydantic import BaseModel

class AssetContextUpdate(BaseModel):
    criticality_level: str | None = None
    asset_role: str | None = None

@app.patch("/api/v1/assets/{asset_id}/context")
async def update_asset_context(asset_id: UUID, body: AssetContextUpdate, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404)
    if body.criticality_level:
        lvl = body.criticality_level.upper()
        if lvl not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise HTTPException(status_code=400, detail="Допустимые уровни: LOW, MEDIUM, HIGH, CRITICAL")
        asset.criticality_level = lvl
    if body.asset_role:
        asset.asset_role = body.asset_role.upper()[:50]
    await ai_analyzer.evaluate_asset_threat_level(db, asset)
    await db.commit()
    return {
        "asset_id": asset.id,
        "criticality_level": asset.criticality_level,
        "asset_role": asset.asset_role,
        "risk_score": asset.risk_score,
        "threat_level": asset.threat_level,
        "risk_breakdown": asset.risk_breakdown,
    }

@app.post("/api/v1/assets/{asset_id}/scan-cve")
async def trigger_cve_scan(asset_id: UUID, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(status_code=404)
    st = await scan_asset_vulnerabilities(db, asset); await evaluate_asset_fstec_threats(db, asset); await ai_analyzer.evaluate_asset_threat_level(db, asset); await db.commit()
    return {"status": "completed", **st}

@app.post("/api/v1/alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: UUID, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    al = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not al: raise HTTPException(status_code=404)
    al.status, al.resolved_at = "RESOLVED", datetime.now(timezone.utc)
    db.add(AssetHistory15d(asset_id=al.asset_id, event_type="THREAT_RESOLVED", threat_level="SAFE", summary=f"Закрыт инцидент: {al.title}"))
    await db.flush()
    if a := (await db.execute(select(Asset).where(Asset.id == al.asset_id))).scalar_one_or_none(): await ai_analyzer.evaluate_asset_threat_level(db, a)
    await db.commit()
    return {"status": "resolved"}

# ================= ЭКСПОРТ ОТЧЁТОВ ДЛЯ SOC И РУКОВОДСТВА =================
from fastapi.responses import Response, HTMLResponse
from app.services.tm_builder import build_threat_model_data
from app.services.tm_print import render_threat_model_print_html
from app.services.reports import build_csv_report, build_html_print_report

@app.get("/api/v1/reports/executive/{fmt}")
async def export_executive_report(fmt: str, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    assets = (await db.execute(select(Asset).order_by(desc(Asset.risk_score)))).scalars().all()
    fstec_all = (await db.execute(select(AssetFstecThreat))).scalars().all()
    alerts_open = (await db.execute(select(Alert).where(Alert.status == "OPEN"))).scalars().all()

    by_asset_fstec = {}
    for f in fstec_all:
        by_asset_fstec.setdefault(str(f.asset_id), []).append(f)

    rows_data = []
    for a in assets:
        fl = by_asset_fstec.get(str(a.id), [])
        rows_data.append({
            "hostname": a.hostname, "os_version": a.os_version, "ip_addresses": a.ip_addresses,
            "status": a.status, "firewall_enabled": a.firewall_enabled,
            "threat_level": a.threat_level, "risk_score": a.risk_score,
            "fstec_count": len(fl), "bdu_ids": [x.bdu_id for x in fl], "ai_verdict": a.ai_verdict
        })

    if fmt == "csv":
        data = build_csv_report(rows_data)
        return Response(content=data, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="crit_executive_report.csv"'})

    summary = [
        {"label": "Всего IT-активов", "value": len(assets)},
        {"label": "В сети (ONLINE)", "value": sum(1 for a in assets if a.status == "ONLINE")},
        {"label": "Угроз БДУ ФСТЭК", "value": len(fstec_all)},
        {"label": "Открытых инцидентов", "value": len(alerts_open)},
        {"label": "Критических узлов", "value": sum(1 for a in assets if a.threat_level == "CRITICAL")},
    ]
    tables = [
        {
            "title": "1. Сводная ведомость защищённости ИТ-активов (ранжировано по ИИ-риску)",
            "headers": ["Хост", "ОС / IP", "Связь", "Фаервол", "Опасность (ИИ)", "БДУ ФСТЭК", "Заключение ИИ-контура"],
            "rows": [[
                r["hostname"], f"{r['os_version']}<br>{', '.join(r['ip_addresses'] or [])}",
                r["status"], "Вкл" if r["firewall_enabled"] else "ОТКЛ",
                f"<b>{r['threat_level']}</b> ({r['risk_score']}/100)",
                ", ".join(r["bdu_ids"]) or "Нет", r["ai_verdict"]
            ] for r in rows_data]
        },
        {
            "title": "2. Реестр активных угроз БДУ ФСТЭК РФ и меры по их устранению",
            "headers": ["БДУ ID", "Уровень", "Уязвимое ПО", "Описание угрозы", "Рекомендации ФСТЭК"],
            "rows": [[f.bdu_id, f.severity, f.software_name, f.title, f.remediation] for f in fstec_all]
        }
    ]
    html = build_html_print_report(
        "Сводный отчёт о состоянии информационной безопасности ИТ-активов",
        "Для руководства и центра мониторинга безопасности (SOC)",
        summary, tables
    )
    return HTMLResponse(content=html)

@app.get("/api/v1/reports/asset/{asset_id}/{fmt}")
async def export_asset_report(asset_id: UUID, fmt: str, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(status_code=404)
    fstec = (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset_id))).scalars().all()
    alerts = (await db.execute(select(Alert).where(Alert.asset_id == asset_id, Alert.status == "OPEN"))).scalars().all()
    net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset_id))).scalar_one_or_none()
    hist = (await db.execute(select(AssetHistory15d).where(AssetHistory15d.asset_id == asset_id).order_by(desc(AssetHistory15d.recorded_at)).limit(100))).scalars().all()

    db.add(AssetHistory15d(asset_id=asset.id, event_type="REPORT_EXPORTED", threat_level=asset.threat_level, risk_score=asset.risk_score, summary=f"Выгружен отчёт безопасности объекта ({fmt.upper()}) для SOC/руководства."))
    await db.commit()

    if fmt == "csv":
        data = build_csv_report([{
            "hostname": asset.hostname, "os_version": asset.os_version, "ip_addresses": asset.ip_addresses,
            "status": asset.status, "firewall_enabled": asset.firewall_enabled,
            "threat_level": asset.threat_level, "risk_score": asset.risk_score,
            "fstec_count": len(fstec), "bdu_ids": [x.bdu_id for x in fstec], "ai_verdict": asset.ai_verdict
        }])
        return Response(content=data, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="crit_{asset.hostname}.csv"'})

    summary = [
        {"label": "Объект (Хост)", "value": asset.hostname},
        {"label": "Уровень опасности", "value": f"{asset.threat_level} ({asset.risk_score}/100)"},
        {"label": "Межсетевой экран", "value": "Включен" if asset.firewall_enabled else "ОТКЛЮЧЕН"},
        {"label": "Угроз БДУ ФСТЭК", "value": len(fstec)},
        {"label": "Открытых инцидентов", "value": len(alerts)},
    ]
    tables = [
        {
            "title": "1. Актуальные угрозы БДУ ФСТЭК РФ и рекомендации по устранению",
            "headers": ["БДУ ID / CVE", "Критичность", "ПО", "Описание угрозы", "Рекомендации по защите"],
            "rows": [[f"{f.bdu_id} ({f.cve_id or '—'})", f.severity, f.software_name, f.title, f.remediation] for f in fstec]
        },
        {
            "title": "2. Активные инциденты и сигналы ИИ-аналитики",
            "headers": ["Источник", "Критичность", "Событие", "Детали"],
            "rows": [[al.source, al.severity, al.title, al.description] for al in alerts]
        },
        {
            "title": "3. Открытые сетевые порты (LISTEN)",
            "headers": ["Порт / Протокол", "IP-интерфейс", "Процесс (PID)"],
            "rows": [[f"{p['port']}/{p['proto']}", p['ip'], f"{p['process']} ({p['pid']})"] for p in (net.open_ports if net else [])]
        },
        {
            "title": "4. История изменений состояния и угроз за последние 15 дней",
            "headers": ["Дата и время", "Тип события", "Уровень", "Описание"],
            "rows": [[h.recorded_at.strftime("%d.%m.%Y %H:%M"), h.event_type, h.threat_level or "—", h.summary] for h in hist]
        }
    ]
    html = build_html_print_report(
        f"Паспорт безопасности ИТ-актива: {asset.hostname}",
        f"ОС: {asset.os_version} | IP: {', '.join(asset.ip_addresses or [])} | ИИ-вердикт: {asset.ai_verdict}",
        summary, tables
    )
    return HTMLResponse(content=html)


@app.get("/api/v1/assets/{asset_id}/threat-model")
async def get_asset_tm(asset_id: UUID, system_type: str = "KII", system_class: str = "1 категория", org_name: str = "Субъект КИИ", approver_title: str = "Руководитель", u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    a = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not a: raise HTTPException(status_code=404)
    return await build_threat_model_data(db, a, system_type, system_class, org_name, approver_title)

@app.get("/api/v1/reports/asset/{asset_id}/threat-model/html", response_class=HTMLResponse)
async def print_asset_tm(asset_id: UUID, system_type: str = "KII", system_class: str = "1 категория", org_name: str = "Субъект КИИ", approver_title: str = "Руководитель", u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    a = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not a: raise HTTPException(status_code=404)
    return HTMLResponse(content=render_threat_model_print_html(await build_threat_model_data(db, a, system_type, system_class, org_name, approver_title)))

@app.get("/api/v1/assets/{asset_id}/mitre")
async def get_asset_mitre_matrix(asset_id: UUID, u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    a = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404)
    return await evaluate_asset_mitre(db, a)

@app.get("/api/v1/assets/{asset_id}/compliance")
async def get_asset_compliance_endpoint(asset_id: UUID, order_code: str = "239", u: User = Depends(get_current_admin), db: AsyncSession = Depends(get_db)):
    a = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404)
    return await evaluate_asset_compliance(db, a, order_code)
