import json
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select, func, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db, AsyncSessionLocal
from app.models.models import Asset, AssetFstecThreat
from app.services.npa_analyzer import analyze_npa_text_ml, ensure_baseline_npa

router = APIRouter(prefix="/api/v1/npa", tags=["Regulatory Compliance (НПА РФ)"])

class NpaAnalyzeRequest(BaseModel):
    act_number: str
    title: str
    doc_text: str
    effective_date: str = "Новый / Проект"
    save_to_registry: bool = True

@router.get("/list")
async def list_npa(db: AsyncSession = Depends(get_db)):
    await ensure_baseline_npa(db)
    rows = (await db.execute(text("SELECT * FROM public.regulatory_acts ORDER BY created_at DESC"))).mappings().all()
    return [dict(r) for r in rows]

@router.post("/analyze")
async def analyze_npa_impact(body: NpaAnalyzeRequest, db: AsyncSession = Depends(get_db)):
    await ensure_baseline_npa(db)
    assets = (await db.execute(select(Asset))).scalars().all()
    assets_info = []
    for a in assets:
        fc = (await db.execute(select(func.count(AssetFstecThreat.id)).where(AssetFstecThreat.asset_id == a.id))).scalar() or 0
        assets_info.append({
            "id": a.id,
            "hostname": a.hostname,
            "os_version": a.os_version,
            "firewall_enabled": a.firewall_enabled,
            "system_type": getattr(a, "asset_role", None) or "KII",
            "fstec_count": fc,
        })

    result = analyze_npa_text_ml(f"{body.act_number} {body.title} {body.doc_text}", assets_info)

    if body.save_to_registry:
        await db.execute(
            text("""
                INSERT INTO public.regulatory_acts (act_number, title, target_systems, summary, required_actions, impact_level, effective_date)
                VALUES (:act_number, :title, CAST(:target_systems AS jsonb), :summary, :required_actions, :impact_level, :effective_date)
            """),
            {
                "act_number": body.act_number[:115],
                "title": body.title[:490],
                "target_systems": json.dumps(result["detected_domains"], ensure_ascii=False),
                "summary": body.doc_text[:1000],
                "required_actions": " ".join(result["recommended_actions"]),
                "impact_level": "CRITICAL" if result["affected_count"] > 0 else "MEDIUM",
                "effective_date": body.effective_date[:45],
            },
        )
        await db.commit()

    return result
