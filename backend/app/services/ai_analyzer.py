import numpy as np
from sklearn.ensemble import IsolationForest
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, delete
from datetime import timedelta, datetime, timezone
from app.models.models import Asset, AuthLog, Alert, AssetVulnerability, AssetFstecThreat, AssetHistory15d
from app.schemas.schemas import AuthLogItem

class BehaviorAIAnalyzer:
    def __init__(self):
        rng = np.random.RandomState(42)
        X = np.hstack([rng.randint(8, 20, (500, 1)), rng.choice([0, 1], (500, 1), p=[0.9, 0.1]), np.zeros((500, 1)), rng.choice([0, 1], (500, 1), p=[0.7, 0.3]), rng.choice([0, 1], (500, 1), p=[0.95, 0.05])])
        self.model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42).fit(X)

    async def analyze_auth_logs(self, db: AsyncSession, asset: Asset, logs: list[AuthLogItem]):
        for log in logs:
            res = await db.execute(select(func.count(AuthLog.id)).where(AuthLog.asset_id == asset.id, AuthLog.status == "FAILED", AuthLog.event_time >= log.event_time - timedelta(hours=1), AuthLog.event_time <= log.event_time))
            fails = res.scalar() or 0
            feat = np.array([[log.event_time.hour, 1 if log.event_time.weekday() >= 5 else 0, 1 if log.status.upper() == "FAILED" else 0, 1 if log.logon_type.lower() in ("network", "rdp", "ssh", "remote") else 0, fails]])
            score = round(max(-1.0, min(1.0, float(self.model.decision_function(feat)[0]) * 2)), 3)
            db.add(AuthLog(asset_id=asset.id, username=log.username, source_ip=log.source_ip, logon_type=log.logon_type, status=log.status.upper(), ai_anomaly_score=score, event_time=log.event_time))
            if score < -0.15:
                sev = "CRITICAL" if (score < -0.35 or fails >= 5) else "HIGH"
                db.add(Alert(asset_id=asset.id, source="AI_ANALYTICS", rule_code="AI_AUTH_ANOMALY", severity=sev, title=f"ИИ-сигнал: аномалия входа ({log.username})", description=f"Индекс аномальности: {score}. Неудачных попыток за час: {fails}.", details={"username": log.username, "ai_score": score}, status="OPEN"))

    async def evaluate_asset_threat_level(self, db: AsyncSession, asset: Asset):
        old_lvl, old_sc = asset.threat_level or "SAFE", asset.risk_score or 0
        alerts = (await db.execute(select(Alert).where(Alert.asset_id == asset.id, Alert.status == "OPEN"))).scalars().all()
        vulns = (await db.execute(select(AssetVulnerability).where(AssetVulnerability.asset_id == asset.id))).scalars().all()
        fstec = (await db.execute(select(AssetFstecThreat).where(AssetFstecThreat.asset_id == asset.id))).scalars().all()

        score, factors, pol, ai_a, crit_v = 0, [], False, False, False
        for al in alerts:
            score += 35 if al.severity == "CRITICAL" else (20 if al.severity == "HIGH" else 10)
            if al.source == "POLICY_ENGINE": pol = True
            if al.source == "AI_ANALYTICS": ai_a = True

        fc = [f for f in fstec if f.severity == "CRITICAL"]
        fh = [f for f in fstec if f.severity == "HIGH"]
        if fc: crit_v = True; score += min(45, len(fc) * 22); factors.append(f"критические угрозы БДУ ФСТЭК ({len(fc)} шт.)")
        if fh: score += min(25, len(fh) * 12); factors.append(f"высокие угрозы БДУ ФСТЭК ({len(fh)} шт.)")

        cv = [v for v in vulns if v.severity == "CRITICAL"]
        if cv: crit_v = True; score += min(30, len(cv) * 15); factors.append(f"критические CVE ({len(cv)} шт.)")

        if pol and crit_v: score += 20; factors.append("КОРРЕЛЯЦИЯ: слабый периметр + угрозы БДУ/CVE")
        if ai_a and (pol or crit_v): score += 25; factors.append("КОРРЕЛЯЦИЯ: аномалия входа на уязвимом узле (эскалация в SOC)")
        if pol: factors.append("нарушение политик безопасности")
        if ai_a: factors.append("аномалии входа пользователей")

        score = min(100, score)
        lvl = "CRITICAL" if score >= 80 else ("HIGH" if score >= 50 else ("ELEVATED" if score >= 20 else "SAFE"))
        asset.risk_score, asset.threat_level = score, lvl
        asset.ai_verdict = f"[{lvl} | Риск {score}/100] Факторы: " + "; ".join(factors) + "." if factors else "Штатный режим. Угроз БДУ ФСТЭК и аномалий не выявлено."

        if lvl != old_lvl or abs(score - old_sc) >= 10:
            db.add(AssetHistory15d(asset_id=asset.id, event_type="RISK_CHANGED", threat_level=lvl, risk_score=score, summary=f"Уровень опасности: {old_lvl} ({old_sc}) → {lvl} ({score}). {asset.ai_verdict}"))
        await db.execute(delete(AssetHistory15d).where(AssetHistory15d.asset_id == asset.id, AssetHistory15d.recorded_at < datetime.now(timezone.utc) - timedelta(days=15)))

ai_analyzer = BehaviorAIAnalyzer()
