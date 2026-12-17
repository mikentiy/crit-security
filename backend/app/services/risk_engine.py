import math
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

MODEL_DIR = Path(__file__).resolve().parents[2] / "ml_models"
MODEL_PATH = MODEL_DIR / "auth_isolation_forest.joblib"

LOGON_RISK_MAP = {
    "RDP": 0.85,
    "REMOTEINTERACTIVE": 0.85,
    "SSH": 0.80,
    "NETWORK": 0.60,
    "SERVICE": 0.45,
    "INTERACTIVE": 0.25,
}

CRITICALITY_MULTIPLIER = {
    "LOW": 0.85,
    "MEDIUM": 1.00,
    "HIGH": 1.15,
    "CRITICAL": 1.30,
}

RISKY_PORTS = {21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986}


class RiskAndMLEngine:
    def __init__(self) -> None:
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        self.model: IsolationForest | None = self._load_model()

    def _load_model(self) -> IsolationForest | None:
        if MODEL_PATH.exists():
            try:
                return joblib.load(MODEL_PATH)
            except Exception:
                return None
        return None

    def _save_model(self, model: IsolationForest) -> None:
        joblib.dump(model, MODEL_PATH)
        self.model = model

    @staticmethod
    def _extract_feature_vector(
        event_time: datetime,
        logon_type: str | None,
        status: str,
        user_host_freq: float,
        ip_rarity: float,
        fail_ratio_15m: float,
    ) -> tuple[np.ndarray, dict[str, float]]:
        hour_float = event_time.hour + event_time.minute / 60.0
        hour_sin = math.sin(2.0 * math.pi * hour_float / 24.0)
        hour_cos = math.cos(2.0 * math.pi * hour_float / 24.0)
        is_weekend = 1.0 if event_time.weekday() >= 5 else 0.0

        lt_key = (logon_type or "INTERACTIVE").upper().strip()
        logon_risk = LOGON_RISK_MAP.get(lt_key, 0.50)
        is_failed = 1.0 if status.upper() != "SUCCESS" else 0.0

        features_dict = {
            "hour_sin": round(hour_sin, 4),
            "hour_cos": round(hour_cos, 4),
            "is_weekend": is_weekend,
            "user_host_freq": round(user_host_freq, 4),
            "ip_rarity": round(ip_rarity, 4),
            "fail_ratio_15m": round(fail_ratio_15m, 4),
            "logon_type_risk": logon_risk,
            "is_failed": is_failed,
        }
        vector = np.array(list(features_dict.values()), dtype=np.float64)
        return vector, features_dict

    async def _build_context_stats(
        self, db: AsyncSession, asset_id: UUID, username: str, source_ip: str | None, event_time: datetime
    ) -> tuple[float, float, float]:
        since_15d = event_time - timedelta(days=15)
        since_15m = event_time - timedelta(minutes=15)

        q = text("""
            SELECT
                COUNT(*) FILTER (WHERE event_time >= :since_15d) AS total_15d,
                COUNT(*) FILTER (WHERE event_time >= :since_15d AND username = :username) AS user_15d,
                COUNT(*) FILTER (WHERE event_time >= :since_15d AND source_ip = :source_ip) AS ip_15d,
                COUNT(*) FILTER (WHERE event_time >= :since_15m) AS total_15m,
                COUNT(*) FILTER (WHERE event_time >= :since_15m AND status <> 'SUCCESS') AS failed_15m
            FROM public.auth_logs
            WHERE asset_id = :asset_id AND event_time <= :event_time
        """)
        res = (
            await db.execute(
                q,
                {
                    "asset_id": asset_id,
                    "username": username,
                    "source_ip": source_ip or "",
                    "event_time": event_time,
                    "since_15d": since_15d,
                    "since_15m": since_15m,
                },
            )
        ).mappings().one()

        total_15d = max(res["total_15d"] or 0, 1)
        user_host_freq = (res["user_15d"] or 0) / total_15d
        ip_rarity = 1.0 - ((res["ip_15d"] or 0) / total_15d)

        total_15m = res["total_15m"] or 0
        fail_ratio_15m = ((res["failed_15m"] or 0) / total_15m) if total_15m > 0 else 0.0

        return user_host_freq, ip_rarity, fail_ratio_15m

    async def train_isolation_forest(self, db: AsyncSession, contamination: float = 0.03) -> dict[str, Any]:
        """Фоновое переобучение модели Isolation Forest на данных за последние 15 дней."""
        q = text("""
            SELECT id, asset_id, username, source_ip, logon_type, status, event_time
            FROM public.auth_logs
            WHERE event_time >= now() - interval '15 days'
            ORDER BY event_time ASC
            LIMIT 50000
        """)
        rows = (await db.execute(q)).mappings().all()

        if len(rows) < 50:
            return {"status": "skipped", "reason": "insufficient_samples", "samples": len(rows)}

        vectors = []
        for r in rows:
            u_freq, ip_rar, f_ratio = await self._build_context_stats(
                db, r["asset_id"], r["username"], r["source_ip"], r["event_time"]
            )
            vec, _ = self._extract_feature_vector(
                r["event_time"], r["logon_type"], r["status"], u_freq, ip_rar, f_ratio
            )
            vectors.append(vec)

        X = np.vstack(vectors)
        clf = IsolationForest(
            n_estimators=200,
            max_samples="auto",
            contamination=contamination,
            random_state=42,
            n_jobs=-1,
        )
        clf.fit(X)
        self._save_model(clf)
        return {"status": "trained", "samples": len(rows), "model_path": str(MODEL_PATH)}

    async def score_auth_event(
        self,
        db: AsyncSession,
        asset_id: UUID,
        username: str,
        source_ip: str | None,
        logon_type: str | None,
        status: str,
        event_time: datetime,
    ) -> tuple[float, bool, dict[str, float]]:
        """Оценка одиночного события входа. Возвращает (ai_anomaly_score 0..1, is_anomaly, features)."""
        u_freq, ip_rar, f_ratio = await self._build_context_stats(db, asset_id, username, source_ip, event_time)
        vec, features = self._extract_feature_vector(event_time, logon_type, status, u_freq, ip_rar, f_ratio)

        if self.model is not None:
            raw_decision = float(self.model.decision_function(vec.reshape(1, -1))[0])
            # Сигмоида: decision < 0 -> score > 0.5
            score = 1.0 / (1.0 + math.exp(10.0 * raw_decision))
        else:
            # Эвристический fallback при холодном старте (< 50 событий)
            score = min(
                0.999,
                0.15
                + 0.35 * f_ratio
                + 0.20 * ip_rar
                + 0.15 * (1.0 - u_freq)
                + 0.15 * features["is_failed"],
            )

        score = round(min(max(score, 0.0), 0.999), 3)
        is_anomaly = score >= 0.75
        return score, is_anomaly, features

    async def recalculate_asset_risk(self, db: AsyncSession, asset_id: UUID) -> dict[str, Any]:
        """Пересчёт интегрального индекса опасности (0-100) для актива."""
        asset_q = text("""
            SELECT id, hostname, firewall_enabled, criticality_level
            FROM public.assets
            WHERE id = :asset_id
        """)
        asset = (await db.execute(asset_q, {"asset_id": asset_id})).mappings().first()
        if not asset:
            return {"error": "asset_not_found"}

        reasons: list[str] = []

        # 1. Субиндекс уязвимостей (БДУ ФСТЭК + CVE)
        vuln_q = text("""
            SELECT severity FROM public.asset_fstec_threats WHERE asset_id = :asset_id
            UNION ALL
            SELECT severity FROM public.asset_vulnerabilities WHERE asset_id = :asset_id
        """)
        severities = [r[0].upper() for r in (await db.execute(vuln_q, {"asset_id": asset_id})).all() if r[0]]

        sev_weights = {"CRITICAL": 85.0, "HIGH": 60.0, "MEDIUM": 30.0, "LOW": 10.0}
        if severities:
            max_vuln = max(sev_weights.get(s, 20.0) for s in severities)
            s_bdu = min(100.0, max_vuln + 5.0 * math.log1p(len(severities)))
            crit_cnt = severities.count("CRITICAL")
            high_cnt = severities.count("HIGH")
            if crit_cnt or high_cnt:
                reasons.append(f"Уязвимости БДУ/CVE: {crit_cnt} крит., {high_cnt} выс.")
        else:
            s_bdu = 0.0

        # 2. Субиндекс поведенческих аномалий (ML за последние 24 часа с затуханием)
        ml_q = text("""
            SELECT ai_anomaly_score, event_time
            FROM public.auth_logs
            WHERE asset_id = :asset_id
              AND event_time >= now() - interval '24 hours'
              AND ai_anomaly_score IS NOT NULL
        """)
        now_utc = datetime.now(timezone.utc)
        s_ml = 0.0
        for row in (await db.execute(ml_q, {"asset_id": asset_id})).mappings().all():
            age_hours = max(0.0, (now_utc - row["event_time"]).total_seconds() / 3600.0)
            decay = math.exp(-age_hours / 12.0)  # период полуспада ~8.3 часа
            s_ml = max(s_ml, float(row["ai_anomaly_score"]) * 100.0 * decay)
        if s_ml >= 70.0:
            reasons.append(f"Аномальная активность аутентификации (ML: {round(s_ml)}%)")

        # 3. Субиндекс конфигурации и сети (Posture)
        s_posture = 0.0
        if not asset["firewall_enabled"]:
            s_posture += 35.0
            reasons.append("Отключён межсетевой экран")

        net_q = text("SELECT open_ports FROM public.network_state WHERE asset_id = :asset_id")
        open_ports_raw = (await db.execute(net_q, {"asset_id": asset_id})).scalar() or []
        exposed_risky = []
        for p in open_ports_raw:
            port_num = p.get("port") if isinstance(p, dict) else p
            if isinstance(port_num, int) and port_num in RISKY_PORTS:

exposed_risky.append(port_num)
if exposed_risky:
s_posture += min(40.0, len(set(exposed_risky)) * 12.0)
reasons.append(f"Открыты потенциально опасные порты: {sorted(set(exposed_risky))}")
open_alerts_q = text("""
SELECT COUNT(*) FROM public.alerts
WHERE asset_id = :asset_id AND status = 'OPEN'
""")
open_alerts = (await db.execute(open_alerts_q, {"asset_id": asset_id})).scalar() or 0
s_posture = min(100.0, s_posture + min(25.0, open_alerts * 8.0))
# 4. Субиндекс дрейфа изменений за 72 часа
drift_q = text("""
SELECT COUNT(*) FROM public.asset_history_15d
WHERE asset_id = :asset_id
AND recorded_at >= now() - interval '72 hours'
AND event_type IN ('SOFTWARE_ADDED', 'PORT_OPENED', 'RISK_SPIKE')
""")
drift_events = (await db.execute(drift_q, {"asset_id": asset_id})).scalar() or 0
s_drift = min(100.0, drift_events * 20.0)
# Итоговая агрегация
raw_score = 0.40 * s_bdu + 0.25 * s_ml + 0.20 * s_posture + 0.15 * s_drift
crit_mult = CRITICALITY_MULTIPLIER.get((asset["criticality_level"] or "MEDIUM").upper(), 1.0)
final_score = int(round(min(100.0, raw_score * crit_mult)))
if final_score >= 90:
threat_level = "CRITICAL"
elif final_score >= 75:
threat_level = "HIGH"
elif final_score >= 50:
threat_level = "MEDIUM"
elif final_score >= 25:
threat_level = "LOW"
else:
threat_level = "SAFE"
verdict = "; ".join(reasons) if reasons else "Отклонений и критических угроз не выявлено"
breakdown = {
"s_bdu": round(s_bdu, 1),
"s_ml": round(s_ml, 1),
"s_posture": round(s_posture, 1),
"s_drift": round(s_drift, 1),
"criticality_multiplier": crit_mult,
}
upd_q = text("""
UPDATE public.assets
SET risk_score = :risk_score,
threat_level = :threat_level,
ai_verdict = :ai_verdict,
risk_breakdown = CAST(:risk_breakdown AS jsonb)
WHERE id = :asset_id
""")
import json
await db.execute(
upd_q,
{
"asset_id": asset_id,
"risk_score": final_score,
"threat_level": threat_level,
"ai_verdict": verdict,
"risk_breakdown": json.dumps(breakdown, ensure_ascii=False),
},
)
await db.commit()
return {
"asset_id": str(asset_id),
"risk_score": final_score,
"threat_level": threat_level,
"ai_verdict": verdict,
"risk_breakdown": breakdown,
}
risk_engine = RiskAndMLEngine()
