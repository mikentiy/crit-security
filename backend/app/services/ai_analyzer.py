import math
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import (
    Alert,
    Asset,
    AssetFstecThreat,
    AssetHistory15d,
    AssetVulnerability,
    AuthLog,
    NetworkState,
)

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


class AIAnalyzerService:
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
    def _extract_features(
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
        is_failed = 1.0 if (status or "").upper() != "SUCCESS" else 0.0

        features = {
            "hour_sin": round(hour_sin, 4),
            "hour_cos": round(hour_cos, 4),
            "is_weekend": is_weekend,
            "user_host_freq": round(user_host_freq, 4),
            "ip_rarity": round(ip_rarity, 4),
            "fail_ratio_15m": round(fail_ratio_15m, 4),
            "logon_type_risk": logon_risk,
            "is_failed": is_failed,
        }
        return np.array(list(features.values()), dtype=np.float64), features

    async def train_model(self, db: AsyncSession, contamination: float = 0.03) -> dict[str, Any]:
        stmt = (
            select(AuthLog)
            .where(AuthLog.event_time >= datetime.now(timezone.utc) - timedelta(days=15))
            .order_by(AuthLog.event_time.asc())
            .limit(50000)
        )
        logs = (await db.execute(stmt)).scalars().all()
        if len(logs) < 50:
            return {"status": "skipped", "reason": "insufficient_samples", "samples": len(logs)}

        asset_totals: dict[Any, int] = {}
        user_counts: dict[tuple[Any, str], int] = {}
        ip_counts: dict[tuple[Any, str], int] = {}

        for lg in logs:
            asset_totals[lg.asset_id] = asset_totals.get(lg.asset_id, 0) + 1
            user_counts[(lg.asset_id, lg.username)] = user_counts.get((lg.asset_id, lg.username), 0) + 1
            if lg.source_ip:
                ip_counts[(lg.asset_id, lg.source_ip)] = ip_counts.get((lg.asset_id, lg.source_ip), 0) + 1

        vectors = []
        for idx, lg in enumerate(logs):
            tot = max(asset_totals.get(lg.asset_id, 1), 1)
            u_freq = user_counts.get((lg.asset_id, lg.username), 0) / tot
            ip_rar = 1.0 - (ip_counts.get((lg.asset_id, lg.source_ip or ""), 0) / tot)

            win_total, win_fail = 0, 0
            for j in range(idx, -1, -1):
                prev = logs[j]
                if prev.asset_id != lg.asset_id:
                    continue
                if (lg.event_time - prev.event_time).total_seconds() > 900:
                    break
                win_total += 1
                if (prev.status or "").upper() != "SUCCESS":
                    win_fail += 1
            f_ratio = (12.0 * 0.0) if win_total == 0 else (win_fail / win_total)

            vec, _ = self._extract_features(lg.event_time, lg.logon_type, lg.status, u_freq, ip_rar, f_ratio)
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
        return {"status": "trained", "samples": len(logs)}

    async def analyze_auth_logs(self, db: AsyncSession, asset: Asset, raw_logs: Sequence[Any]) -> None:
        if not raw_logs:
            return

        now = datetime.now(timezone.utc)
        since_15d = now - timedelta(days=15)

        hist_logs = (
            await db.execute(
                select(AuthLog.username, AuthLog.source_ip, AuthLog.status, AuthLog.event_time).where(
                    AuthLog.asset_id == asset.id, AuthLog.event_time >= since_15d
                )
            )
        ).all()

        total_15d = max(len(hist_logs) + len(raw_logs), 1)
        user_map: dict[str, int] = {}
        ip_map: dict[str, int] = {}
        recent_events: list[tuple[datetime, str]] = []

        for uname, sip, st, etime in hist_logs:
            user_map[uname] = user_map.get(uname, 0) + 1
            if sip:
                ip_map[sip] = ip_map.get(sip, 0) + 1
            if (now - etime).total_seconds() <= 900:
                recent_events.append((etime, st))

        for item in raw_logs:
            ev_time = getattr(item, "event_time", None) or now
            if ev_time.tzinfo is None:
                ev_time = ev_time.replace(tzinfo=timezone.utc)

            uname = getattr(item, "username", "unknown")
            sip = getattr(item, "source_ip", None)
            ltype = getattr(item, "logon_type", "INTERACTIVE")
            status = getattr(item, "status", "SUCCESS")

            user_map[uname] = user_map.get(uname, 0) + 1
            if sip:
                ip_map[sip] = ip_map.get(sip, 0) + 1
            recent_events.append((ev_time, status))

            u_freq = user_map[uname] / total_15d
            ip_rar = 1.0 - (ip_map.get(sip or "", 0) / total_15d)

            win_tot = sum(1 for t, _ in recent_events if abs((ev_time - t).total_seconds()) <= 900)
            win_fail = sum(
                1 for t, s in recent_events if abs((ev_time - t).total_seconds()) <= 900 and (s or "").upper() != "SUCCESS"
            )
            f_ratio = (win_fail / win_tot) if win_tot > 0 else 0.0

            vec, features = self._extract_features(ev_time, ltype, status, u_freq, ip_rar, f_ratio)

            if self.model is not None:
                raw_dec = float(self.model.decision_function(vec.reshape(1, -1))[0])
                score = 1.0 / (1.0 + math.exp(10.0 * raw_dec))
            else:
                score = min(
                    0.999,
                    0.15 + 0.35 * f_ratio + 0.20 * ip_rar + 0.15 * (1.0 - u_freq) + 0.15 * features["is_failed"],
                )

            score = round(min(max(score, 0.0), 0.999), 3)
            is_anom = score >= 0.78

            log_kwargs: dict[str, Any] = {
                "asset_id": asset.id,
                "username": uname[:250],
                "source_ip": (sip or "")[:95] if sip else None,
                "logon_type": (ltype or "")[:45] if ltype else None,
                "status": (status or "UNKNOWN")[:19],
                "ai_anomaly_score": score,
                "event_time": ev_time,
            }
            if hasattr(AuthLog, "ml_features"):
                log_kwargs["ml_features"] = features
            if hasattr(AuthLog, "is_anomaly"):
                log_kwargs["is_anomaly"] = is_anom

            db.add(AuthLog(**log_kwargs))

            if is_anom:
                db.add(
                    Alert(
                        asset_id=asset.id,
                        source="AI_ANALYTICS",
                        rule_code="ML_AUTH_ANOMALY",
                        severity="HIGH" if score >= 0.88 else "MEDIUM",
                        title=f"Аномальный вход пользователя {uname} (ML-индекс: {score:.2f})",
                        description=f"Обнаружено поведенческое отклонение при входе с IP {sip or 'local'} ({ltype}).",
                        details={"score": score, "features": features, "source_ip": sip},
                        status="OPEN",
                    )
                )

    async def evaluate_asset_threat_level(self, db: AsyncSession, asset: Asset) -> None:
        reasons: list[str] = []
        prev_score = asset.risk_score or 0

        fstec_sevs = (
            await db.execute(select(AssetFstecThreat.severity).where(AssetFstecThreat.asset_id == asset.id))
        ).scalars().all()
        cve_sevs = (
            await db.execute(select(AssetVulnerability.severity).where(AssetVulnerability.asset_id == asset.id))
        ).scalars().all()

        all_sevs = [s.upper() for s in (*fstec_sevs, *cve_sevs) if s]
        sev_weights = {"CRITICAL": 85.0, "HIGH": 60.0, "MEDIUM": 30.0, "LOW": 10.0}
        if all_sevs:
            max_v = max(sev_weights.get(s, 20.0) for s in all_sevs)
            s_bdu = min(100.0, max_v + 5.0 * math.log1p(len(all_sevs)))
            c_cnt = all_sevs.count("CRITICAL")
            h_cnt = all_sevs.count("HIGH")
            if c_cnt or h_cnt:
                reasons.append(f"Уязвимости БДУ/CVE: {c_cnt} крит., {h_cnt} выс.")
        else:
            s_bdu = 0.0

        now = datetime.now(timezone.utc)
        recent_scores = (
            await db.execute(
                select(AuthLog.ai_anomaly_score, AuthLog.event_time).where(
                    AuthLog.asset_id == asset.id,
                    AuthLog.event_time >= now - timedelta(hours=24),
                    AuthLog.ai_anomaly_score.is_not(None),
                )
            )
        ).all()

        s_ml = 0.0
        for sc, etime in recent_scores:
            age_h = max(0.0, (now - etime).total_seconds() / 3600.0)
            decay = math.exp(-age_h / 12.0)
            s_ml = max(s_ml, float(sc) * 100.0 * decay)
        if s_ml >= 70.0:
            reasons.append(f"Поведенческая аномалия входов (ML: {round(s_ml)}%)")

        s_posture = 0.0
        if not asset.firewall_enabled:
            s_posture += 35.0
            reasons.append("Отключён межсетевой экран")

        net = (await db.execute(select(NetworkState).where(NetworkState.asset_id == asset.id))).scalar_one_or_none()
        risky_open: list[int] = []
        if net and net.open_ports:
            for p in net.open_ports:
                p_num = p.get("port") if isinstance(p, dict) else p
                if isinstance(p_num, int) and p_num in RISKY_PORTS:
                    risky_open.append(p_num)
        if risky_open:
            uniq_ports = sorted(set(risky_open))
            s_posture += min(40.0, len(uniq_ports) * 12.0)
            reasons.append(f"Открыты критичные порты: {uniq_ports}")

        open_alerts_cnt = (
            await db.execute(select(func.count(Alert.id)).where(Alert.asset_id == asset.id, Alert.status == "OPEN"))
        ).scalar() or 0
        s_posture = min(100.0, s_posture + min(25.0, open_alerts_cnt * 8.0))

        drift_cnt = (
            await db.execute(
                select(func.count(AssetHistory15d.id)) .where(
                    AssetHistory15d.asset_id == asset.id,
                    AssetHistory15d.recorded_at >= now - timedelta(hours=72),
                    AssetHistory15d.event_type.in_(["SOFTWARE_ADDED", "PORT_OPENED", "RISK_SPIKE"]),
                )
            )
        ).scalar() or 0
        s_drift = min(100.0, drift_cnt * 20.0)

        raw_score = 0.40 * s_bdu + 0.25 * s_ml + 0.20 * s_posture + 0.15 * s_drift

        crit_lvl = (getattr(asset, "criticality_level", None) or "MEDIUM").upper()
        mult = CRITICALITY_MULTIPLIER.get(crit_lvl, 1.0)
        final_score = int(round(min(100.0, raw_score * mult)))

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

        asset.risk_score = final_score
        asset.threat_level = threat_level
        asset.ai_verdict = "; ".join(reasons) if reasons else "Отклонений не выявлено"

        if hasattr(asset, "risk_breakdown"):
            asset.risk_breakdown = {
                "s_bdu": round(s_bdu, 1),
                "s_ml": round(s_ml, 1),
                "s_posture": round(s_posture, 1),
                "s_drift": round(s_drift, 1),
                "criticality_multiplier": mult,
            }

        if final_score - prev_score >= 20:
            db.add(
                AssetHistory15d(
                    asset_id=asset.id,
                    event_type="RISK_SPIKE",
                    threat_level=threat_level,
                    risk_score=final_score,
                    summary=f"Резкий рост индекса опасности: {prev_score} -> {final_score} ({asset.ai_verdict})",
                )
            )


ai_analyzer = AIAnalyzerService()
