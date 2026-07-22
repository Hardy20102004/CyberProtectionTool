from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from fastapi import HTTPException, status
from datetime import datetime
import uuid
import redis.asyncio as aioredis
from typing import List, Dict, Any, Optional

from app.models.alert import Alert
from app.models.incident import Incident
from app.models.endpoint import Endpoint
from app.ai_engines import get_ai_manager
from app.utils.mitre_mapper import MitreMapper

class SiemService:
    @staticmethod
    async def correlate_telemetry_events(
        db: AsyncSession,
        redis: aioredis.Redis,
        endpoint: Endpoint,
        high_sev_events: List[Dict[str, Any]]
    ):
        """
        Processes flagged telemetry events against both Rule Engine and AI Threat Inference.
        Creates Alerts and pushes to real-time WebSocket live feed.
        """
        ai_mgr = get_ai_manager()

        for evt in high_sev_events:
            # 1. Evaluate AI Anomaly Score
            ai_eval = ai_mgr.evaluate_telemetry(evt)
            composite_score = ai_eval["composite_score"]
            risk_level = ai_eval["risk_level"]
            is_zero_day = ai_eval["is_zero_day_anomaly"]

            # 2. Lookup MITRE ATT&CK details
            mitre_id = evt.get("mitre_technique")
            mitre_info = MitreMapper.lookup_technique(mitre_id) if mitre_id else {}

            # 3. Create Alert if AI score is high OR if it's a critical rule break
            if composite_score >= 0.65 or evt.get("severity_level", 1) >= 4 or is_zero_day:
                title = f"{mitre_info.get('name', evt.get('event_type'))} detected on {endpoint.hostname}"
                if is_zero_day:
                    title = f"[ZERO-DAY ANOMALY] High PyTorch Reconstruction Loss on {endpoint.hostname}"

                severity_label = risk_level if risk_level != "LOW" else ("Critical" if evt.get("severity_level") == 5 else "High")

                alert = Alert(
                    endpoint_id=endpoint.id,
                    title=title,
                    description=f"Process: `{evt.get('process_name') or 'N/A'}` | Cmd: `{evt.get('command_line') or 'N/A'}` | AI Anomaly Score: {composite_score}",
                    severity=severity_label,
                    ai_anomaly_score=composite_score,
                    mitre_technique_id=mitre_id or mitre_info.get("id"),
                    mitre_tactic=evt.get("mitre_tactic") or mitre_info.get("tactic"),
                    status="NEW",
                    evidence_data={
                        "ai_evaluation": ai_eval,
                        "raw_telemetry": evt,
                        "mitre_details": mitre_info
                    }
                )
                db.add(alert)
                await db.commit()
                await db.refresh(alert)

                # Push created alert to Redis PubSub for immediate WebSocket broadcast
                if redis:
                    import json
                    alert_dict = {
                        "type": "NEW_ALERT",
                        "alert": {
                            "id": str(alert.id),
                            "created_at": alert.created_at.isoformat(),
                            "endpoint_id": str(alert.endpoint_id),
                            "hostname": endpoint.hostname,
                            "title": alert.title,
                            "severity": alert.severity,
                            "ai_anomaly_score": alert.ai_anomaly_score,
                            "mitre_technique_id": alert.mitre_technique_id,
                            "status": alert.status
                        }
                    }
                    await redis.publish("siem:websocket_feed", json.dumps(alert_dict))

                # Auto-escalate to Incident if score >= 0.92 (Critical Zero-Day / Ransomware)
                if composite_score >= 0.92 or alert.mitre_technique_id in ["T1486", "T1003"]:
                    await SiemService.escalate_alert_to_incident(db, redis, str(alert.id), auto=True)

    @staticmethod
    async def escalate_alert_to_incident(
        db: AsyncSession,
        redis: aioredis.Redis,
        alert_id: str,
        auto: bool = False
    ) -> Incident:
        """
        Escalates an Alert into an active Security Incident with AI Copilot root cause analysis.
        """
        result = await db.execute(select(Alert).where(Alert.id == uuid.UUID(alert_id)))
        alert = result.scalar_one_or_none()
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found.")

        alert.status = "INVESTIGATING"

        # Generate unique, collision-safe incident code with date prefix for readability
        # Bug fix: random.randint(1000, 9999) has only 9000 values and no uniqueness check
        import uuid as uuid_lib
        date_prefix = datetime.utcnow().strftime("%m%d")
        unique_suffix = str(uuid_lib.uuid4())[:6].upper()
        inc_code = f"INC-{date_prefix}-{unique_suffix}"   # e.g. INC-0722-A3F9C1

        ai_mgr = get_ai_manager()
        ai_root_cause = ai_mgr.copilot.generate_incident_summary(
            incident_code=inc_code,
            title=alert.title,
            alerts=[{"mitre_technique_id": alert.mitre_technique_id}],
            ai_scores={"composite_score": alert.ai_anomaly_score, "risk_level": alert.severity}
        )

        incident = Incident(
            incident_code=inc_code,
            title=f"{'Auto-Escalated: ' if auto else ''}{alert.title}",
            description=alert.description,
            status="ACTIVE",
            severity=alert.severity,
            ai_root_cause_analysis=ai_root_cause,
            associated_alert_ids=[str(alert.id)]
        )
        db.add(incident)
        await db.commit()
        await db.refresh(incident)

        # Broadcast incident creation to WebSocket feed
        if redis:
            import json
            await redis.publish("siem:websocket_feed", json.dumps({
                "type": "NEW_INCIDENT",
                "incident": {
                    "id": str(incident.id),
                    "incident_code": incident.incident_code,
                    "title": incident.title,
                    "severity": incident.severity,
                    "status": incident.status,
                    "created_at": incident.created_at.isoformat()
                }
            }))

        return incident

    @staticmethod
    async def get_dashboard_stats(db: AsyncSession) -> Dict[str, Any]:
        """
        Aggregates dashboard KPIs: Active Threats, Endpoints Health, Top MITRE TTPs, and AI Anomaly Index.
        """
        from sqlalchemy import func

        active_inc_res = await db.execute(select(func.count(Incident.id)).where(Incident.status == "ACTIVE"))
        active_incidents = active_inc_res.scalar() or 0

        total_ep_res = await db.execute(select(func.count(Endpoint.id)))
        total_ep = total_ep_res.scalar() or 0

        online_ep_res = await db.execute(select(func.count(Endpoint.id)).where(Endpoint.status == "ONLINE"))
        online_ep = online_ep_res.scalar() or 0

        isolated_ep_res = await db.execute(select(func.count(Endpoint.id)).where(Endpoint.isolation_status == "ISOLATED"))
        isolated_ep = isolated_ep_res.scalar() or 0

        crit_alerts_res = await db.execute(select(func.count(Alert.id)).where(Alert.status == "NEW", Alert.severity.in_(["High", "Critical"])))
        critical_alerts = crit_alerts_res.scalar() or 0

        # Average AI anomaly score across recent alerts
        avg_score_res = await db.execute(select(func.avg(Alert.ai_anomaly_score)))
        avg_score = round(float(avg_score_res.scalar() or 0.15), 2)

        # Calculate real MTTR from resolved incidents
        # Bug fix: was hardcoded to 14 minutes regardless of actual incident resolution time
        try:
            mttr_res = await db.execute(
                select(
                    func.avg(
                        func.cast(
                            (func.extract('epoch', Incident.updated_at) -
                             func.extract('epoch', Incident.created_at)) / 60,
                            db.bind.dialect.type_descriptor(type(0.0))
                            if hasattr(db, 'bind') and db.bind else None
                        )
                    )
                ).where(
                    Incident.status == "RESOLVED",
                    Incident.updated_at.isnot(None)
                )
            )
            mttr_raw = mttr_res.scalar()
            mttr_minutes = round(float(mttr_raw), 1) if mttr_raw else None
        except Exception:
            # Fallback if dialect-specific cast fails (e.g. SQLite)
            mttr_minutes = None

        return {
            "active_threats": critical_alerts + active_incidents,
            "active_incidents": active_incidents,
            "mttr_average_minutes": mttr_minutes,
            "mttr_display": f"{mttr_minutes} min avg" if mttr_minutes else "No resolved incidents yet",
            "endpoints_total": total_ep,
            "endpoints_online": online_ep,
            "endpoints_isolated": isolated_ep,
            "ai_anomaly_index": avg_score,
            "system_status": "HIGH ALERT" if (critical_alerts > 0 or isolated_ep > 0) else "NORMAL"
        }
