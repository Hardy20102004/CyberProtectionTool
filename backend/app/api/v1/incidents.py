from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from typing import List, Optional
import uuid

from app.core.database import get_db
from app.core.zero_trust import require_analyst, require_soc_lead
from app.models.incident import Incident
from app.schemas.incident import IncidentCreate, IncidentResponse

router = APIRouter(prefix="/incidents", tags=["Incident Management & Investigation Workbench"])

@router.get("/", response_model=List[IncidentResponse])
async def list_incidents(
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst),
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, le=100)
):
    """
    List active security incidents with optional status filtering.
    """
    query = select(Incident).order_by(Incident.created_at.desc()).limit(limit)
    if status_filter:
        query = query.where(Incident.status == status_filter)

    result = await db.execute(query)
    return result.scalars().all()

@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident_details(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst)
):
    """
    Retrieve detailed timeline, correlated alerts, and AI Root Cause summary for a specific incident.
    """
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident

@router.post("/", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident_manual(
    incident_in: IncidentCreate,
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_soc_lead)
):
    """
    Manually create a security incident from the SOC Command Center workbench.
    """
    import random
    inc_code = f"INC-{random.randint(1000, 9999)}"

    incident = Incident(
        incident_code=inc_code,
        title=incident_in.title,
        description=incident_in.description,
        status="ACTIVE",
        severity=incident_in.severity,
        assigned_user_id=incident_in.assigned_user_id,
        associated_alert_ids=incident_in.associated_alert_ids
    )
    db.add(incident)
    await db.commit()
    await db.refresh(incident)
    return incident

@router.post("/simulate", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def simulate_ai_incident(
    db: AsyncSession = Depends(get_db),
    payload: dict = Depends(require_analyst)
):
    """
    Simulate a high-severity AI-correlated security incident for SOC investigation & root-cause analysis testing.
    """
    import random
    from datetime import datetime
    
    scenarios = [
        {
            "title": "[AI DETECTED] Multi-Stage Lateral Movement via Cobalt Strike Beacon C2",
            "severity": "Critical",
            "description": "Anomalous outbound HTTPS connections to unlisted IP 185.220.101.44 combined with powershell encoded command execution on WIN-SRV-02.",
            "technique": "T1071.001",
            "name": "Application Layer Protocol: Web",
            "tactic": "Command and Control",
            "confidence": "97.8%",
            "narrative": "AI Threat Copilot Analysis: XGBoost classifier flagged payload signatures consistent with Cobalt Strike Beacon injection. PyTorch autoencoder detected abnormal network entropy and rapid DNS TXT query burst. Recommended Action: Engage immediate SOAR isolation on host WIN-SRV-02 and block C2 destination IP."
        },
        {
            "title": "[ZERO-DAY DEVIATION] Unauthorized eBPF Privilege Escalation & Container Escape Attempt",
            "severity": "Critical",
            "description": "High-velocity sys_enter_ptrace syscall activity detected within unprivileged Kubernetes pod on LIN-APP-09 attempting kernel memory overwrite.",
            "technique": "T1611",
            "name": "Escape to Host",
            "tactic": "Privilege Escalation",
            "confidence": "95.2%",
            "narrative": "AI Threat Copilot Analysis: Isolation Forest anomaly score reached 0.94 (Composite Severity Level 5). eBPF sensor captured unauthorized ptrace attachment to init process PID 1. Neural model reconstruction loss spiked significantly above baseline, indicating zero-day exploit targeting container namespace isolation."
        },
        {
            "title": "[HIGH ANOMALY] Suspicious Scheduled Task Persistence & Binary Replacement on macOS",
            "severity": "High",
            "description": "EndpointSecurity framework (ESF) reported modification to /Library/LaunchDaemons/com.apple.periodic.plist by unauthorized python child process on MAC-DEV-11.",
            "technique": "T1543.004",
            "name": "Create or Modify System Process: Launch Daemon",
            "tactic": "Persistence",
            "confidence": "91.5%",
            "narrative": "AI Threat Copilot Analysis: Behavioral profiling flagged non-standard daemon creation accompanied by base64-encoded shell script drop. Anomaly ensemble verified zero-trust identity violation on MAC-DEV-11."
        }
    ]
    
    selected = random.choice(scenarios)
    inc_code = f"INC-{random.randint(1000, 9999)}"
    
    ai_root_cause = {
        "narrative_summary": selected["narrative"],
        "mitre_technique": selected["technique"],
        "mitre_name": selected["name"],
        "mitre_tactic": selected["tactic"],
        "ai_confidence": selected["confidence"],
        "recommended_playbook": "Host-Isolation-Zero-Day" if selected["severity"] == "Critical" else "Quarantine-SHA256"
    }

    incident = Incident(
        incident_code=inc_code,
        title=selected["title"],
        description=selected["description"],
        status="ACTIVE",
        severity=selected["severity"],
        ai_root_cause_analysis=ai_root_cause,
        associated_alert_ids=[]
    )
    db.add(incident)
    await db.commit()
    await db.refresh(incident)
    return incident
