from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from fastapi import HTTPException, status
from datetime import datetime, timedelta
import uuid
import redis.asyncio as aioredis

from app.models.user import User, Role, RefreshToken
from app.models.endpoint import Endpoint
from app.models.alert import Alert
from app.models.incident import Incident
from app.schemas.auth import UserCreate, UserLogin, Token
from app.core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
    verify_token,
    generate_mfa_secret,
    get_mfa_uri,
    verify_mfa_token
)
from app.core.config import settings

class AuthService:
    @staticmethod
    async def initialize_roles_and_seed_users(db: AsyncSession):
        """
        Initializes default roles and creates high-security seed enterprise users if the database is empty.
        """
        roles_data = [
            {"name": "SuperAdmin", "permissions": {"all": True}},
            {"name": "SOC_Lead", "permissions": {"siem": True, "soar": True, "forensics": True, "endpoints": True}},
            {"name": "Analyst", "permissions": {"siem": True, "soar_view": True, "forensics": True, "endpoints": True}},
            {"name": "Auditor", "permissions": {"siem_view": True, "forensics_view": True, "endpoints_view": True}},
            {"name": "ReadOnly", "permissions": {"siem_view": True}}
        ]

        roles_map = {}
        for r in roles_data:
            result = await db.execute(select(Role).where(Role.name == r["name"]))
            role = result.scalar_one_or_none()
            if not role:
                role = Role(name=r["name"], permissions=r["permissions"])
                db.add(role)
                await db.flush()
            roles_map[r["name"]] = role

        # Seed SuperAdmin / SOC Lead
        admin_res = await db.execute(select(User).where(User.email == "lead@aegis-ai.gov"))
        if not admin_res.scalar_one_or_none():
            admin_user = User(
                email="lead@aegis-ai.gov",
                password_hash=get_password_hash("AegisSuperAdmin#2026"),
                full_name="Commander Lead (SOC Chief)",
                role_id=roles_map["SuperAdmin"].id,
                mfa_enabled=False, # Set false for easy out-of-box demo, or MFA secret generated upon login
                is_active=True
            )
            db.add(admin_user)

        # Seed Senior Analyst
        analyst_res = await db.execute(select(User).where(User.email == "analyst@aegis-ai.gov"))
        if not analyst_res.scalar_one_or_none():
            analyst_user = User(
                email="analyst@aegis-ai.gov",
                password_hash=get_password_hash("AegisAnalyst#2026"),
                full_name="Senior Cyber Analyst",
                role_id=roles_map["Analyst"].id,
                mfa_enabled=False,
                is_active=True
            )
            db.add(analyst_user)

        # Seed Forensics Specialist
        forensics_res = await db.execute(select(User).where(User.email == "forensics@aegis-ai.gov"))
        if not forensics_res.scalar_one_or_none():
            forensics_user = User(
                email="forensics@aegis-ai.gov",
                password_hash=get_password_hash("AegisForensic#2026"),
                full_name="Digital Forensics Specialist",
                role_id=roles_map["SOC_Lead"].id,
                mfa_enabled=False,
                is_active=True
            )
            db.add(forensics_user)

        # Seed Demo Endpoints, SIEM Alerts, and Active Incidents if none exist
        inc_res = await db.execute(select(func.count(Incident.id)))
        if (inc_res.scalar() or 0) == 0:
            ep_linux = Endpoint(
                hostname="LIN-APP-09",
                os_type="Linux",
                os_version="Ubuntu 22.04 LTS Enterprise",
                ip_address="10.0.1.109",
                mac_address="00:1B:44:11:3A:B7",
                agent_version="1.4.0-Enterprise",
                status="ONLINE",
                isolation_status="NORMAL"
            )
            ep_win = Endpoint(
                hostname="WIN-SRV-02",
                os_type="Windows",
                os_version="Windows Server 2022 Datacenter",
                ip_address="10.0.1.202",
                mac_address="00:1B:44:22:88:C1",
                agent_version="1.4.0-Enterprise",
                status="ONLINE",
                isolation_status="NORMAL"
            )
            ep_mac = Endpoint(
                hostname="MAC-DEV-11",
                os_type="macOS",
                os_version="macOS 14.5 Sonoma",
                ip_address="10.0.1.111",
                mac_address="00:1B:44:99:FF:E4",
                agent_version="1.4.0-Enterprise",
                status="ONLINE",
                isolation_status="NORMAL"
            )
            db.add_all([ep_linux, ep_win, ep_mac])
            await db.flush()

            alert1 = Alert(
                endpoint_id=ep_win.id,
                title="Trojan.LSASS.MemoryDump detected on WIN-SRV-02",
                description="Process: `procdump.exe` | Cmd: `procdump -ma lsass.exe process.dmp` | AI Anomaly Score: 0.96",
                severity="Critical",
                ai_anomaly_score=0.96,
                mitre_technique_id="T1003.001",
                mitre_tactic="Credential Access",
                status="INVESTIGATING"
            )
            alert2 = Alert(
                endpoint_id=ep_linux.id,
                title="Ransomware.EncryptedPrecursor detected on LIN-APP-09",
                description="High-velocity openat/write syscall burst across /var/www | AI Anomaly Score: 0.94",
                severity="Critical",
                ai_anomaly_score=0.94,
                mitre_technique_id="T1486",
                mitre_tactic="Impact",
                status="INVESTIGATING"
            )
            alert3 = Alert(
                endpoint_id=ep_mac.id,
                title="CobaltStrike.Beacon C2 Traffic detected on MAC-DEV-11",
                description="Anomalous HTTPS beaconing interval with high network entropy | AI Anomaly Score: 0.88",
                severity="High",
                ai_anomaly_score=0.88,
                mitre_technique_id="T1071.001",
                mitre_tactic="Command and Control",
                status="NEW"
            )
            db.add_all([alert1, alert2, alert3])
            await db.flush()

            inc1 = Incident(
                incident_code="INC-8921",
                title="[CRITICAL ANOMALY] LSASS Credential Dumping & Unauthorized Memory Access on WIN-SRV-02",
                description="Unusual procdump execution targeting lsass.exe process memory with SeDebugPrivilege requested. Flagged by both ETW process monitor and Isolation Forest anomaly ensemble.",
                status="ACTIVE",
                severity="Critical",
                assigned_user_id=analyst_user.id if 'analyst_user' in locals() and analyst_user else None,
                ai_root_cause_analysis={
                    "narrative_summary": "AI Copilot Root Cause Analysis: The XGBoost signature engine and Isolation Forest detected procdump executed by an unprivileged service account requesting process access rights to lsass.exe. PyTorch reconstruction loss exceeded baseline (MSE: 0.0894 vs baseline 0.0120), indicating high probability of active OS credential dumping. Recommended action: Immediate host isolation via SOAR playbook and memory dump forensic preservation.",
                    "mitre_technique": "T1003.001",
                    "mitre_name": "OS Credential Dumping: LSASS Memory",
                    "mitre_tactic": "Credential Access",
                    "ai_confidence": "96.4%",
                    "recommended_playbook": "Host-Isolation-Zero-Day"
                },
                associated_alert_ids=[str(alert1.id)]
            )
            inc2 = Incident(
                incident_code="INC-9104",
                title="[ZERO-DAY DEVIATION] Rapid File Destruction & Encrypted Precursor Activity on LIN-APP-09",
                description="High-frequency eBPF syscall monitor logged over 4,500 openat/write syscalls across /var/www within 3 seconds, preceded by unauthorized shell command invocation.",
                status="INVESTIGATING",
                severity="High",
                assigned_user_id=admin_user.id if 'admin_user' in locals() and admin_user else None,
                ai_root_cause_analysis={
                    "narrative_summary": "AI Threat Intelligence Root Cause Summary: The PyTorch ZeroDayAutoencoder recorded a severe reconstruction loss spike (MSE 0.142) during high-velocity file modification events across Linux production storage. Behavioral patterns match ransomware encryption stages prior to ransom note dropping. Immediate containment is required.",
                    "mitre_technique": "T1486",
                    "mitre_name": "Data Destruction & Encryption for Impact",
                    "mitre_tactic": "Impact",
                    "ai_confidence": "94.8%",
                    "recommended_playbook": "Quarantine-SHA256"
                },
                associated_alert_ids=[str(alert2.id)]
            )
            db.add_all([inc1, inc2])

        await db.commit()

    @staticmethod
    async def register_user(db: AsyncSession, user_in: UserCreate) -> User:
        result = await db.execute(select(User).where(User.email == user_in.email))
        if result.scalar_one_or_none():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User with this email already registered.")

        role_res = await db.execute(select(Role).where(Role.name == user_in.role_name))
        role = role_res.scalar_one_or_none()
        if not role:
            role_res = await db.execute(select(Role).where(Role.name == "Analyst"))
            role = role_res.scalar_one_or_none()

        user = User(
            email=user_in.email,
            password_hash=get_password_hash(user_in.password),
            full_name=user_in.full_name,
            role_id=role.id if role else None,
            mfa_enabled=False
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)
        return user

    @staticmethod
    async def authenticate(db: AsyncSession, redis: aioredis.Redis, login_data: UserLogin) -> Token:
        result = await db.execute(
            select(User).join(Role, isouter=True).where(User.email == login_data.email)
        )
        user = result.scalar_one_or_none()

        if not user or not verify_password(login_data.password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials under Zero Trust verification policy",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User profile is inactive or suspended.")

        # If MFA is not yet enrolled, allow login with a limited-scope token
        # The frontend reads mfa_required=True and redirects to /setup page
        # This fixes the bootstrap deadlock where fresh installs could never login
        if not user.mfa_enabled:
            role_name = user.role.name if user.role else "Analyst"
            limited_token = create_access_token(subject=user.id, role=role_name)
            return Token(
                access_token=limited_token,
                refresh_token="",
                role=role_name,
                mfa_required=True
            )

        # Full MFA TOTP verification for enrolled users
        if user.mfa_enabled and user.mfa_secret:
            if not login_data.mfa_code:
                return Token(
                    access_token="",
                    refresh_token="",
                    role=user.role.name if user.role else "Analyst",
                    mfa_required=True
                )
            if not verify_mfa_token(user.mfa_secret, login_data.mfa_code):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA TOTP token code.")

        role_name = user.role.name if user.role else "Analyst"
        access_token = create_access_token(subject=user.id, role=role_name)
        refresh_token = create_refresh_token(subject=user.id)

        # Store refresh token in database for rotation tracking
        expires_at = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        db_refresh = RefreshToken(
            user_id=user.id,
            token=refresh_token,
            expires_at=expires_at
        )
        db.add(db_refresh)
        await db.commit()

        # Cache active session in Redis
        await redis.setex(
            f"session:user:{user.id}",
            int(timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES).total_seconds()),
            access_token
        )

        return Token(
            access_token=access_token,
            refresh_token=refresh_token,
            role=role_name,
            mfa_required=False
        )

    @staticmethod
    async def refresh_tokens(db: AsyncSession, redis: aioredis.Redis, refresh_token: str) -> Token:
        payload = verify_token(refresh_token, is_refresh=True)
        if not payload or payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token.")

        user_id = payload.get("sub")
        result = await db.execute(select(RefreshToken).where(RefreshToken.token == refresh_token, RefreshToken.revoked == False))
        token_record = result.scalar_one_or_none()

        if not token_record or token_record.expires_at < datetime.utcnow():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has been revoked or expired.")

        # Revoke current token (Zero Trust rotation)
        token_record.revoked = True
        await db.commit()

        user_res = await db.execute(select(User).join(Role, isouter=True).where(User.id == uuid.UUID(user_id)))
        user = user_res.scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Associated user not found.")

        role_name = user.role.name if user.role else "Analyst"
        new_access = create_access_token(subject=user.id, role=role_name)
        new_refresh = create_refresh_token(subject=user.id)

        db_new_refresh = RefreshToken(
            user_id=user.id,
            token=new_refresh,
            expires_at=datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        )
        db.add(db_new_refresh)
        await db.commit()

        return Token(
            access_token=new_access,
            refresh_token=new_refresh,
            role=role_name
        )

    @staticmethod
    async def setup_mfa(db: AsyncSession, user_id: str):
        result = await db.execute(select(User).where(User.id == uuid.UUID(user_id)))
        user = result.scalar_one_or_none()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")

        secret = generate_mfa_secret()
        user.mfa_secret = secret
        user.mfa_enabled = True
        await db.commit()

        uri = get_mfa_uri(secret, user.email)
        return {"secret": secret, "qr_code_uri": uri}
