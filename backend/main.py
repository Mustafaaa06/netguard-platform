import asyncio
import json
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    status,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.orm import Session
from sqlalchemy import func

from database import engine, SessionLocal, get_db, Base
from models import (
    User,
    Workspace,
    WorkspaceMember,
    Target,
    Scan,
    PortResult,
    SecurityAudit,
    SecurityAlert,
)
from schemas import (
    UserCreate,
    UserLogin,
    UserOut,
    RoleUpdate,
    TokenResponse,
    TargetCreate,
    ScanRequest,
)
from auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    require_roles,
)
from scanner import run_full_scan, clean_target
from seed import seed_database


# --- WebSocket Connection Manager (Real-Time Updates) ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)
        for conn in disconnected:
            self.disconnect(conn)


ws_manager = ConnectionManager()


# --- Helper to Execute & Persist a Scan ---
def execute_and_save_scan(
    db: Session,
    raw_target: str,
    user_id: Optional[int] = None,
    workspace_id: int = 1,
) -> Scan:
    scan_data = run_full_scan(raw_target)
    domain = scan_data["target"]

    target_obj = (
        db.query(Target)
        .filter(Target.domain_or_ip == domain, Target.workspace_id == workspace_id)
        .first()
    )
    if not target_obj:
        target_obj = Target(
            workspace_id=workspace_id,
            domain_or_ip=domain,
            label=domain,
            is_monitored=False,
        )
        db.add(target_obj)
        db.commit()
        db.refresh(target_obj)

    new_scan = Scan(
        target_id=target_obj.id,
        triggered_by_id=user_id,
        resolved_ip=scan_data["ip"],
        status="completed",
        security_score=scan_data["security_score"],
    )
    db.add(new_scan)
    db.commit()
    db.refresh(new_scan)

    new_scan.report_pdf_url = f"/api/v1/scans/{new_scan.id}/report"

    for p in scan_data["open_ports"]:
        db.add(
            PortResult(
                scan_id=new_scan.id,
                port_number=p["port"],
                service_name=p["service"],
                state=p["status"],
            )
        )

    db.add(
        SecurityAudit(
            scan_id=new_scan.id,
            http_status=scan_data["http"]["status_code"],
            web_server=scan_data["http"]["server"],
            headers_json=json.dumps(scan_data["http"]["headers"]),
            dns_json=json.dumps(scan_data["dns"]),
        )
    )

    for alert in scan_data["alerts"]:
        db.add(
            SecurityAlert(
                target_id=target_obj.id,
                scan_id=new_scan.id,
                severity=alert["severity"],
                message=alert["message"],
            )
        )

    db.commit()
    db.refresh(new_scan)
    return new_scan


# --- Background Job Worker (Periodic Monitoring) ---
async def background_monitoring_worker():
    while True:
        await asyncio.sleep(300)  # Runs every 5 minutes in background
        db = SessionLocal()
        try:
            monitored_targets = db.query(Target).filter(Target.is_monitored == True).all()
            for t in monitored_targets:
                try:
                    scan = await asyncio.to_thread(
                        execute_and_save_scan, db, t.domain_or_ip, None, t.workspace_id
                    )
                    await ws_manager.broadcast(
                        {
                            "event": "scheduled_scan_completed",
                            "target": t.domain_or_ip,
                            "scan_id": scan.id,
                            "security_score": scan.security_score,
                        }
                    )
                except Exception:
                    continue
        finally:
            db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    seed_database()
    monitor_task = asyncio.create_task(background_monitoring_worker())
    yield
    monitor_task.cancel()


app = FastAPI(
    title="NetGuard Security & Reconnaissance API",
    description="Level 3 Capstone Full-Stack Network Reconnaissance, RBAC & Security Auditing Platform",
    version="1.0.0",
    lifespan=lifespan,
)

from chat_router import router as chat_router
app.include_router(chat_router)

from security_middleware import SecurityAndRateLimitMiddleware
app.add_middleware(SecurityAndRateLimitMiddleware, max_requests=60, window_seconds=60)

# --- CORS Configuration ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Rate Limiting Middleware (OWASP Protection) ---
rate_limit_store: dict[str, list[float]] = defaultdict(list)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    window = 60.0
    max_requests = 120

    rate_limit_store[client_ip] = [
        ts for ts in rate_limit_store[client_ip] if now - ts < window
    ]
    if len(rate_limit_store[client_ip]) >= max_requests:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests. Please slow down."},
        )
    rate_limit_store[client_ip].append(now)
    return await call_next(request)


# --- Health Check Endpoint ---
@app.get("/api/health", tags=["System"])
def health_check(db: Session = Depends(get_db)):
    user_count = db.query(func.count(User.id)).scalar()
    return {
        "status": "healthy",
        "service": "NetGuard API",
        "database": "connected",
        "registered_users": user_count,
    }


# --- Authentication Endpoints ---
@app.post("/api/v1/auth/register", response_model=TokenResponse, status_code=201, tags=["Auth"])
def register(payload: UserCreate, db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email is already registered.")

    user = User(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    default_ws = db.query(Workspace).first()
    if default_ws:
        db.add(WorkspaceMember(user_id=user.id, workspace_id=default_ws.id, permission="viewer"))
        db.commit()

    token = create_access_token({"sub": str(user.id), "role": user.role})
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@app.post("/api/v1/auth/login", response_model=TokenResponse, tags=["Auth"])
def login(payload: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is deactivated.")

    token = create_access_token({"sub": str(user.id), "role": user.role})
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@app.get("/api/v1/auth/me", response_model=UserOut, tags=["Auth"])
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


# --- Admin RBAC User Management ---
@app.get("/api/v1/users", response_model=list[UserOut], tags=["Admin"])
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("super_admin")),
):
    return db.query(User).order_by(User.id.asc()).all()


@app.patch("/api/v1/users/{user_id}/role", response_model=UserOut, tags=["Admin"])
def update_user_role(
    user_id: int,
    payload: RoleUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("super_admin")),
):
    if payload.role not in {"super_admin", "analyst", "user"}:
        raise HTTPException(status_code=400, detail="Invalid role specified.")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.role = payload.role
    db.commit()
    db.refresh(user)
    return user


# --- Dashboard Aggregated Analytics ---
@app.get("/api/v1/dashboard/stats", tags=["Analytics"])
def get_dashboard_stats(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    total_targets = db.query(func.count(Target.id)).scalar() or 0
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    avg_score = db.query(func.avg(Scan.security_score)).scalar() or 0.0
    open_alerts = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.is_resolved == False)
        .scalar()
        or 0
    )

    port_dist = (
        db.query(PortResult.service_name, func.count(PortResult.id))
        .group_by(PortResult.service_name)
        .all()
    )
    severity_dist = (
        db.query(SecurityAlert.severity, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.severity)
        .all()
    )

    return {
        "total_targets": total_targets,
        "total_scans": total_scans,
        "average_security_score": round(float(avg_score), 1),
        "unresolved_alerts": open_alerts,
        "ports_by_service": [{"name": name, "count": count} for name, count in port_dist],
        "alerts_by_severity": [{"severity": sev, "count": count} for sev, count in severity_dist],
    }


# --- Targets Management (Analyst & Admin) ---
@app.get("/api/v1/targets", tags=["Targets"])
def list_targets(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    targets = db.query(Target).order_by(Target.created_at.desc()).all()
    return [
        {
            "id": t.id,
            "domain_or_ip": t.domain_or_ip,
            "label": t.label,
            "is_monitored": t.is_monitored,
            "scan_interval_minutes": t.scan_interval_minutes,
            "created_at": t.created_at,
        }
        for t in targets
    ]


@app.post("/api/v1/targets", status_code=201, tags=["Targets"])
def create_target(
    payload: TargetCreate,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("super_admin", "analyst")),
):
    domain = clean_target(payload.domain_or_ip)
    if not domain:
        raise HTTPException(status_code=400, detail="Invalid domain or IP.")

    ws = db.query(Workspace).first()
    ws_id = ws.id if ws else 1

    target = Target(
        workspace_id=ws_id,
        domain_or_ip=domain,
        label=payload.label or domain,
        is_monitored=payload.is_monitored,
        scan_interval_minutes=payload.scan_interval_minutes,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return {"id": target.id, "domain_or_ip": target.domain_or_ip, "is_monitored": target.is_monitored}


@app.delete("/api/v1/targets/{target_id}", tags=["Targets"])
def delete_target(
    target_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("super_admin")),
):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    db.delete(target)
    db.commit()
    return {"detail": "Target deleted successfully."}


# --- Scanning & Paginated History ---
@app.post("/api/v1/scans", status_code=201, tags=["Scans"])
async def trigger_scan(
    payload: ScanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        scan = await asyncio.to_thread(
            execute_and_save_scan,
            db,
            payload.target,
            current_user.id,
            payload.workspace_id or 1,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))

    await ws_manager.broadcast(
        {
            "event": "scan_completed",
            "scan_id": scan.id,
            "target": scan.target.domain_or_ip,
            "security_score": scan.security_score,
            "triggered_by": current_user.full_name,
        }
    )

    return format_scan_detail(scan)


@app.get("/api/v1/scans", tags=["Scans"])
def list_scans(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=50),
    search: Optional[str] = Query(None),
    min_score: Optional[float] = Query(None, ge=0, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(Scan).join(Target)
    if search:
        query = query.filter(Target.domain_or_ip.ilike(f"%{search.strip()}%"))
    if min_score is not None:
        query = query.filter(Scan.security_score >= min_score)

    total = query.count()
    scans = (
        query.order_by(Scan.created_at.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "pages": (total + limit - 1) // limit,
        "items": [
            {
                "id": s.id,
                "target": s.target.domain_or_ip,
                "resolved_ip": s.resolved_ip,
                "security_score": s.security_score,
                "status": s.status,
                "open_ports_count": len(s.ports),
                "report_url": s.report_pdf_url,
                "created_at": s.created_at,
            }
            for s in scans
        ],
    }


@app.get("/api/v1/scans/{scan_id}", tags=["Scans"])
def get_scan_detail(
    scan_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return format_scan_detail(scan)
@app.get("/api/v1/scans/{scan_id}/report", response_class=PlainTextResponse, tags=["Scans"])
def download_scan_report(
    scan_id: int,
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    headers_dict = json.loads(scan.audit.headers_json) if scan.audit else {}
    dns_dict = json.loads(scan.audit.dns_json) if scan.audit else {}
    ports_lines = "\n".join(
        [f"  - Port {p.port_number} ({p.service_name}): {p.state}" for p in scan.ports]
    ) or "  None detected"
    headers_lines = "\n".join([f"  - {k}: {v}" for k, v in headers_dict.items()])

    report = (
        f"====================================================\n"
        f"NETGUARD SECURITY & RECONNAISSANCE AUDIT REPORT\n"
        f"====================================================\n"
        f"Scan ID        : #{scan.id}\n"
        f"Target Domain  : {scan.target.domain_or_ip}\n"
        f"Resolved IP    : {scan.resolved_ip}\n"
        f"Security Score : {scan.security_score} / 100\n"
        f"Timestamp (UTC): {scan.created_at}\n"
        f"----------------------------------------------------\n"
        f"OPEN TCP PORTS:\n{ports_lines}\n"
        f"----------------------------------------------------\n"
        f"HTTP SECURITY HEADERS:\n{headers_lines}\n"
        f"----------------------------------------------------\n"
        f"DNS RECORDS:\n"
        f"  A  : {', '.join(dns_dict.get('A', [])) or 'None'}\n"
        f"  MX : {', '.join(dns_dict.get('MX', [])) or 'None'}\n"
        f"  NS : {', '.join(dns_dict.get('NS', [])) or 'None'}\n"
        f"====================================================\n"
    )
    return report


def format_scan_detail(scan: Scan) -> dict:
    headers_dict = json.loads(scan.audit.headers_json) if scan.audit else {}
    dns_dict = json.loads(scan.audit.dns_json) if scan.audit else {"A": [], "MX": [], "NS": []}
    return {
        "id": scan.id,
        "target": scan.target.domain_or_ip,
        "resolved_ip": scan.resolved_ip,
        "security_score": scan.security_score,
        "status": scan.status,
        "report_url": scan.report_pdf_url,
        "created_at": scan.created_at,
        "open_ports": [
            {"port": p.port_number, "service": p.service_name, "status": p.state}
            for p in scan.ports
        ],
        "http": {
            "status_code": scan.audit.http_status if scan.audit else "N/A",
            "server": scan.audit.web_server if scan.audit else "Unknown",
            "headers": headers_dict,
        },
        "dns": dns_dict,
    }


# --- Security Alerts ---
@app.get("/api/v1/alerts", tags=["Alerts"])
def list_alerts(
    resolved: Optional[bool] = Query(None),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(SecurityAlert).join(Target)
    if resolved is not None:
        query = query.filter(SecurityAlert.is_resolved == resolved)
    alerts = query.order_by(SecurityAlert.created_at.desc()).limit(50).all()
    return [
        {
            "id": a.id,
            "target": a.target.domain_or_ip,
            "severity": a.severity,
            "message": a.message,
            "is_resolved": a.is_resolved,
            "created_at": a.created_at,
        }
        for a in alerts
    ]


@app.patch("/api/v1/alerts/{alert_id}/resolve", tags=["Alerts"])
def resolve_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles("super_admin", "analyst")),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    alert.is_resolved = True
    db.commit()
    return {"id": alert.id, "is_resolved": True}


# --- WebSocket Endpoint ---
@app.websocket("/ws/updates")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

try:
    import os, runpy
    from database import Base, engine
    Base.metadata.create_all(bind=engine)
    runpy.run_path(os.path.join(os.path.dirname(__file__), 'seed.py'), run_name='__main__')
except Exception as _e:
    print('DB init note:', _e)
