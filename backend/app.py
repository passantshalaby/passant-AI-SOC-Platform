"""
Module 4 - Backend: FastAPI application (versioned REST API).

Start everything with:   .venv\\Scripts\\python.exe run.py
Or only the server:      .venv\\Scripts\\python.exe -m uvicorn backend.app:app --port 8000
Interactive API docs:    http://127.0.0.1:8000/docs   (click "Authorize" after logging in)

Every endpoint except /health and /auth/login requires a session token
(see backend/auth.py). The analyst's name and role always come from the
session, never from the request body.
"""

import json
import random
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ai_detection.detector import load_bundle
from ai_detection.train import REPORT_DIR
from backend import auth, playbooks
from backend.database import add_audit, connect, init_db, to_dict, utc_now
from backend.pipeline import process_event
from data_collection.simulator import SCENARIOS, generate_event

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app):
    init_db()       # create tables if they don't exist
    load_bundle()   # load the AI model once at startup
    yield


app = FastAPI(
    title="SENTINEL - AI-Driven Cybersecurity Operations Platform",
    description="Prototype SOC backend: event ingestion, AI detection, threat analysis, "
                "incident management and approval-gated response playbooks.",
    version="0.2.0",
    lifespan=lifespan,
)

User = dict  # the session returned by auth.require_user
signed_in = Depends(auth.require_user)


# ---- Request models (input validation) ----------------------------------
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=200)
    role: Literal["SOC Admin", "Analyst"] = "Analyst"


class NormalizedEvent(BaseModel):
    """Plan section 6.1. Real log parsers (Zeek/Suricata/Wazuh) send this."""
    event_id: str | None = None
    timestamp: str | None = None
    source: str
    event_type: str
    source_ip: str
    destination_ip: str
    destination_port: int | None = None
    host: str | None = "unknown"
    user: str | None = None
    features: dict[str, float]
    simulated_label: str | None = None


class SimulateRequest(BaseModel):
    scenario: Literal["normal", "brute_force", "port_scan", "malware",
                      "privilege_escalation", "data_exfiltration", "mixed"] = "mixed"
    count: int = Field(1, ge=1, le=200)


class ResponseDecision(BaseModel):
    decision: Literal["approve", "reject"]
    comment: str | None = Field(None, max_length=300)


class StatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
    comment: str | None = Field(None, max_length=300)


# ---- Authentication ------------------------------------------------------
@app.get("/api/v1/health")
def health():
    return {"status": "ok", "time": utc_now()}


@app.post("/api/v1/auth/login")
def login(req: LoginRequest, request: Request):
    client = request.client.host if request.client else "unknown"
    wait = auth.seconds_locked(client)
    if wait:
        raise HTTPException(429, f"Too many failed attempts. Try again in {wait} seconds.")

    if not auth.check_credentials(req.username, req.password, client):
        with connect() as conn:
            add_audit(conn, req.username[:50], "login_failed", None,
                      f"Failed sign-in from {client}")
            if auth.seconds_locked(client):
                add_audit(conn, "system", "login_locked", None,
                          f"{client} locked for {auth.LOCKOUT_SECONDS // 60} minutes "
                          f"after {auth.MAX_FAILURES} failed attempts (brute-force protection)")
        raise HTTPException(401, "Invalid username or password")

    token = auth.create_session(req.username, req.role)
    with connect() as conn:
        add_audit(conn, req.username, "login", None, f"Signed in as {req.role} from {client}")
    return {"token": token, "username": req.username, "role": req.role,
            "expires_in": auth.SESSION_SECONDS}


@app.post("/api/v1/auth/logout")
def logout(user: User = signed_in):
    auth.end_session(user["token"])
    with connect() as conn:
        add_audit(conn, user["username"], "logout", None, "Signed out")
    return {"status": "signed out"}


@app.get("/api/v1/auth/me")
def me(user: User = signed_in):
    return {"username": user["username"], "role": user["role"]}


# ---- Events ---------------------------------------------------------------
@app.post("/api/v1/events")
def ingest_event(event: NormalizedEvent, user: User = signed_in):
    """Receive one normalized event and run it through the pipeline."""
    data = event.model_dump()
    data["event_id"] = data["event_id"] or f"EVT-{uuid.uuid4().hex[:10].upper()}"
    data["timestamp"] = data["timestamp"] or utc_now()
    with connect() as conn:
        if conn.execute("SELECT 1 FROM events WHERE event_id = ?",
                        (data["event_id"],)).fetchone():
            raise HTTPException(409, f"Event {data['event_id']} already received")
    return process_event(data)


@app.post("/api/v1/simulate")
def simulate(req: SimulateRequest, user: User = signed_in):
    """Generate simulated events (demo only) and process them."""
    results = []
    for _ in range(req.count):
        if req.scenario == "mixed":  # mostly normal traffic, some attacks
            scenario = random.choices(SCENARIOS, weights=[75, 5, 5, 5, 5, 5])[0]
        else:
            scenario = req.scenario
        results.append(process_event(generate_event(scenario)))
    return {
        "processed": len(results),
        "attacks_detected": sum(r["prediction"]["is_attack"] for r in results),
        "new_incidents": sorted({r["incident_id"] for r in results if r["new_incident"]}),
        "results": [{"event_id": r["event_id"],
                     "attack_type": r["prediction"]["attack_type"],
                     "confidence": r["prediction"]["confidence"],
                     "risk_level": (r["assessment"] or {}).get("risk_level", "NONE"),
                     "incident_id": r["incident_id"]} for r in results],
    }


@app.get("/api/v1/events")
def list_events(limit: int = Query(50, ge=1, le=500), attacks_only: bool = False,
                user: User = signed_in):
    sql = "SELECT * FROM events"
    if attacks_only:
        sql += " WHERE is_attack = 1"
    sql += " ORDER BY received_at DESC, rowid DESC LIMIT ?"
    with connect() as conn:
        return [to_dict(r) for r in conn.execute(sql, (limit,))]


# ---- Incidents -------------------------------------------------------------
def _load_incident(conn, incident_id):
    incident = to_dict(conn.execute("SELECT * FROM incidents WHERE incident_id = ?",
                                    (incident_id,)).fetchone())
    if incident is None:
        raise HTTPException(404, "Incident not found")
    return incident


@app.get("/api/v1/incidents")
def list_incidents(status: str | None = None, limit: int = Query(100, ge=1, le=500),
                   user: User = signed_in):
    sql = "SELECT * FROM incidents"
    params = []
    if status:
        sql += " WHERE status = ?"
        params.append(status)
    sql += " ORDER BY updated_at DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        return [to_dict(r) for r in conn.execute(sql, params)]


@app.get("/api/v1/incidents/{incident_id}")
def get_incident(incident_id: str, user: User = signed_in):
    """One incident with its events, audit history and playbook details."""
    with connect() as conn:
        incident = _load_incident(conn, incident_id)
        incident["events"] = [to_dict(r) for r in conn.execute(
            """SELECT e.* FROM events e JOIN incident_events ie ON e.event_id = ie.event_id
               WHERE ie.incident_id = ? ORDER BY e.received_at DESC LIMIT 50""",
            (incident_id,))]
        incident["audit"] = [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE incident_id = ? ORDER BY id DESC", (incident_id,))]
    incident["playbook_info"] = playbooks.PLAYBOOKS.get(incident["playbook"])
    return incident


@app.post("/api/v1/incidents/{incident_id}/response")
def decide_response(incident_id: str, decision: ResponseDecision, user: User = signed_in):
    """Approval gate: approve (SOC Admin only) or reject the recommended playbook."""
    analyst, role = user["username"], user["role"]
    with connect() as conn:
        incident = _load_incident(conn, incident_id)
        if incident["response_status"] != "PENDING":
            raise HTTPException(409, f"No pending action (status: {incident['response_status']})")
        if decision.decision == "approve" and role != "SOC Admin":
            raise HTTPException(403, "Only a SOC Admin can approve and execute playbooks")

        note = f" ({role})" + (f" - comment: {decision.comment}" if decision.comment else "")
        if decision.decision == "reject":
            conn.execute("UPDATE incidents SET response_status = 'REJECTED', owner = ?, "
                         "updated_at = ? WHERE incident_id = ?", (analyst, utc_now(), incident_id))
            add_audit(conn, analyst, "playbook_rejected", incident_id,
                      f"Rejected '{incident['playbook']}'{note}")
            return {"incident_id": incident_id, "response_status": "REJECTED"}

        add_audit(conn, analyst, "playbook_approved", incident_id,
                  f"Approved '{incident['playbook']}'{note}")
        result = playbooks.execute(incident["playbook"], incident)
        status = "EXECUTED" if result["success"] else "FAILED"
        conn.execute("UPDATE incidents SET response_status = ?, response_result = ?, "
                     "owner = ?, status = CASE WHEN status = 'OPEN' THEN 'INVESTIGATING' "
                     "ELSE status END, updated_at = ? WHERE incident_id = ?",
                     (status, json.dumps(result), analyst, utc_now(), incident_id))
        add_audit(conn, "system", f"playbook_{status.lower()}", incident_id, result["message"])
    return {"incident_id": incident_id, "response_status": status, "result": result}


@app.patch("/api/v1/incidents/{incident_id}/status")
def update_status(incident_id: str, update: StatusUpdate, user: User = signed_in):
    with connect() as conn:
        incident = _load_incident(conn, incident_id)
        conn.execute("UPDATE incidents SET status = ?, owner = ?, updated_at = ? "
                     "WHERE incident_id = ?",
                     (update.status, user["username"], utc_now(), incident_id))
        note = f" - comment: {update.comment}" if update.comment else ""
        add_audit(conn, user["username"], "status_changed", incident_id,
                  f"{incident['status']} -> {update.status}{note}")
    return {"incident_id": incident_id, "status": update.status}


# ---- Dashboard data ---------------------------------------------------------
@app.get("/api/v1/stats")
def stats(user: User = signed_in):
    """Numbers for the dashboard overview."""
    with connect() as conn:
        one = lambda sql: conn.execute(sql).fetchone()[0]
        totals = {
            "events": one("SELECT COUNT(*) FROM events"),
            "attacks": one("SELECT COUNT(*) FROM events WHERE is_attack = 1"),
            "incidents": one("SELECT COUNT(*) FROM incidents"),
            "open_incidents": one("SELECT COUNT(*) FROM incidents "
                                  "WHERE status IN ('OPEN', 'INVESTIGATING')"),
            "critical_open": one("SELECT COUNT(*) FROM incidents WHERE risk_level = 'CRITICAL' "
                                 "AND status IN ('OPEN', 'INVESTIGATING')"),
            "pending_approvals": one("SELECT COUNT(*) FROM incidents "
                                     "WHERE response_status = 'PENDING'"),
        }
        by_attack = {r[0]: r[1] for r in conn.execute(
            "SELECT attack_type, COUNT(*) FROM incidents GROUP BY attack_type ORDER BY 2 DESC")}
        by_risk = {r[0]: r[1] for r in conn.execute(
            "SELECT risk_level, COUNT(*) FROM incidents GROUP BY risk_level")}
        by_source = {r[0]: r[1] for r in conn.execute(
            "SELECT source, COUNT(*) FROM events GROUP BY source ORDER BY 2 DESC")}
        by_port = {r[0]: r[1] for r in conn.execute(
            "SELECT destination_port, COUNT(*) FROM events WHERE is_attack = 1 "
            "GROUP BY destination_port ORDER BY 2 DESC LIMIT 6")}
        # Events per minute for the last 30 active minutes (timeline chart).
        timeline = [{"minute": r[0], "events": r[1], "attacks": r[2]} for r in conn.execute(
            """SELECT substr(received_at, 1, 16) AS minute, COUNT(*), SUM(is_attack)
               FROM events GROUP BY minute ORDER BY minute DESC LIMIT 30""")][::-1]
    return {"totals": totals, "incidents_by_attack": by_attack,
            "incidents_by_risk": by_risk, "events_by_source": by_source,
            "attacks_by_port": by_port, "timeline": timeline}


@app.get("/api/v1/audit")
def audit_log(limit: int = Query(100, ge=1, le=1000), user: User = signed_in):
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


@app.get("/api/v1/playbooks")
def list_playbooks(user: User = signed_in):
    return playbooks.PLAYBOOKS


@app.get("/api/v1/model/report")
def model_report(user: User = signed_in):
    path = REPORT_DIR / "evaluation.json"
    if not path.exists():
        raise HTTPException(404, "No evaluation report. Run: python -m ai_detection.train")
    return json.loads(path.read_text())


@app.get("/api/v1/model/confusion-matrix")
def confusion_matrix_image(user: User = signed_in):
    path = REPORT_DIR / "confusion_matrix.png"
    if not path.exists():
        raise HTTPException(404, "No confusion matrix. Run: python -m ai_detection.train")
    return FileResponse(path, media_type="image/png")


@app.post("/api/v1/admin/reset")
def reset(user: User = signed_in):
    """Clear all events, incidents and audit entries (demo only, SOC Admin only)."""
    if user["role"] != "SOC Admin":
        raise HTTPException(403, "Only a SOC Admin can reset the platform")
    with connect() as conn:
        for table in ("incident_events", "incidents", "events", "audit_log"):
            conn.execute(f"DELETE FROM {table}")
        add_audit(conn, user["username"], "database_reset", None,
                  "All events, incidents and audit entries cleared")
    return {"status": "reset"}


# ---- Dashboard (module 5) ------------------------------------------------
if FRONTEND_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=FRONTEND_DIR, html=True), name="dashboard")


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/dashboard/" if FRONTEND_DIR.exists() else "/docs")
