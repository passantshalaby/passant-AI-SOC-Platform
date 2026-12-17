"""
Module 4 - Backend: FastAPI application (versioned REST API).

Start everything with:   .venv\\Scripts\\python.exe run.py
Or only the server:      .venv\\Scripts\\python.exe -m uvicorn backend.app:app --port 8000
Interactive API docs:    http://127.0.0.1:8000/docs   (click "Authorize" after logging in)

Every endpoint except /health and /auth/login requires a session token
(see backend/security.py). The analyst's name and role always come from the
session, never from the request body.

What each endpoint does is in backend/service.py; this file only maps URLs
to those functions (the browser-only version in static_api.py does the same).
"""

from contextlib import asynccontextmanager
from functools import wraps
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from ai_detection.detector import load_bundle
from backend import auth, service
from backend.database import init_db
from backend.schemas import (LoginRequest, NormalizedEvent, ResponseDecision,
                             SimulateRequest, StatusUpdate)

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


def api(func):
    """Turn service.ApiError into FastAPI's HTTPException."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except service.ApiError as err:
            raise HTTPException(err.status, err.detail, headers=err.headers) from None
    return wrapper


# ---- Authentication ------------------------------------------------------
@app.get("/api/v1/health")
def health():
    return service.health()


@app.post("/api/v1/auth/login")
@api
def login(req: LoginRequest, request: Request):
    return service.login(req, request.client.host if request.client else "unknown")


@app.post("/api/v1/auth/logout")
def logout(user: User = signed_in):
    return service.logout(user)


@app.get("/api/v1/auth/me")
def me(user: User = signed_in):
    return service.me(user)


# ---- Events ---------------------------------------------------------------
@app.post("/api/v1/events")
@api
def ingest_event(event: NormalizedEvent, user: User = signed_in):
    """Receive one normalized event and run it through the pipeline."""
    return service.ingest_event(event)


@app.post("/api/v1/simulate")
def simulate(req: SimulateRequest, user: User = signed_in):
    """Generate simulated events (demo only) and process them."""
    return service.simulate(req)


@app.get("/api/v1/events")
def list_events(limit: int = Query(50, ge=1, le=500), attacks_only: bool = False,
                user: User = signed_in):
    return service.list_events(limit, attacks_only)


# ---- Incidents -------------------------------------------------------------
@app.get("/api/v1/incidents")
def list_incidents(status: str | None = None, limit: int = Query(100, ge=1, le=500),
                   user: User = signed_in):
    return service.list_incidents(status, limit)


@app.get("/api/v1/incidents/{incident_id}")
@api
def get_incident(incident_id: str, user: User = signed_in):
    """One incident with its events, audit history and playbook details."""
    return service.get_incident(incident_id)


@app.post("/api/v1/incidents/{incident_id}/response")
@api
def decide_response(incident_id: str, decision: ResponseDecision, user: User = signed_in):
    """Approval gate: approve (SOC Admin only) or reject the recommended playbook."""
    return service.decide_response(incident_id, decision, user)


@app.patch("/api/v1/incidents/{incident_id}/status")
@api
def update_status(incident_id: str, update: StatusUpdate, user: User = signed_in):
    return service.update_status(incident_id, update, user)


# ---- Dashboard data ---------------------------------------------------------
@app.get("/api/v1/stats")
def stats(user: User = signed_in):
    """Numbers for the dashboard overview."""
    return service.stats()


@app.get("/api/v1/audit")
def audit_log(limit: int = Query(100, ge=1, le=1000), user: User = signed_in):
    return service.audit_log(limit)


@app.get("/api/v1/playbooks")
def list_playbooks(user: User = signed_in):
    return service.list_playbooks()


@app.get("/api/v1/model/report")
@api
def model_report(user: User = signed_in):
    return service.model_report()


@app.get("/api/v1/model/confusion-matrix")
@api
def confusion_matrix_image(user: User = signed_in):
    return FileResponse(service.confusion_matrix_path(), media_type="image/png")


@app.post("/api/v1/admin/reset")
@api
def reset(user: User = signed_in):
    """Clear all events, incidents and audit entries (demo only, SOC Admin only)."""
    return service.reset(user)


# ---- Dashboard (module 5) ------------------------------------------------
if FRONTEND_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=FRONTEND_DIR, html=True), name="dashboard")


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/dashboard/" if FRONTEND_DIR.exists() else "/docs")
