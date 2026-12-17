"""
Module 4 - Backend: what every API endpoint does, as plain Python functions.

backend/app.py (FastAPI server) and static_api.py (browser-only version on
GitHub Pages) both call these functions, so the two versions behave the same.
Errors are raised as ApiError(status, detail); each caller turns that into
its own kind of HTTP error response.
"""

import json
import random
import uuid

from ai_detection.train import REPORT_DIR
from backend import playbooks, security
from backend.database import add_audit, connect, to_dict, utc_now
from backend.pipeline import process_event
from data_collection.simulator import SCENARIOS, generate_event


class ApiError(Exception):
    def __init__(self, status, detail, headers=None):
        super().__init__(detail)
        self.status, self.detail, self.headers = status, detail, headers


def user_from_token(token):
    """The signed-in user for this session token (401 if none or expired)."""
    if not token:
        raise ApiError(401, "Not signed in", {"WWW-Authenticate": "Bearer"})
    session = security.get_session(token)
    if session is None:
        raise ApiError(401, "Session expired, please sign in again",
                       {"WWW-Authenticate": "Bearer"})
    return session


# ---- Authentication ------------------------------------------------------
def health():
    return {"status": "ok", "time": utc_now()}


def login(req, client):
    wait = security.seconds_locked(client)
    if wait:
        raise ApiError(429, f"Too many failed attempts. Try again in {wait} seconds.")

    if not security.check_credentials(req.username, req.password, client):
        with connect() as conn:
            add_audit(conn, req.username[:50], "login_failed", None,
                      f"Failed sign-in from {client}")
            if security.seconds_locked(client):
                add_audit(conn, "system", "login_locked", None,
                          f"{client} locked for {security.LOCKOUT_SECONDS // 60} minutes "
                          f"after {security.MAX_FAILURES} failed attempts (brute-force protection)")
        raise ApiError(401, "Invalid username or password")

    token = security.create_session(req.username, req.role)
    with connect() as conn:
        add_audit(conn, req.username, "login", None, f"Signed in as {req.role} from {client}")
    return {"token": token, "username": req.username, "role": req.role,
            "expires_in": security.SESSION_SECONDS}


def logout(user):
    security.end_session(user["token"])
    with connect() as conn:
        add_audit(conn, user["username"], "logout", None, "Signed out")
    return {"status": "signed out"}


def me(user):
    return {"username": user["username"], "role": user["role"]}


# ---- Events ---------------------------------------------------------------
def ingest_event(event):
    """Receive one normalized event and run it through the pipeline."""
    data = event.model_dump()
    data["event_id"] = data["event_id"] or f"EVT-{uuid.uuid4().hex[:10].upper()}"
    data["timestamp"] = data["timestamp"] or utc_now()
    with connect() as conn:
        if conn.execute("SELECT 1 FROM events WHERE event_id = ?",
                        (data["event_id"],)).fetchone():
            raise ApiError(409, f"Event {data['event_id']} already received")
    return process_event(data)


def simulate(req):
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


def list_events(limit=50, attacks_only=False):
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
        raise ApiError(404, "Incident not found")
    return incident


def list_incidents(status=None, limit=100):
    sql = "SELECT * FROM incidents"
    params = []
    if status:
        sql += " WHERE status = ?"
        params.append(status)
    sql += " ORDER BY updated_at DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        return [to_dict(r) for r in conn.execute(sql, params)]


def get_incident(incident_id):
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


def decide_response(incident_id, decision, user):
    """Approval gate: approve (SOC Admin only) or reject the recommended playbook."""
    analyst, role = user["username"], user["role"]
    with connect() as conn:
        incident = _load_incident(conn, incident_id)
        if incident["response_status"] != "PENDING":
            raise ApiError(409, f"No pending action (status: {incident['response_status']})")
        if decision.decision == "approve" and role != "SOC Admin":
            raise ApiError(403, "Only a SOC Admin can approve and execute playbooks")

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


def update_status(incident_id, update, user):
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
def stats():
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


def audit_log(limit=100):
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]


def list_playbooks():
    return playbooks.PLAYBOOKS


def model_report():
    path = REPORT_DIR / "evaluation.json"
    if not path.exists():
        raise ApiError(404, "No evaluation report. Run: python -m ai_detection.train")
    return json.loads(path.read_text())


def confusion_matrix_path():
    path = REPORT_DIR / "confusion_matrix.png"
    if not path.exists():
        raise ApiError(404, "No confusion matrix. Run: python -m ai_detection.train")
    return path


def reset(user):
    """Clear all events, incidents and audit entries (demo only, SOC Admin only)."""
    if user["role"] != "SOC Admin":
        raise ApiError(403, "Only a SOC Admin can reset the platform")
    with connect() as conn:
        for table in ("incident_events", "incidents", "events", "audit_log"):
            conn.execute(f"DELETE FROM {table}")
        add_audit(conn, user["username"], "database_reset", None,
                  "All events, incidents and audit entries cleared")
    return {"status": "reset"}
