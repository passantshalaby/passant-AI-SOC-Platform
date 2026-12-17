"""
Browser-only version of the API (used by the GitHub Pages site).

On GitHub Pages there is no server: the visitor's browser runs this Python
code with Pyodide (Python compiled to WebAssembly), and pages/static-bridge.js
sends every /api/v1/... request of the dashboard here instead of the network.

It calls exactly the same functions as the FastAPI server (backend/service.py)
with the same input validation (backend/schemas.py), so both versions behave
the same. Differences: the AI model is trained in the browser when the page
opens, the data lives only in that browser tab, and reloading starts fresh.
"""

import base64
import json
import re
from urllib.parse import parse_qs, urlsplit

from pydantic import ValidationError

from backend import service
from backend.schemas import (LoginRequest, NormalizedEvent, ResponseDecision,
                             SimulateRequest, StatusUpdate)

CLIENT = "browser"   # the address used for the login lockout


def startup():
    """Create the database, train the model (first visit) and load it."""
    from ai_detection.detector import load_bundle
    from ai_detection.train import MODEL_PATH, train
    from backend.database import init_db

    init_db()
    if not MODEL_PATH.exists():
        train()
    load_bundle()
    return "ready"


def _int(query, name, default, low, high):
    try:
        value = int(query.get(name, [default])[0])
    except ValueError:
        raise service.ApiError(422, f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise service.ApiError(422, f"{name} must be between {low} and {high}")
    return value


def _route(method, path, query, body, token):
    """Same URLs as backend/app.py."""
    if path == "/api/v1/health" and method == "GET":
        return service.health()
    if path == "/api/v1/auth/login" and method == "POST":
        return service.login(LoginRequest(**body), CLIENT)

    user = service.user_from_token(token)   # everything below needs a session
    m = re.fullmatch(r"/api/v1/incidents/([^/]+)(/response|/status)?", path)
    routes = {
        ("POST", "/api/v1/auth/logout"): lambda: service.logout(user),
        ("GET", "/api/v1/auth/me"): lambda: service.me(user),
        ("POST", "/api/v1/events"): lambda: service.ingest_event(NormalizedEvent(**body)),
        ("POST", "/api/v1/simulate"): lambda: service.simulate(SimulateRequest(**body)),
        ("GET", "/api/v1/events"): lambda: service.list_events(
            _int(query, "limit", 50, 1, 500),
            query.get("attacks_only", ["false"])[0].lower() in ("1", "true", "yes")),
        ("GET", "/api/v1/incidents"): lambda: service.list_incidents(
            query.get("status", [None])[0], _int(query, "limit", 100, 1, 500)),
        ("GET", "/api/v1/stats"): service.stats,
        ("GET", "/api/v1/audit"): lambda: service.audit_log(_int(query, "limit", 100, 1, 1000)),
        ("GET", "/api/v1/playbooks"): service.list_playbooks,
        ("GET", "/api/v1/model/report"): service.model_report,
        ("POST", "/api/v1/admin/reset"): lambda: service.reset(user),
    }
    if (method, path) in routes:
        return routes[(method, path)]()
    if m:
        incident_id, action = m.group(1), m.group(2)
        if action is None and method == "GET":
            return service.get_incident(incident_id)
        if action == "/response" and method == "POST":
            return service.decide_response(incident_id, ResponseDecision(**body), user)
        if action == "/status" and method == "PATCH":
            return service.update_status(incident_id, StatusUpdate(**body), user)
    raise service.ApiError(404, "Not Found")


def handle(method, url, body_text, auth_header):
    """Answer one request. Returns JSON: {status, type, body} (body is base64 for images)."""
    parts = urlsplit(url)
    path, query = parts.path, parse_qs(parts.query)
    path = path[path.index("/api/v1/"):].rstrip("/")
    token = None
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    try:
        if path == "/api/v1/model/confusion-matrix" and method == "GET":
            service.user_from_token(token)
            image = service.confusion_matrix_path().read_bytes()
            return json.dumps({"status": 200, "type": "image/png",
                               "body": base64.b64encode(image).decode()})
        body = json.loads(body_text) if body_text else {}
        if not isinstance(body, dict):
            raise service.ApiError(422, "Request body must be a JSON object")
        result = _route(method.upper(), path, query, body, token)
        status = 200
    except service.ApiError as err:
        status, result = err.status, {"detail": err.detail}
    except ValidationError as err:
        status, result = 422, {"detail": json.loads(err.json(include_url=False))}
    except json.JSONDecodeError:
        status, result = 400, {"detail": "Body is not valid JSON"}
    return json.dumps({"status": status, "type": "application/json",
                       "body": json.dumps(result, default=str)})
