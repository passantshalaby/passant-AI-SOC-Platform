"""
Module 4 - Backend: request models (input validation).

Pydantic only (no web framework), so the FastAPI server and the browser-only
version validate requests with exactly the same rules.
"""

from typing import Literal

from pydantic import BaseModel, Field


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
