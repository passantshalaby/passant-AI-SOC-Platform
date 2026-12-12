"""
Module 4 - Backend: the event-processing pipeline.

For every incoming event:
    save event -> AI prediction (module 2) -> if attack: threat assessment
    (module 3) -> create a new incident OR add it to an existing one
    (correlation) -> recommend a playbook (waits for approval) -> audit log
"""

import json
import uuid
from datetime import datetime, timedelta, timezone

from ai_detection.detector import predict
from backend.database import add_audit, connect, utc_now
from backend.playbooks import INTERNAL_PREFIX
from threat_intelligence.analyzer import assess

# Same source + same attack type + same target zone within this window
# = the same incident (see _attach_to_incident).
CORRELATION_WINDOW = timedelta(minutes=15)


def process_event(event):
    """Run one normalized event through the whole pipeline."""
    # The model and analysis run OUTSIDE the database lock (they are slower).
    prediction = predict(event)
    assessment = assess(event, prediction) if prediction["is_attack"] else None

    with connect() as conn:
        incident_id, new_incident = None, False
        if assessment:
            incident_id, new_incident = _attach_to_incident(conn, event, prediction, assessment)

        conn.execute(
            """INSERT INTO events (event_id, timestamp, received_at, source, event_type,
                   source_ip, destination_ip, destination_port, host, user, features,
                   simulated_label, attack_type, attack_class, is_attack, confidence,
                   model, anomaly_score, incident_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event["event_id"], event.get("timestamp"), utc_now(), event.get("source"),
             event.get("event_type"), event.get("source_ip"), event.get("destination_ip"),
             event.get("destination_port"), event.get("host"), event.get("user"),
             json.dumps(event.get("features", {})), event.get("simulated_label"),
             prediction["attack_type"], prediction["attack_class"],
             int(prediction["is_attack"]), prediction["confidence"], prediction["model"],
             prediction["anomaly_score"], incident_id))

    return {
        "event_id": event["event_id"],
        "prediction": prediction,
        "assessment": assessment,
        "incident_id": incident_id,
        "new_incident": new_incident,
    }


def _attach_to_incident(conn, event, prediction, assessment):
    """Correlation: reuse a recent open incident, or open a new one.

    Returns (incident_id, is_new).
    """
    now = utc_now()
    cutoff = (datetime.now(timezone.utc) - CORRELATION_WINDOW).isoformat(timespec="seconds")

    # Same source + same attack type + same target ZONE (internal network vs.
    # internet) within the window = same incident. The zone rule stops a
    # misclassified internal event from joining (and re-targeting) a real
    # attack on an external address, e.g. a false "exfiltration" to our own
    # domain controller merging with a real exfiltration to the internet.
    target_internal = int(str(event.get("destination_ip", "")).startswith(INTERNAL_PREFIX))
    existing = conn.execute(
        """SELECT incident_id, risk_score FROM incidents
           WHERE source_ip = ? AND attack_class = ?
             AND (destination_ip LIKE ?) = ?
             AND status NOT IN ('RESOLVED', 'FALSE_POSITIVE')
             AND updated_at >= ?
           ORDER BY updated_at DESC LIMIT 1""",
        (event.get("source_ip"), prediction["attack_class"], INTERNAL_PREFIX + "%",
         target_internal, cutoff)).fetchone()

    if existing:
        incident_id = existing["incident_id"]
        conn.execute("UPDATE incidents SET event_count = event_count + 1, updated_at = ? "
                     "WHERE incident_id = ?", (now, incident_id))
        # The incident always describes its MOST DANGEROUS event: when a new
        # event has a higher risk, take its risk, assessment AND its target,
        # so the target IP and the asset shown always belong together.
        if assessment["risk_score"] > existing["risk_score"]:
            conn.execute(
                "UPDATE incidents SET risk_score = ?, risk_level = ?, assessment = ?, "
                "destination_ip = ?, host = ?, user = ? WHERE incident_id = ?",
                (assessment["risk_score"], assessment["risk_level"],
                 json.dumps(assessment), event.get("destination_ip"),
                 event.get("host"), event.get("user"), incident_id))
        conn.execute("INSERT OR IGNORE INTO incident_events VALUES (?, ?)",
                     (incident_id, event["event_id"]))
        return incident_id, False

    incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
    playbook = assessment["recommended_playbook"]
    # Known attack -> a playbook waits for approval. Unknown anomaly -> analyst reviews.
    response_status = "PENDING" if playbook else "MANUAL_REVIEW"

    conn.execute(
        """INSERT INTO incidents (incident_id, created_at, updated_at, attack_type,
               attack_class, source_ip, destination_ip, host, user, risk_score,
               risk_level, mitre_technique, assessment, status, response_status,
               playbook, event_count)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)""",
        (incident_id, now, now, prediction["attack_type"], prediction["attack_class"],
         event.get("source_ip"), event.get("destination_ip"), event.get("host"),
         event.get("user"), assessment["risk_score"], assessment["risk_level"],
         assessment.get("mitre_technique"), json.dumps(assessment), "OPEN",
         response_status, playbook))
    conn.execute("INSERT INTO incident_events VALUES (?, ?)", (incident_id, event["event_id"]))

    add_audit(conn, "system", "incident_created", incident_id,
              f"{prediction['attack_type']} from {event.get('source_ip')} - risk "
              f"{assessment['risk_score']} ({assessment['risk_level']}); "
              + (f"playbook '{playbook}' awaiting approval" if playbook
                 else "manual review required"))
    return incident_id, True
