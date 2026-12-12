"""
Module 3 - Threat intelligence, risk assessment and explanation.

Takes a normalized event + the AI prediction and produces an enriched threat
assessment (plan section 6.3 format):
  1. MITRE ATT&CK mapping
  2. IOC lookup in a threat-intelligence feed
  3. Transparent risk score (0-100) and level
  4. Explanation: which feature values made this event suspicious
  5. Recommended action, response playbook and investigation steps

This is an analysis layer on top of the model, not a second classifier.
"""

import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from ai_detection.detector import load_bundle

HERE = Path(__file__).resolve().parent
IOC_FEED_PATH = HERE / "sample_ioc_feed.json"

# ---- 1. MITRE ATT&CK mapping --------------------------------------------
MITRE = {
    "brute_force": {"technique_id": "T1110", "technique": "Brute Force",
                    "tactic": "Credential Access"},
    "port_scan": {"technique_id": "T1046", "technique": "Network Service Discovery",
                  "tactic": "Discovery"},
    "malware": {"technique_id": "T1059", "technique": "Command and Scripting Interpreter",
                "tactic": "Execution"},
    "privilege_escalation": {"technique_id": "T1068",
                             "technique": "Exploitation for Privilege Escalation",
                             "tactic": "Privilege Escalation"},
    "data_exfiltration": {"technique_id": "T1041", "technique": "Exfiltration Over C2 Channel",
                          "tactic": "Exfiltration"},
}
for _m in MITRE.values():
    _m["url"] = f"https://attack.mitre.org/techniques/{_m['technique_id']}/"

# ---- 3. Risk scoring inputs ---------------------------------------------
# How damaging each attack type is if real (0-100).
SEVERITY = {"brute_force": 60, "port_scan": 40, "malware": 80,
            "privilege_escalation": 85, "data_exfiltration": 90, "anomaly": 50}

# How important each asset is to the organization (0-100).
ASSETS = {
    "192.168.1.10": ("dc01 - Domain controller", 100),
    "192.168.1.30": ("db01 - Database server", 90),
    "192.168.1.20": ("web01 - Web server", 70),
}
DEFAULT_ASSET = ("Workstation / other", 40)

# The weights must add up to 1.0, so the score stays between 0 and 100.
WEIGHTS = {"severity": 0.40, "confidence": 0.25, "asset": 0.20, "ioc": 0.15}

# ---- 5. Response guidance -----------------------------------------------
PLAYBOOK = {
    "brute_force": "block_source_ip",
    "port_scan": "block_source_ip",
    "malware": "isolate_host",
    "privilege_escalation": "disable_account",
    "data_exfiltration": "block_destination_ip",
    "anomaly": None,  # unknown behaviour: an analyst investigates first
}
RECOMMENDED_ACTION = {
    "brute_force": "Block the source IP and check the targeted account for successful logins.",
    "port_scan": "Block the scanning IP and review which services were exposed.",
    "malware": "Isolate the host from the network and collect the suspicious process for analysis.",
    "privilege_escalation": "Disable the affected account and review recent administrative changes.",
    "data_exfiltration": "Block the external destination and identify what data was transferred.",
    "anomaly": "Investigate manually: behaviour does not match normal traffic or any known attack.",
}
INVESTIGATION_STEPS = {
    "brute_force": ["Count failed vs. successful logins from the source IP",
                    "Check whether the targeted account was compromised",
                    "Confirm the IP against threat-intelligence sources"],
    "port_scan": ["List the ports and hosts that were probed",
                  "Check whether any probed service answered",
                  "Look for follow-up connections from the same IP"],
    "malware": ["Identify the suspicious process and its parent",
                "Check the file hash against threat intelligence",
                "Look for the same behaviour on other hosts"],
    "privilege_escalation": ["Find who granted the new privileges and when",
                             "Check whether the change was an approved request",
                             "Review actions performed with the new privileges"],
    "data_exfiltration": ["Identify the files or databases accessed before the transfer",
                          "Check the destination's reputation and ownership",
                          "Estimate the volume and sensitivity of the data"],
    "anomaly": ["Compare the event with the host's normal behaviour",
                "Check related events from the same IP, user or host",
                "Decide whether this is a new attack pattern or a benign change"],
}

FEATURE_LABELS = {
    "failed_logins": "Failed login attempts",
    "distinct_ports": "Distinct destination ports",
    "connection_count": "Number of connections",
    "bytes_out_mb": "Outbound data (MB)",
    "duration_s": "Session duration (s)",
    "privilege_change": "Privilege change",
    "suspicious_process": "Suspicious process",
    "off_hours": "Activity outside working hours",
    "distinct_dest_hosts": "Distinct destination hosts",
}
BINARY_FEATURES = {"privilege_change", "suspicious_process", "off_hours"}


# ---- 2. IOC lookup -------------------------------------------------------
@lru_cache(maxsize=1)
def load_ioc_feed():
    feed = json.loads(IOC_FEED_PATH.read_text())
    by_value = {ind["value"]: ind for ind in feed["indicators"]}
    return feed["feed_name"], by_value


def lookup_iocs(event):
    """Check the event's IPs against the feed. Records source + lookup time."""
    feed_name, indicators = load_ioc_feed()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    matches = []
    for field in ("source_ip", "destination_ip"):
        ip = event.get(field)
        if ip in indicators:
            ind = indicators[ip]
            matches.append({"field": field, "indicator": ip, "threat": ind["threat"],
                            "confidence": ind["confidence"], "source": feed_name,
                            "lookup_time": now})
    return matches


def asset_for(event):
    """Return the most important internal asset involved in the event."""
    candidates = [ASSETS.get(event.get(f), DEFAULT_ASSET)
                  for f in ("source_ip", "destination_ip")]
    name, criticality = max(candidates, key=lambda a: a[1])
    return {"name": name, "criticality": criticality}


# ---- 4. Explanation ------------------------------------------------------
def explain(event, prediction, ioc_matches, top_n=3):
    """Explain the alert by comparing feature values with normal behaviour.

    For each feature: how many standard deviations above the normal average
    is it (z-score)? Multiply by how important the feature is to the model
    and keep the strongest reasons. A lightweight, explainable alternative
    to SHAP (SHAP can be added later as an improvement).
    """
    bundle = load_bundle()
    mean = bundle["normal_baseline"]["mean"]
    std = bundle["normal_baseline"]["std"]
    importance = bundle["feature_importance"]

    scored = []
    for name, value in event["features"].items():
        if name not in mean:
            continue
        z = (value - mean[name]) / max(std[name], 0.1)  # avoid dividing by ~0
        if z < 2:  # only explain values clearly HIGHER than normal
            continue
        scored.append((z * importance.get(name, 0), name, value))
    scored.sort(reverse=True)

    reasons = []
    for _, name, value in scored[:top_n]:
        label = FEATURE_LABELS.get(name, name)
        if name in BINARY_FEATURES:
            reasons.append(f"{label} detected (seen in only {mean[name]:.0%} of normal events)")
        else:
            times = value / mean[name] if mean[name] else float("inf")
            reasons.append(f"{label} = {value:g} (normal average {mean[name]:g}, "
                           f"about {times:.0f}x higher)")

    for m in ioc_matches:
        reasons.append(f"{m['indicator']} is a known indicator: {m['threat']}")
    if prediction["model"] == "Isolation Forest":
        reasons.append("Behaviour differs from normal traffic but matches no known attack")
    if not reasons:
        reasons.append("Flagged on the overall combination of features, not one single value")
    return reasons


# ---- 3. Risk score -------------------------------------------------------
def risk_level(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def assess(event, prediction):
    """Build the enriched threat assessment for one event."""
    attack_class = prediction["attack_class"]
    if not prediction["is_attack"]:
        return {"event_id": event.get("event_id"), "risk_level": "NONE",
                "risk_score": 0, "explanation": ["Classified as normal traffic"]}

    ioc_matches = lookup_iocs(event)
    asset = asset_for(event)

    components = {
        "severity": SEVERITY[attack_class],
        "confidence": round(prediction["confidence"] * 100, 1),
        "asset": asset["criticality"],
        "ioc": 100 if ioc_matches else 0,
    }
    score = round(sum(WEIGHTS[k] * v for k, v in components.items()))

    return {
        "event_id": event.get("event_id"),
        "attack_type": prediction["attack_type"],
        "risk_level": risk_level(score),
        "risk_score": score,
        "risk_breakdown": {k: {"value": v, "weight": WEIGHTS[k]} for k, v in components.items()},
        "mitre_technique": MITRE.get(attack_class, {}).get("technique_id"),
        "mitre": MITRE.get(attack_class),
        "explanation": explain(event, prediction, ioc_matches),
        "ioc_matches": ioc_matches,
        "asset": asset,
        "recommended_action": RECOMMENDED_ACTION[attack_class],
        "recommended_playbook": PLAYBOOK[attack_class],
        "investigation_steps": INVESTIGATION_STEPS[attack_class],
    }


if __name__ == "__main__":
    # Demo: one event per attack scenario -> AI prediction -> assessment.
    from ai_detection.detector import predict
    from data_collection.simulator import SCENARIOS, generate_event

    for scenario in SCENARIOS[1:]:
        event = generate_event(scenario)
        prediction = predict(event)
        a = assess(event, prediction)
        print(f"\n=== {prediction['attack_type']}  ({event['source_ip']} -> "
              f"{event['destination_ip']}) ===")
        print(f"Risk: {a['risk_score']}/100  {a['risk_level']}   "
              f"MITRE: {a.get('mitre_technique')}   Asset: {a.get('asset', {}).get('name')}")
        for reason in a["explanation"]:
            print(f"  - {reason}")
        print(f"  Action: {a.get('recommended_action')}")
