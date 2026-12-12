"""
Module 1 - Data collection (prototype).

In the full project, events come from Zeek, Suricata and Wazuh in a lab.
For the prototype, this simulator produces the SAME normalized event format
(plan section 6.1) so every other module can be built and demonstrated now.
Later, real log parsers only need to output this same format.

All IP addresses used for "attackers" come from RFC 5737 documentation ranges
(203.0.113.0/24, 198.51.100.0/24), which are reserved for examples and safe.
"""

import random
import uuid
from datetime import datetime, timezone

SCENARIOS = [
    "normal",
    "brute_force",
    "port_scan",
    "malware",
    "privilege_escalation",
    "data_exfiltration",
]

# The numeric features every event carries. The ML model is trained on these.
FEATURES = [
    "failed_logins",        # failed authentication attempts in the time window
    "distinct_ports",       # number of different destination ports contacted
    "connection_count",     # connections in the time window
    "bytes_out_mb",         # outbound data volume (MB)
    "duration_s",           # session / flow duration (seconds)
    "privilege_change",     # 1 if account privileges changed
    "suspicious_process",   # 1 if endpoint agent saw a suspicious process
    "off_hours",            # 1 if activity happened outside working hours
    "distinct_dest_hosts",  # number of different destination hosts
]

# Which (simulated) sensor reports each scenario, and the event type it uses.
SOURCE_FOR = {
    "brute_force": ("Wazuh", "authentication_failure"),
    "port_scan": ("Zeek", "network_connection"),
    "malware": ("Sysmon", "process_alert"),
    "privilege_escalation": ("Wazuh", "privilege_change"),
    "data_exfiltration": ("Zeek", "network_flow"),
}
NORMAL_SOURCES = [
    ("Zeek", "network_connection"),
    ("Wazuh", "authentication_success"),
    ("Zeek", "network_flow"),
    ("Sysmon", "process_start"),
]

INTERNAL_HOSTS = {
    "192.168.1.10": "dc01",     # domain controller
    "192.168.1.20": "web01",    # web server
    "192.168.1.30": "db01",     # database server
    "192.168.1.101": "ws-101",  # workstations
    "192.168.1.102": "ws-102",
    "192.168.1.103": "ws-103",
}
SERVERS = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
WORKSTATIONS = ["192.168.1.101", "192.168.1.102", "192.168.1.103"]
USERS = ["alice", "bob", "carol", "dave", "admin", "svc_backup"]
EXTERNAL_ATTACKERS = [
    "203.0.113.45", "203.0.113.77", "203.0.113.200",
    "198.51.100.23", "198.51.100.150",
]
EXTERNAL_DESTINATIONS = ["198.51.100.99", "203.0.113.9"]
PORT_FOR = {"brute_force": 22, "malware": 443,
            "privilege_escalation": 445, "data_exfiltration": 443}


def _chance(rng, p):
    """Return 1 with probability p, otherwise 0."""
    return 1 if rng.random() < p else 0


def generate_features(scenario, rng=random):
    """Return a feature dict typical for the given scenario.

    Ranges deliberately overlap a little (e.g. normal users sometimes
    mistype passwords) so the ML task is not trivially easy.
    """
    if scenario == "normal":
        return {
            "failed_logins": rng.choices([0, 1, 2, 3, 4, 6], [70, 15, 7, 4, 3, 1])[0],
            "distinct_ports": rng.randint(1, 6),
            "connection_count": rng.randint(1, 60),
            "bytes_out_mb": round(rng.lognormvariate(0, 1.2), 2),
            "duration_s": round(rng.uniform(1, 900), 1),
            "privilege_change": _chance(rng, 0.03),
            "suspicious_process": _chance(rng, 0.02),
            "off_hours": _chance(rng, 0.15),
            "distinct_dest_hosts": rng.randint(1, 5),
        }
    if scenario == "brute_force":
        return {
            "failed_logins": rng.randint(5, 80),
            "distinct_ports": rng.randint(1, 2),
            "connection_count": rng.randint(15, 300),
            "bytes_out_mb": round(rng.uniform(0.01, 0.8), 2),
            "duration_s": round(rng.uniform(10, 900), 1),
            "privilege_change": 0,
            "suspicious_process": 0,
            "off_hours": _chance(rng, 0.5),
            "distinct_dest_hosts": rng.randint(1, 3),
        }
    if scenario == "port_scan":
        return {
            "failed_logins": rng.randint(0, 1),
            "distinct_ports": rng.randint(15, 1000),
            "connection_count": rng.randint(40, 2500),
            "bytes_out_mb": round(rng.uniform(0.01, 1.5), 2),
            "duration_s": round(rng.uniform(1, 300), 1),
            "privilege_change": 0,
            "suspicious_process": 0,
            "off_hours": _chance(rng, 0.4),
            "distinct_dest_hosts": rng.randint(1, 60),
        }
    if scenario == "malware":
        return {
            "failed_logins": rng.randint(0, 2),
            "distinct_ports": rng.randint(1, 8),
            "connection_count": rng.randint(5, 120),
            "bytes_out_mb": round(rng.uniform(0.1, 25), 2),
            "duration_s": round(rng.uniform(5, 1800), 1),
            "privilege_change": _chance(rng, 0.2),
            "suspicious_process": _chance(rng, 0.9),
            "off_hours": _chance(rng, 0.4),
            "distinct_dest_hosts": rng.randint(2, 15),
        }
    if scenario == "privilege_escalation":
        return {
            "failed_logins": rng.randint(0, 5),
            "distinct_ports": rng.randint(1, 4),
            "connection_count": rng.randint(1, 40),
            "bytes_out_mb": round(rng.uniform(0.01, 3), 2),
            "duration_s": round(rng.uniform(1, 600), 1),
            "privilege_change": _chance(rng, 0.95),
            "suspicious_process": _chance(rng, 0.35),
            "off_hours": _chance(rng, 0.6),
            "distinct_dest_hosts": rng.randint(1, 3),
        }
    if scenario == "data_exfiltration":
        return {
            "failed_logins": rng.randint(0, 1),
            "distinct_ports": rng.randint(1, 3),
            "connection_count": rng.randint(1, 40),
            "bytes_out_mb": round(rng.uniform(40, 2500), 2),
            "duration_s": round(rng.uniform(60, 3600), 1),
            "privilege_change": 0,
            "suspicious_process": _chance(rng, 0.15),
            "off_hours": _chance(rng, 0.65),
            "distinct_dest_hosts": rng.randint(1, 3),
        }
    raise ValueError(f"unknown scenario: {scenario}")


def generate_event(scenario, rng=random):
    """Build one normalized event (plan section 6.1 format)."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario: {scenario}")

    if scenario == "normal":
        source, event_type = rng.choice(NORMAL_SOURCES)
        src_ip = rng.choice(WORKSTATIONS)          # employee's computer
        dst_ip = rng.choice(SERVERS)               # talking to a company server
        dst_port = rng.choice([80, 443, 445, 53, 22])
    elif scenario == "brute_force":
        source, event_type = SOURCE_FOR[scenario]
        src_ip = rng.choice(EXTERNAL_ATTACKERS)    # attack comes from outside
        dst_ip = rng.choice(SERVERS)
        dst_port = PORT_FOR[scenario]
    elif scenario == "port_scan":
        source, event_type = SOURCE_FOR[scenario]
        src_ip = rng.choice(EXTERNAL_ATTACKERS)
        dst_ip = rng.choice(SERVERS)
        dst_port = rng.randint(1, 1024)            # scanner hits many ports
    elif scenario == "data_exfiltration":
        source, event_type = SOURCE_FOR[scenario]
        src_ip = rng.choice(list(INTERNAL_HOSTS))  # data leaves from inside
        dst_ip = rng.choice(EXTERNAL_DESTINATIONS)
        dst_port = PORT_FOR[scenario]
    else:  # malware, privilege_escalation: happen on an internal machine
        source, event_type = SOURCE_FOR[scenario]
        src_ip = rng.choice(list(INTERNAL_HOSTS))
        dst_ip = rng.choice([ip for ip in SERVERS + EXTERNAL_DESTINATIONS
                             if ip != src_ip])  # never "talk to itself"
        dst_port = PORT_FOR[scenario]

    return {
        "event_id": f"EVT-{uuid.uuid4().hex[:10].upper()}",
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "event_type": event_type,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "destination_port": dst_port,
        "host": INTERNAL_HOSTS.get(src_ip) or INTERNAL_HOSTS.get(dst_ip, "unknown"),
        "user": rng.choice(USERS),
        "features": generate_features(scenario, rng),
        # Ground truth is only known because the event is simulated.
        # It is used to GRADE the model and is NEVER given to the model.
        "simulated_label": scenario,
    }


if __name__ == "__main__":
    # Running this file directly prints one example event per scenario.
    import json
    for s in SCENARIOS:
        print(f"===== {s} =====")
        print(json.dumps(generate_event(s), indent=2))
