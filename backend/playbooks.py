"""
Module 4 - Backend: automated incident response playbooks.

Safety (plan section 9): every action here is SIMULATED. It records what
would happen in a real environment but changes nothing. A playbook only
runs after an analyst approves it (see app.py), and it refuses to act on
protected internal addresses.

To make an action real later (in the lab only), replace the body of the
matching _do_* function, e.g. call the firewall's API.
"""

from datetime import datetime, timezone

PLAYBOOKS = {
    "block_source_ip": {
        "name": "Block source IP",
        "description": "Add a firewall rule that denies all traffic from the attacking IP.",
        "target_field": "source_ip",
    },
    "block_destination_ip": {
        "name": "Block destination IP",
        "description": "Add a firewall rule that denies outbound traffic to the external destination.",
        "target_field": "destination_ip",
    },
    "isolate_host": {
        "name": "Isolate host",
        "description": "Move the affected host to a quarantine network segment.",
        "target_field": "host",
    },
    "disable_account": {
        "name": "Disable user account",
        "description": "Temporarily disable the user account involved in the incident.",
        "target_field": "user",
    },
}

INTERNAL_PREFIX = "192.168."  # our lab network: never block it automatically


def _do_block_ip(ip):
    return f"[SIMULATED] Firewall rule added: DENY all traffic to/from {ip}"


def _do_isolate_host(host):
    return f"[SIMULATED] Host '{host}' moved to quarantine VLAN; only SOC access allowed"


def _do_disable_account(user):
    return f"[SIMULATED] Account '{user}' disabled; active sessions terminated"


def execute(playbook_id, incident):
    """Run (simulate) a playbook for an incident and return the result."""
    result = {
        "playbook": playbook_id,
        "simulated": True,
        "executed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    playbook = PLAYBOOKS.get(playbook_id)
    if playbook is None:
        return result | {"success": False, "message": f"Unknown playbook '{playbook_id}'"}

    target = incident.get(playbook["target_field"])
    result["target"] = target
    if not target or target == "unknown":
        return result | {"success": False, "message": "No valid target for this playbook"}

    if playbook_id in ("block_source_ip", "block_destination_ip"):
        if target.startswith(INTERNAL_PREFIX):
            return result | {"success": False,
                             "message": f"Refused: {target} is a protected internal address. "
                                        "Handle manually."}
        message = _do_block_ip(target)
    elif playbook_id == "isolate_host":
        message = _do_isolate_host(target)
    else:  # disable_account
        message = _do_disable_account(target)

    return result | {"success": True, "message": message}
