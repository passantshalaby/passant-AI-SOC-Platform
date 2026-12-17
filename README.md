---
title: SENTINEL AI SOC Platform
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
---

# SENTINEL: AI-Driven Cybersecurity Operations Platform (prototype)

A working prototype of an AI-powered Security Operations Center (SOC) that runs
the whole chain end to end:

**collect events → detect attacks with machine learning → enrich and risk-score →
correlate into incidents → approve a response playbook → audit every action → dashboard**

It covers the five attack scenarios of the project plan: brute force, port scanning,
malware activity, privilege escalation and data exfiltration.

---

## Quick start (Windows)

```powershell
# one-time setup (skip if .venv already exists)
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

# start everything (trains the models on first run, then opens the dashboard)
.venv\Scripts\python.exe run.py
```

* Dashboard: <http://127.0.0.1:8000>
* Interactive API documentation: <http://127.0.0.1:8000/docs> (sign in through
  `POST /api/v1/auth/login`, then click **Authorize** and paste the token)

**Sign-in:** username `kamp2026`; the password is shared separately by the project owner.
Choose **SOC Admin** (can approve playbooks) or **Analyst** (investigate, reject, change status).

---

## Demo walkthrough (about 5 minutes)

1. Sign in as **SOC Admin**, then click **↺ Reset** for a clean start.
2. Switch on **Live traffic**: normal events stream in, with an occasional attack.
3. Click **Brute Force** in the attack simulator. A new incident appears on the overview.
4. Click the incident to investigate:
   * **AI prediction** and confidence (Random Forest)
   * **Why it was flagged**: feature values compared with normal traffic
   * **Risk score breakdown**: the transparent formula, term by term
   * **MITRE ATT&CK** technique (T1110) and **threat-intelligence** matches
5. Click **Approve & execute**. The simulated firewall rule is applied and logged.
6. Click **Brute Force** a few more times. Events from the same attacker against
   the same zone within 15 minutes join the existing incident (correlation)
   instead of opening new ones.
7. Open **Response & Audit** to see every decision with who made it and when.
8. Open **AI Model Report** for accuracy, recall, false-positive rate and the
   confusion matrix.
9. Sign out, sign in as **Analyst** and show that approving a playbook is refused.

---

## Architecture and plan mapping

| Plan module | Folder | Prototype implementation |
|---|---|---|
| 1. Network security and data engineering | `data_collection/` | Simulator that emits **normalized events** (plan §6.1) as Zeek, Wazuh and Sysmon would. Real log parsers only need to produce the same format and `POST /api/v1/events`. |
| 2. AI and machine learning | `ai_detection/` | **Random Forest** classifier (6 classes) and **Isolation Forest** anomaly detector trained on normal traffic only, with a reproducible training script, evaluation report and confusion matrix. |
| 3. Threat intelligence, risk and explainability | `threat_intelligence/` | MITRE ATT&CK mapping, IOC lookup (sample feed), transparent risk score, feature-deviation explanations, recommended actions and investigation steps. |
| 4. Backend and automated response | `backend/` | FastAPI REST API (`/api/v1`), SQLite database, incident correlation, **4 response playbooks with human approval**, audit trail, sign-in with hashed password, sessions, roles and login lockout. |
| 5. SOC dashboard | `frontend/` | Single-page dashboard served by the backend: overview, live monitoring, incident investigation, audit trail and model report. Visual design adapted from the team's SENTINEL prototype. |

```
event ──► AI prediction ──► threat assessment ──► incident (new or correlated)
            (module 2)          (module 3)              │
                                                        ▼
            dashboard ◄── audit log ◄── playbook (only after SOC Admin approval)
```

### Correlation rule

Events with the **same source IP, same attack type and same target zone**
(internal network or internet) within **15 minutes** belong to one incident. The
incident shows its most dangerous event. The zone rule exists because, in
testing, a normal internal transfer that the AI misclassified as exfiltration
merged with a real exfiltration and changed the incident's target to the domain
controller. The playbook safety rule refused to block it. With the zone rule,
such a false positive becomes its own incident instead.

### Risk score (0-100)

```
risk = 0.40 × attack severity      (port scan 40 … data exfiltration 90)
     + 0.25 × AI confidence × 100
     + 0.20 × asset importance      (workstation 40 … domain controller 100)
     + 0.15 × threat-intel match    (100 if a known-bad indicator, else 0)

LOW < 40 ≤ MEDIUM < 60 ≤ HIGH < 80 ≤ CRITICAL
```

### MITRE ATT&CK mapping

| Scenario | Technique | Tactic |
|---|---|---|
| Brute force | T1110 Brute Force | Credential Access |
| Port scan | T1046 Network Service Discovery | Discovery |
| Malware activity | T1059 Command and Scripting Interpreter | Execution |
| Privilege escalation | T1068 Exploitation for Privilege Escalation | Privilege Escalation |
| Data exfiltration | T1041 Exfiltration Over C2 Channel | Exfiltration |

---

## Running the modules on their own

```powershell
.venv\Scripts\python.exe -m data_collection.simulator      # print one example event per scenario
.venv\Scripts\python.exe -m ai_detection.train             # retrain the models and write the report
.venv\Scripts\python.exe -m ai_detection.detector          # classify fresh simulated events
.venv\Scripts\python.exe -m threat_intelligence.analyzer   # full threat assessments
```

Training results are written to `ai_detection/reports/evaluation.json` and
`ai_detection/reports/confusion_matrix.png`.

---

## Safety (plan §9)

* All response actions are **simulated**: they record what would happen and change nothing.
* No playbook runs without **explicit approval by a SOC Admin**. Every decision is audited.
* Playbooks **refuse to block internal addresses** (`192.168.x.x`).
* All "attacker" addresses come from RFC 5737 documentation ranges, which are reserved and not real hosts.
* The server listens on `127.0.0.1` only (this computer).

---

## Known limitations and next steps

| Limitation | Next step |
|---|---|
| Models are trained on **simulated** data, so scores are optimistic | Retrain on **CICIDS2017** or **UNSW-NB15**; only `build_dataset()` changes |
| Events come from a simulator | Lab with Zeek, Suricata and Wazuh, plus parsers that post to `/api/v1/events` |
| Explanations use feature deviation from the normal baseline | Add **SHAP** values for per-prediction attributions |
| One shared demo account; sessions kept in memory | Per-user accounts stored in the database; the role taken from the account |
| SQLite database | PostgreSQL (the SQL is standard; mostly `connect()` changes) |
| Dashboard in plain JavaScript | React version, if required |
| IOC feed is a small sample file | Live feed such as AlienVault OTX |

### Putting it online (Hugging Face Spaces, free)

The `Dockerfile` and the settings block at the top of this README let the
project run as a [Hugging Face Space](https://huggingface.co/spaces). The block
is Hugging Face's configuration; GitHub shows it as a small table.

1. Create a **Space** with SDK **Docker** (blank template), hardware **CPU basic
   (free)** and visibility **Public**.
2. In the Space's **Settings → Variables and secrets**, add a **secret** named
   `SENTINEL_PASSWORD` with a **strong** password. It replaces the local demo
   password online and is never stored in the code.
3. Push this project to the Space's git repository. Hugging Face builds the
   container (installing the libraries and training the models) and starts it.
4. The app is at `https://<username>-<space-name>.hf.space`.

Free Spaces sleep when nobody visits for a while; the next visit wakes them
(about a minute). The database is temporary: events and incidents are cleared
on every restart.

### Changing the sign-in account

```powershell
.venv\Scripts\python.exe -m backend.auth "a new strong password"   # prints a hash
$env:SENTINEL_USERNAME = "new_user"
$env:SENTINEL_PASSWORD_HASH = "<the printed hash>"
.venv\Scripts\python.exe run.py
```
