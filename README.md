# SENTINEL: AI-Driven Cybersecurity Operations Platform (prototype)

**Online demo:** <https://passantshalaby.github.io/passant-AI-SOC-Platform/>
(runs entirely in your browser; the first load takes about a minute, see
[Online version](#online-version-github-pages))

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
| 4. Backend and automated response | `backend/` | FastAPI REST API (`/api/v1`; endpoint logic in `service.py`), SQLite database, incident correlation, **4 response playbooks with human approval**, audit trail, sign-in with hashed password, sessions, roles and login lockout. |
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

---

## Online version (GitHub Pages)

GitHub Pages only serves files and cannot run a Python server. The online
version therefore runs **the same Python code inside the visitor's browser**
with [Pyodide](https://pyodide.org) (Python compiled to WebAssembly):

1. `pages/static-bridge.js` downloads Pyodide with numpy, pandas,
   scikit-learn and matplotlib, and copies the project's Python files into it.
2. The AI models are **trained in the browser** with the same training script
   (about a minute on a normal laptop).
3. The dashboard (`frontend/`, unchanged) calls `/api/v1/...` as usual. The
   bridge answers those calls with `static_api.py`, which uses the same
   endpoint logic (`backend/service.py`) and validation (`backend/schemas.py`)
   as the FastAPI server.

`pages/build.sh` assembles the site, and `.github/workflows/pages.yml`
publishes it on every push to `main`. To try the build locally:

```bash
bash pages/build.sh _site && python -m http.server -d _site 8080
```

Differences from the local server version:

* Each visitor gets a private copy. Data lives only in that browser tab, and
  reloading the page starts again from zero.
* Sign-in, roles and lockout behave the same, but everything runs on the
  visitor's computer. It is a demonstration, not real access control.
* The first load downloads about 40 MB (cached afterwards) and needs a modern
  desktop browser.

---

## Changing the sign-in account (local server)

```powershell
.venv\Scripts\python.exe -m backend.auth "a new strong password"   # prints a hash
$env:SENTINEL_USERNAME = "new_user"
$env:SENTINEL_PASSWORD_HASH = "<the printed hash>"
.venv\Scripts\python.exe run.py
```
