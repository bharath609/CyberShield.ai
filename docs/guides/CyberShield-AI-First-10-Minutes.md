# CyberShield AI — Your First 10 Minutes

A short, practical guide for new users of **CyberShield AI v1.1.0**.

CyberShield AI is a local, defensive security-operations console. It turns raw
login, access, process, and AI-agent events into deterministic findings and
correlated incidents you can review, explain, and act on. Everything runs on
your own machine; no cloud account or paid API is required.

---

## 1. What this application does

- **Detects** suspicious behaviour with transparent, deterministic rules
  (brute force, credential stuffing, risky sign-in patterns, MFA fatigue,
  impossible travel, bulk sensitive reads, privilege changes, prompt injection,
  and risky AI-agent tool calls).
- **Correlates** related findings into incidents with severity, risk score,
  timeline, and evidence.
- **Explains** incidents in plain language. Deterministic explanations work
  offline; optional AI wording is off by default and never takes actions.
- **Helps you respond** with approval-gated playbooks. With the default
  dry-run setting, containment steps are simulated and make no external calls.
- **Teaches** with the Scenario Lab: four synthetic intrusions replayed through
  the real rule engine so you can see what is detected and what is missed.

> CyberShield AI is one layer of a security practice, not a replacement for
> patching, MFA, backups, least privilege, and human judgment.

---

## 2. Download and run it

### Option A — Windows desktop app (recommended)

1. Open the releases page:
   **https://github.com/bharath609/CyberShield.ai/releases/latest**
2. Download **`CyberShieldAI-windows-x64.zip`**.
3. Extract the zip to a folder you can write to, for example
   `C:\Users\<you>\CyberShieldAI`.
4. Double-click **`CyberShieldAI.exe`**.
5. Your browser or the built-in desktop window opens the console at
   `http://127.0.0.1:8000`. Demo data loads automatically on first run.

Notes:

- The build is **unsigned**, so Windows SmartScreen may warn you. Choose
  **More info → Run anyway** if you trust the source.
- Windows 11 and current Windows 10 with Edge include WebView2. On older
  Windows 10 machines, install the free Microsoft Evergreen WebView2 Runtime.
- Your data stays beside the executable: `cybershield.db` (SQLite), `logs/`,
  and an optional `.env` file. Nothing is uploaded to a cloud service.

### Option B — Run from source (developers, macOS/Linux)

Requirements: Python 3.11+ and Node.js 20+.

```powershell
git clone https://github.com/bharath609/CyberShield.ai.git
cd CyberShield.ai
.\start.ps1
```

On other platforms, follow the Quick start in `README.md` (install
`backend/requirements.txt`, run `uvicorn app.main:app --port 8000` from
`backend/`, run `npm install` and `npm run dev` from `frontend/`). Open
`http://127.0.0.1:5173`.

### Option C — Share with a team (Docker, hosted mode)

The repository includes a Docker setup that serves the built console and API
from one container with sign-in required. Copy `.env.example`, set a long
random `AUTH_SECRET`, and run `docker compose up -d --build` on a machine with
Docker Engine 24+. Put a TLS reverse proxy in front for public access. See
`deploy/README.md` for the full checklist.

---

## 3. Your first 10 minutes

### Minute 0–2 — Open the Dashboard

- The **Getting started** checklist walks you through four steps: bring in
  telemetry, triage an incident, set up alerting, and connect a live source.
- Press **Load demo data** if it is not already loaded. The dashboard fills with
  events, incidents, severity distribution, and top risks.
- If any response actions are waiting for approval, a banner appears at the top
  with a **Review approvals** button (administrators only).

### Minute 2–4 — Triage an incident

1. Open **Incidents** in the sidebar.
2. Try searching by account, IP, incident ID, or rule ID, and filter by severity
   or status. Use **Next / Previous** to page through large result sets.
3. Click an incident title to open it.
4. Review the **deterministic explanation**, evidence events, timeline, and any
   notes.
5. Use the triage control at the top: **Start triage** (New → Reviewing) and
   **Resolve incident** (Reviewing → Resolved). Add a note to record what you
   found.
6. Optional: press **Export JSON** to download a shareable incident report.

### Minute 4–6 — Watch the Scenario Lab

- Open **Scenario Lab**. Pick a synthetic intrusion such as *Account Takeover*
  and press **Play replay**.
- Watch events replay one by one through the real rule engine. Detections and
  correlated incidents appear as evidence lands.
- Read the **Coverage scorecard**: detected stages, mean time to detect, and
  deliberate blind spots. This is the fastest way to understand how the rules
  think.
- You can commit a scenario to the main console to inspect it under Incidents,
  then reset it cleanly from the Scenario Lab.

### Minute 6–8 — Bring in your own logs

1. Open **Events** in the sidebar.
2. Drag and drop a file onto the upload box, or choose a file. You can also
   press **Download CSV template** for a ready-to-edit example.
3. Accepted formats:
   - **CSV** (with a header row; common SIEM column aliases work)
   - **JSON** — a single object or an array of objects
   - **JSONL / NDJSON** — one JSON object per line (`.jsonl`, `.ndjson`)
   - Files with other extensions (for example `.log` or `.txt`) are detected
     automatically when they contain JSON.
4. Detection runs immediately. Open **Incidents** to review new findings.
5. Invalid rows are rejected individually with a row number and a clear reason;
   valid rows in the same file are still accepted.

**Column cheat sheet** (canonical names — common aliases in brackets):

| Field | Required | Notes / aliases |
| --- | --- | --- |
| `event_id` | No | Auto-generated if missing. `id`, `EventID`, numeric IDs accepted |
| `timestamp` | Yes | ISO-8601 (`2026-11-17T04:30:00Z`, offsets allowed) or Unix epoch seconds/ms/µs |
| `event_type` | Yes | `login_failed`, `login_success`, `mfa_denied`, `mfa_approved`, `file_access`, `privilege_change`, `process_start`, `ai_prompt`, `ai_tool_call`, `other` — aliases such as `action`, `event`, `activity` work |
| `username` | Yes | `user`, `account`, `actor`, `userPrincipalName` |
| `source_ip` | Yes | IPv4 or IPv6; `src_ip`, `ip`, `client_ip` |
| `hostname` | Yes | `host`, `device`, `workstation` |
| `resource` | No | `target`, `object`, `resourceName` |
| `status` | No | `result`, `outcome` |
| `metadata` | No | JSON object of scalar values; nested objects are flattened (`geo.country`). Never upload passwords or tokens — sensitive keys are rejected |

Minimal CSV example:

```csv
event_id,timestamp,event_type,username,source_ip,hostname
my-001,2026-01-15T09:00:00Z,login_failed,alice,198.51.100.10,workstation-1
my-002,2026-01-15T09:01:00Z,login_success,alice,198.51.100.10,workstation-1
```

### Minute 8–9 — Respond and alert

- On an incident, press **Run playbooks** to evaluate enabled playbooks. Safe
  reporting steps may run immediately; containment steps (isolate host, disable
  account, block IP, revoke sessions) are queued as **pending approval**.
- Administrators review the queue under **Administration → Playbooks &
  response**. A sidebar badge and dashboard banner show when approvals are
  waiting. Press **Show pending only** to focus the queue.
- With `RESPONSE_DRY_RUN=true` (the default), approved actions are recorded as
  `simulated` and make no external calls. Live mode requires explicit
  configuration in `.env`.
- To configure email, Slack, Teams, or webhook alerts, open
  **Administration → Notifications**, add a channel, and press **Test**. You can
  also press **Send alert** directly on an incident.

### Minute 9–10 — Administration and optional AI

- **Administration → Users / API keys** manages team roles (admin, analyst,
  viewer) and machine credentials. API keys are shown once — copy and store
  them safely.
- **Administration → Connectors** connects Microsoft Entra / Microsoft 365,
  AWS CloudTrail, Google Workspace, a local Sysmon drop folder, or a webhook
  log forwarder. Press **Sync now** to pull events on demand.
- **Administration → Audit log** records sign-ins, configuration changes,
  approvals, and rejections.
- **Optional AI explanations** are disabled by default. To enable them, copy
  `.env.example` to `.env` beside the executable (or in the project root),
  set `AI_ENABLED=true`, pick a provider (Groq is the recommended free preset)
  and add `AI_API_KEY`. Then open an incident and press **Generate
  explanation**. Detection and response never depend on AI.

---

## 4. Safety rules and everyday tips

- **Defensive only.** The application analyzes events and simulates or
  approval-gates response. It contains no offensive or destructive capability.
- **Protect your data.** Upload only the fields needed for analysis. Remove
  passwords, access tokens, session IDs, and secrets before uploading — the
  validator rejects sensitive metadata keys as a safety net.
- **Keep dry-run on** until your response process is reviewed. If you enable
  live webhook execution, use a signed endpoint and least-privilege credentials.
- **Back up the database** (`cybershield.db`, plus `-wal`/`-shm` when the app is
  running or stop the app first). Test a restore.
- **For shared deployments:** set a long random `AUTH_SECRET`, enable
  `AUTH_ENABLED=true`, put TLS in front, and set `ALLOW_PUBLIC_SIGNUP=false`
  after creating your organization. Consider proxy rate limits on sign-in and
  upload endpoints.
- **Review deterministic findings first.** AI explanations are advisory wording
  only and never change findings, severity, or actions.

---

## 5. Quick troubleshooting

| Symptom | What to do |
| --- | --- |
| Windows shows a SmartScreen warning | Choose **More info → Run anyway** — the build is unsigned |
| The app opens to a blank or unreachable page | Wait a few seconds and refresh; check that port 8000 is free |
| Port 8000 already in use | Close the other process, or change the port and restart |
| Upload says a row was rejected | Read the per-row error (row number + field); fix that row and re-upload — valid rows were already saved |
| A JSON file was not recognised | Check that it starts with `{` or `[`; use `.json` or `.jsonl` naming and UTF-8 encoding |
| An incident has no AI explanation | AI is optional and off by default; the deterministic explanation is always available |
| Need to reset demo data | Use Scenario Lab reset for committed scenarios, or remove `cybershield.db` while the app is stopped to start fresh |

---

## 6. Links

- Project home and documentation:
  **https://github.com/bharath609/CyberShield.ai**
- Latest release download:
  **https://github.com/bharath609/CyberShield.ai/releases/latest**
- Issues and feedback:
  **https://github.com/bharath609/CyberShield.ai/issues**
- Deployment guide: `deploy/README.md` in the repository
- Full project report: `CyberShield-AI-Report.pdf` attached to each release

CyberShield AI is released under the MIT License. It is defensive-only and
provided as-is; always verify findings and response actions in your own
environment.
