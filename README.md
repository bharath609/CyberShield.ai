# CyberShield AI

[![CI](https://github.com/bharath609/CyberShield.ai/actions/workflows/ci.yml/badge.svg)](https://github.com/bharath609/CyberShield.ai/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/bharath609/CyberShield.ai)](https://github.com/bharath609/CyberShield.ai/releases/latest)

A local, defensive security-operations console: ingest normalized events,
evaluate deterministic detection rules, correlate findings into incidents, and
triage them in a React analyst UI.

- **Local and zero-cost.** FastAPI + SQLite + React; no paid services, hosting,
  or API keys required.
- **AI is optional.** Detection and explanations are deterministic. The AI layer
  is disabled by default and, when enabled, only rewords an explanation. It never
  takes a response action.
- **Defensive only.** The project covers detection, correlation, triage notes,
  and reporting. It contains no exploitation, credential theft, evasion,
  persistence, or destructive response logic.
- **Scenario Lab.** Five built-in synthetic intrusions replay event-by-event
  through the real rule engine, with a coverage and blind-spot scorecard that
  shows what the rules *cannot* see. Nothing is scripted; the replay is computed.
- **AI-era rule pack.** Detects MFA fatigue (push bombing), impossible travel,
  bulk sensitive collection, prompt injection against an AI agent, and AI-agent
  tool misuse — mapped to MITRE ATT&CK and MITRE ATLAS.
- **Customer-ready productization.** Live log connectors (Microsoft 365/Entra
  ID, AWS CloudTrail, Google Workspace, Windows/Sysmon drop folder, generic
  webhook), multi-tenant accounts with admin/analyst/viewer roles and API keys,
  approval-gated response playbooks (dry-run by default), email/Slack/Teams/
  webhook alerts with a delivery log, and a single-container Docker deployment.
  Local/desktop mode keeps authentication off by default; hosted mode enables
  it.

## Download

The prebuilt Windows application is published on the
[Releases page](https://github.com/bharath609/CyberShield.ai/releases/latest).
Download the **`CyberShieldAI-windows-x64.zip`** file from the release's
**Assets** section — not the auto-generated "Source code" archives, which contain
only the source tree. Extract the zip and run `CyberShieldAI.exe`; keep it next
to the `_internal` folder. It needs Windows 10/11 x64 with WebView2 (bundled with
Windows 11 and current Edge). The build is unsigned, so Windows SmartScreen may
show a warning. To run from source instead, see
[Quick start](#quick-start) below.

### First 10 minutes guide

New to CyberShield AI? The short quick-start guide covers download, running the
demo, triaging an incident, the Scenario Lab, uploading your own logs, and the
approval-gated response workflow:

- [PDF](docs/guides/CyberShield-AI-First-10-Minutes.pdf) — also attached to each
  GitHub release and included inside the Windows zip
- [Markdown source](docs/guides/CyberShield-AI-First-10-Minutes.md)

## Project report

A detailed report covering the differentiators, architecture, detection rules,
AI guardrails, technology stack, validation, and limitations is available in
[`docs/report`](docs/report):

- [Markdown](docs/report/CyberShield-AI-Report.md) — reads on GitHub, diffs well
- [PDF](docs/report/CyberShield-AI-Report.pdf) — 40-page formatted report
- [Word](docs/report/CyberShield-AI-Report.docx) — editable version
- [HTML](docs/report/CyberShield-AI-Report.html) — single-file, prints to PDF

## Screenshots

### Scenario Lab — live attack replay

![Scenario Lab attack replay](docs/screenshots/scenario-lab.jpg)

### Dashboard

![Dashboard](docs/screenshots/dashboard.jpg)

### Incident triage

![Incident triage](docs/screenshots/incidents.jpg)

### AI-assisted incident explanation

![AI-assisted incident explanation](docs/screenshots/incident-detail.jpg)

### Detection rules and explanation mode

![Detection rules and explanation mode](docs/screenshots/rules.jpg)

## Layout

```
backend/
  app/
    api/routes.py           core ingest, metrics, incidents, rules, scenarios
    api/auth_routes.py      registration, login, users, API keys, audit log
    api/connector_routes.py live connector CRUD, sync-now, webhook ingest
    api/playbook_routes.py  playbooks, approval workflow, response actions
    api/notification_routes.py alert channels, test send, delivery log
    core/config.py          typed settings and detection thresholds
    db/                     SQLAlchemy engine, session, schema bootstrap
    models/                 ORM tables (events, findings, incidents,
                            tenants/users/API keys, connectors, playbooks,
                            notification channels/deliveries, audit log)
    rules/base.py           rule metadata and finding helpers
    schemas/                Pydantic response models
    services/detection.py   deterministic rule evaluation + correlation
    services/normalization.py  row validation and normalization
    services/auth.py        PBKDF2 passwords, HMAC tokens, roles, API keys
    services/connectors.py  vendor mappers, pullers, webhook push sync
    services/playbooks.py   starter playbooks, approvals, safe execution
    services/notifications.py email/Slack/Teams/webhook senders + logging
    services/scenarios.py   built-in attack replays and coverage scorecard
    services/ai.py          optional OpenAI-compatible explanation layer
frontend/                   React + TypeScript + Vite analyst console
  src/pages/ScenarioLab.tsx attack replay theater and coverage scorecard
  src/pages/Admin.tsx       users, API keys, connectors, playbooks, alerts
  src/pages/Login.tsx       sign-in / workspace registration
data/
  synthetic_events.csv      demo dataset that exercises the rules
  sample_upload.csv         small upload example, including invalid rows
deploy/README.md            hosted multi-tenant deployment guide
Dockerfile                  single-container build (API + compiled UI)
docker-compose.yml          hosted setup with auth enabled and safe defaults
desktop.py                  desktop launcher (API + UI in one process)
build_app.ps1               one-command Windows packaging script
CyberShieldAI.spec          PyInstaller build definition
assets/                     application icon and Windows version metadata
scripts/make_icon.py        regenerates the icon from the console palette
```

## Quick start

Requires Python 3.11+ and Node 18+.

Fastest path on Windows — starts both services and opens the UI:

```powershell
.\start.ps1
```

Or run each service manually:

```powershell
# 1. Backend dependencies
cd backend
python -m pip install -r requirements.txt

# 2. Run the API (tables are created automatically on startup)
python -m uvicorn app.main:app --reload --port 8000
```

```powershell
# 3. In a second terminal, run the UI
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173, then press **Load demo data** on the dashboard.
Interactive API docs are at http://127.0.0.1:8000/docs.

The database defaults to `data/cybershield.db` and is created on first run.
Copy `.env.example` to `.env` only if you want to change thresholds, paths, or
enable the optional AI explainer. Local mode leaves `AUTH_ENABLED=false` so the
console opens directly as a local admin; hosted deployments turn authentication
on (see [Hosted deployment](#hosted-deployment-docker)).

## Desktop application (Windows)

Build a portable desktop app that starts the API and serves the React console
from one process and opens it in its own WebView2 window:

```powershell
.\build_app.ps1 -Zip
```

Output:

- `dist\CyberShieldAI\CyberShieldAI.exe` — double-click to run
- `dist\CyberShieldAI-windows-x64.zip` — portable bundle

The build uses an isolated Python 3.13 environment (`.build-venv`) with
PyInstaller and pywebview. If WebView2 is unavailable, the launcher falls back
to the system browser plus a small control window.

Everything the app writes stays next to the executable:

```
dist\CyberShieldAI\
  CyberShieldAI.exe
  data\cybershield.db
  data\logs\cybershield-app.log
  .env                    optional: copy .env.example to configure AI
```

To enable the AI explainer in the packaged app, put a `.env` file next to
`CyberShieldAI.exe` with the same AI settings described below, then restart.

The launcher also runs from a source checkout:

```powershell
python desktop.py              # native window
python desktop.py --browser    # system browser
python desktop.py --no-window  # API only
```

The first build downloads build dependencies and rebuilds the frontend; later
builds can reuse them with `.\build_app.ps1 -SkipDeps -SkipFrontend`.

GitHub Actions can also produce the package: run the **Desktop build** workflow
from the Actions tab (or push a `v*` tag) and download the
`CyberShieldAI-windows-x64` artifact.

The executable is not code-signed, so Windows SmartScreen may show a warning on
first launch: choose **More info → Run anyway**. Code signing requires a
certificate and is intentionally out of scope for a zero-budget project.

## Detection rules

| Rule | Signal | MITRE |
| --- | --- | --- |
| `AUTH-001` | Repeated failed logins for one account from one source | ATT&CK T1110.001 |
| `AUTH-002` | One source targeting many distinct accounts | ATT&CK T1110.003 |
| `AUTH-003` | Successful login shortly after a failed-login burst | ATT&CK T1078 |
| `AUTH-004` | MFA fatigue: denied push prompts, optionally followed by an approval | ATT&CK T1621 |
| `AUTH-005` | Impossible travel: same account signs in from two countries quickly | ATT&CK T1078 |
| `ACCESS-001` | Privilege change outside the maintenance window | ATT&CK T1098 |
| `ACCESS-002` | Sensitive resource access outside the account allowlist | ATT&CK T1005 |
| `ACCESS-003` | Bulk sensitive resource collection in a short window, even if allowlisted | ATT&CK T1213 |
| `AI-001` | Repeated flagged prompt-injection attempts against an AI agent | ATLAS AML.T0051 |
| `AI-002` | AI agent tool call reaching a sensitive resource outside the allowlist | ATLAS AML.T0053 |

Findings are idempotent: detection uses the event window start as the finding
key, so re-running analysis over the same data does not duplicate findings.

### AI-era telemetry

New canonical event types are accepted alongside the original five:
`mfa_denied`, `mfa_approved`, `ai_prompt`, and `ai_tool_call` (with common
aliases such as `mfa_failed`, `tool_call`, and `prompt`). Impossible travel
reads `geo_country` (or `country`) from event `metadata`; MFA fatigue pairs
denied and approved prompts for the same account and source; prompt injection
fires when an `ai_prompt` event carries a flagged status (`blocked`, `flagged`,
`denied`, `injection_detected`, `injection_suspected`).

Uploads also accept common SIEM / cloud-audit column names: `time` or
`@timestamp` for timestamp, `action` or `activity` for event type, `user` or
`actor` for username, `src_ip` or `ipAddress` for source IP, `host` or `device`
for hostname, and `target` or `object` for resource. Canonical column names
always take precedence, and the usual validation rules still apply.

Upload [`data/sample_ai_era_events.csv`](data/sample_ai_era_events.csv) from the
Events page to trigger all five AI-era rules plus a benign allowlisted control
in one go.

### MITRE ATT&CK and ATLAS mapping

Every rule, finding, incident, and Scenario Lab detection carries its framework
mapping (`mitre_framework`, `mitre_tactics`, `mitre_techniques`). Classic
identity and access rules map to MITRE ATT&CK Enterprise; the two AI-agent
rules map to MITRE ATLAS. Incidents that combine both are labelled
`ATT&CK + ATLAS`. The `/api/v1/rules` catalogue exposes the same mapping, and
incident JSON exports include a combined `mitre` block.

## Scenario Lab (attack replay)

The Scenario Lab is the project's differentiator: five built-in synthetic
intrusions are replayed through the **real** detection engine, event by event,
in the browser.

- **Computed, not scripted.** Findings, incident grouping, kill-chain coverage,
  and mean time to detect all come from `detect_all()` — the same code that
  processes live telemetry. The animation only reveals what the engine already
  produced; no expected result is hard-coded into the UI.
- **Coverage and blind spots.** Each finding's evidence is mapped back to the
  stage it belongs to. A stage with no evidence hit is reported as a blind spot.
  The `low-and-slow` scenario is deliberately invisible to all five rules and
  scores 0% — an honest demonstration of tuning gaps instead of a fake green
  dashboard.
- **Sandbox by default.** Replays run in memory and write nothing. **Send to
  console** promotes the event set to SQLite and creates real incidents you can
  open and triage. **Remove simulation** deletes the events and lets detection
  clean up their findings and incidents.
- **Deterministic.** Same scenario plus same thresholds equals the same result.
  No AI, network, or randomness is involved.

| Scenario | Story | Rule coverage |
| --- | --- | --- |
| Credential stuffing → takeover | spray → brute force → valid session → escalation → collection | 5 / 5 stages |
| Insider data grab | valid account reads three sensitive shares; non-sensitive staging is invisible | 1 / 3 stages |
| Privilege escalation window | 22:26 grant is caught; the 03:12 grant hides in the maintenance window | 2 / 4 stages |
| Low-and-slow reconnaissance | distributed attempts, maintenance-window grant, allowlisted external read | 0 / 3 stages — by design |
| AI helpdesk hijack → MFA fatigue → bulk grab | prompt injection → agent tool misuse → MFA fatigue → impossible travel → bulk sensitive reads | 5 / 5 stages (2 ATLAS + 3 ATT&CK) |

The scorecard also checks benign controls: allowlisted access and ordinary
business-hours sign-ins must stay quiet. A non-zero false-positive count means a
threshold or allowlist is misconfigured.

## API overview

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/events` | Ingest one event object or a JSON array of events |
| `POST` | `/api/v1/events/upload` | Upload CSV or JSON (multipart `file`) |
| `GET` | `/api/v1/events` | Filter and page events |
| `POST` | `/api/v1/demo/load` | Load the bundled dataset and run detection |
| `GET` | `/api/v1/metrics/summary` | Dashboard aggregates |
| `GET` | `/api/v1/findings` | Rule findings |
| `GET` | `/api/v1/incidents` | Correlated incidents (severity/status `q` search, `limit`/`offset`) |
| `GET` | `/api/v1/incidents/{id}` | Full incident, evidence, notes, explanation |
| `PATCH` | `/api/v1/incidents/{id}` | Update status or append a note |
| `GET` | `/api/v1/incidents/{id}/export` | JSON incident report |
| `POST` | `/api/v1/incidents/{id}/explain` | Generate and cache an explanation (AI optional) |
| `GET` | `/api/v1/rules` | Rule catalogue |
| `GET` | `/api/v1/ai/status` | Optional explainer configuration |
| `GET` | `/api/v1/scenarios` | Scenario Lab catalogue |
| `GET` | `/api/v1/scenarios/{id}/run` | Deterministic replay and coverage scorecard |
| `POST` | `/api/v1/scenarios/{id}/commit` | Persist a simulation and run detection |
| `DELETE` | `/api/v1/scenarios/{id}/commit` | Remove a simulation and clean up |
| `GET` | `/api/v1/auth/status` | Whether sign-in is required (local vs hosted) |
| `POST` | `/api/v1/auth/register` | Create a tenant + first admin (hosted mode) |
| `POST` | `/api/v1/auth/login` | Sign in and receive a bearer token |
| `GET` | `/api/v1/auth/me` | Current user and tenant |
| `GET/POST/PATCH` | `/api/v1/users`, `/api/v1/users/{id}` | Organization user management (admin) |
| `GET/POST/DELETE` | `/api/v1/api-keys`, `/api/v1/api-keys/{id}` | Machine credentials (shown once) |
| `GET/POST/PATCH/DELETE` | `/api/v1/connectors...` | Live connector management (admin) |
| `POST` | `/api/v1/connectors/{id}/sync` | Pull events now |
| `POST` | `/api/v1/connectors/webhook/{token}` | Push events from a forwarder |
| `GET/POST/PATCH/DELETE` | `/api/v1/playbooks...` | Response playbooks |
| `GET` | `/api/v1/response-actions` | Response action queue and trail |
| `POST` | `/api/v1/response-actions/{id}/approve` | Approve and execute an action (admin) |
| `POST` | `/api/v1/response-actions/{id}/reject` | Reject a pending action (admin) |
| `POST` | `/api/v1/incidents/{id}/notify` | Send an incident alert now |
| `GET/POST/PATCH/DELETE` | `/api/v1/notification-channels...` | Email/Slack/Teams/webhook channels |
| `GET` | `/api/v1/notification-deliveries` | Alert delivery log |
| `GET` | `/api/v1/workflow/status` | Tenant onboarding progress and pending-approval count |

In local mode (`AUTH_ENABLED=false`) these endpoints remain open for the
single-user console. With `AUTH_ENABLED=true`, every endpoint except the health
checks and `/api/v1/auth/status|login|register` requires an
`Authorization: Bearer <token>` or `X-API-Key: csk_...` header.

## Productization features

### Accounts, roles, and multi-tenancy

Registration in hosted mode creates an isolated tenant (`organization`) and an
`admin` user. Roles are enforced server-side: **admin** manages users, API
keys, connectors, playbooks, alert channels, and approves containment actions;
**analyst** ingests events, triages incidents, and runs playbooks; **viewer** is
read-only. All events, findings, incidents, connectors, playbooks, response
actions, channels, and deliveries are scoped by `tenant_id`, and operational
IDs are tenant-scoped for non-default workspaces.

Passwords use PBKDF2-HMAC-SHA256; access tokens are HMAC-SHA256 signed with
`AUTH_SECRET` (stdlib only, no new dependency). API keys are stored as SHA-256
hashes and displayed once. Administrative changes are written to an audit log.

### Live log connectors

Administration → Connectors configures:

- **Microsoft Entra ID / Microsoft 365** sign-in logs via Microsoft Graph
  (`azure_tenant_id`, `client_id`, `client_secret`).
- **AWS CloudTrail** management events via `LookupEvents` with SigV4 signing
  (`region`, `access_key_id`, `secret_access_key`, optional `session_token`).
- **Google Workspace** Admin SDK audit activities (`client_id`,
  `client_secret`, `refresh_token`, optional `applications`).
- **Windows / Sysmon drop folder** reading local JSON/JSONL/CSV exports
  (`directory`).
- **Generic webhook / log forwarder** with a one-time per-connector ingest URL
  (`POST /api/v1/connectors/webhook/<token>`) accepting canonical event JSON or
  a list of events.

Pull connectors fetch incrementally since the last successful sync. Set
`CONNECTOR_SYNC_ENABLED=true` for the background scheduler or press **Sync now**.
Connector records are mapped to canonical fields, sanitized, validated, and run
through the same detection and playbook pipeline as uploads.

### Approval-gated response playbooks

Starter playbooks are seeded for every tenant: alert + report on high-severity
incidents (auto-run), contain suspected compromised identity (disable account +
revoke sessions), and contain malicious AI agent activity (block IP + report).
Containment actions require explicit admin approval in the UI. With
`RESPONSE_DRY_RUN=true` (the default) they are recorded as `simulated` and make
no external calls. Live mode (`RESPONSE_DRY_RUN=false` plus
`RESPONSE_WEBHOOK_URL`) forwards a signed JSON payload to your SOAR/automation
endpoint (`X-CyberShield-Signature: sha256=...`). Every request, approval,
rejection, and result is stored in the response-action and audit logs.

### Email, Slack, Teams, and webhook alerts

Configure channels under Administration → Notifications. Email uses SMTP
(stdlib `smtplib`); Slack, Microsoft Teams, and generic webhooks use JSON HTTP
POST. Channels choose a minimum severity, support a test send, and never leak
secrets in API responses. Every delivery attempt is recorded in the delivery log
and shown on the incident page. Automatic alerting runs via the starter
playbook; analysts can also click **Send alert** on any incident.

### Guided onboarding and pending-approval workflow

The dashboard opens with a four-step getting-started checklist driven by
`/api/v1/workflow/status`: bring in telemetry (demo load, CSV/JSON upload with
drag-and-drop and a downloadable template), triage an incident, configure an
alert channel, and connect a live source. Progress is tenant-scoped and the
guide can be dismissed or reopened at any time.

Pending response actions are surfaced everywhere an operator needs them:

- the sidebar **Administration** link shows a badge with the pending count;
- the dashboard shows a review banner with a direct link to the approvals queue;
- Administration → Playbooks & response shows an approval banner and a
  **Show pending only** filter;
- incident pages show a step-by-step triage control (`New → Reviewing →
  Resolved`) with toast feedback for every action.

The incident list supports server-side search (`q=` across title, account,
source IP, incident ID, and rule ID) plus pagination. SQLite is configured with
WAL, a busy timeout, and composite tenant/status/timestamp indexes created
idempotently on startup so the console stays responsive as data grows.

### Accepted upload formats

Event uploads accept CSV (common SIEM column aliases are recognized),
single JSON objects, JSON arrays, and newline-delimited JSON
(`.jsonl` / `.ndjson`). Formats are also detected from content, so a `.log` or
`.txt` export containing JSON ingests correctly. Timestamps may be ISO-8601
(with `Z` or an offset) or Unix epoch seconds/milliseconds/microseconds/
nanoseconds. Numeric event IDs are accepted, nested metadata objects are
flattened into dotted keys (`geo.country`), and sensitive or oversized
metadata is still rejected with a per-row error. Empty, header-only, or
malformed files return a clear `400` instead of a silent zero-row import.

### Hosted deployment (Docker)

The repository includes a multi-stage `Dockerfile`, `docker-compose.yml`, and a
step-by-step [deployment guide](deploy/README.md). The container builds the
React console, serves it from FastAPI, stores SQLite data on a persistent volume,
sets `AUTH_ENABLED=true`, and keeps `RESPONSE_DRY_RUN=true`.

```bash
export AUTH_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose up -d --build
# open http://127.0.0.1:8000 and create the first organization
```

Local source and desktop builds keep `AUTH_ENABLED=false`, so the existing
single-user workflow and tests run without credentials.

## Optional AI explainer (free providers)

Detection, correlation, risk scores, and severities are always deterministic.
The AI layer only rewrites the evidence into a structured explanation. It is
off by default, is called only when you press **Generate explanation** on an
incident, and a successful result is cached in SQLite so page loads do not
re-send data.

The client speaks the OpenAI-compatible chat-completions API, so one
implementation covers several free providers. **Groq is the recommended
default**: no credit card, a usable free tier, low latency, and no training on
API data by default.

| Preset | Free tier | Card | Notes |
| --- | --- | --- | --- |
| `groq` (default) | 30 RPM · 1,000 requests/day · 200K tokens/day | No | `openai/gpt-oss-120b`; data not retained by default, ZDR toggle available |
| `cerebras` | Free developer tier | No | Very fast; check the console for current limits |
| `openrouter` | Free model catalog | No | `openrouter/free` router; daily caps vary by model |
| `gemini` | Generous free tier | No | Free-tier prompts may be used to improve Google products — avoid for sensitive logs |
| `ollama` | Fully local | No | No key and no network egress; lower quality than hosted models |

### Enable Groq

1. Create a free key at <https://console.groq.com/keys>.
2. Copy `.env.example` to `.env` and set:

```dotenv
AI_ENABLED=true
AI_PROVIDER=groq
AI_API_KEY=gsk_your_key_here
# AI_BASE_URL and AI_MODEL stay blank to use the Groq preset.
```

3. Restart the backend, open an incident, and press **Generate explanation**.

To switch provider, change `AI_PROVIDER` and set the matching key. For a custom
OpenAI-compatible endpoint, set `AI_PROVIDER=custom`, `AI_BASE_URL`, and
`AI_MODEL`. For a local server that needs no key, use `AI_PROVIDER=ollama` with
overridden `AI_BASE_URL` / `AI_MODEL`.

### Safety and failure behaviour

- The provider receives only normalized incident fields and up to
  `AI_MAX_EVIDENCE_EVENTS` evidence events — no raw metadata or credentials.
- Evidence is treated as untrusted data in the system prompt, and output must
  match a strict schema; invented event IDs are discarded.
- Timeouts, 401/403, 404, 429, 5xx, network errors, and invalid JSON all fall
  back to the deterministic summary. The endpoint never fails because of AI.
- AI output is advisory, never changes severity, and never triggers an action.

> **Privacy:** free tiers are third-party services. Start with the bundled
> synthetic dataset, enable the provider's zero-data-retention option where
> available, and get approval before sending real production logs. Use Ollama
> if data must never leave the machine.

## Tests

Run from the repository root with the same Python used for the backend:

```powershell
python test_unit.py       # 11 end-to-end API tests
python test_phase2.py     # 11 normalization/rule/no-AI tests
python test_ai.py         # 15 AI parsing, failure, and route tests (no network)
python test_scenarios.py  # scenario replay, coverage, and commit/reset tests
python test_ai_era.py     # AI-era rules, field aliases, and MITRE mapping tests
python test_product.py    # auth/RBAC/tenancy, connectors, playbooks, alerts
```

`test_phase2.py` recreates the configured SQLite database, so run the tests
before loading demo data you want to keep.

The same commands run in GitHub Actions on every push and pull request; see
`.github/workflows/ci.yml`.

## Configuration

All settings are environment variables read by `backend/app/core/config.py`.
The most useful ones are listed in `.env.example`: upload limits, detection
thresholds, the maintenance window, the resource allowlist, CORS origins,
authentication (`AUTH_ENABLED`, `AUTH_SECRET`, `ACCESS_TOKEN_MINUTES`,
`ALLOW_PUBLIC_SIGNUP`, `PASSWORD_MIN_LENGTH`), connectors (`CONNECTOR_SYNC_ENABLED`,
`CONNECTOR_SYNC_INTERVAL_SECONDS`, `CONNECTOR_HTTP_TIMEOUT_SECONDS`,
`CONNECTOR_MAX_EVENTS_PER_SYNC`), playbooks (`PLAYBOOKS_ENABLED`,
`RESPONSE_DRY_RUN`, `RESPONSE_WEBHOOK_URL`), alerts (`NOTIFICATIONS_ENABLED`,
`NOTIFICATION_MIN_SEVERITY`, `PUBLIC_BASE_URL`), and the optional AI block
(`AI_ENABLED`, `AI_PROVIDER`, `AI_BASE_URL`, `AI_MODEL`, `AI_API_KEY`,
`AI_TIMEOUT_SECONDS`, `AI_MAX_EVIDENCE_EVENTS`, `AI_TEMPERATURE`,
`AI_MAX_OUTPUT_TOKENS`, `AI_JSON_MODE`, `AI_REASONING_EFFORT`).

## Frontend theme

The console uses a light “analyst console” palette (warm paper, ink text,
burgundy/rust accents, olive and gold charts). Design tokens live at the top of
`frontend/src/index.css`; chart colours live in `frontend/src/pages/Dashboard.tsx`.

## License

MIT — see [LICENSE](LICENSE).
