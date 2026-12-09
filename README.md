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
- **Scenario Lab.** Four built-in synthetic intrusions replay event-by-event
  through the real rule engine, with a coverage and blind-spot scorecard that
  shows what the rules *cannot* see. Nothing is scripted; the replay is computed.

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
    api/routes.py           HTTP endpoints (ingest, metrics, incidents, rules)
    core/config.py          typed settings and detection thresholds
    db/                     SQLAlchemy engine, session, schema bootstrap
    models/                 ORM tables
    rules/base.py           rule metadata and finding helpers
    schemas/                Pydantic response models
    services/detection.py   deterministic rule evaluation + correlation
    services/normalization.py  row validation and normalization
    services/scenarios.py   built-in attack replays and coverage scorecard
    services/ai.py          optional OpenAI-compatible explanation layer
frontend/                   React + TypeScript + Vite analyst console
  src/pages/ScenarioLab.tsx attack replay theater and coverage scorecard
data/
  synthetic_events.csv      demo dataset that exercises all five rules
  sample_upload.csv         small upload example, including invalid rows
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
enable the optional AI explainer.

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

| Rule | Signal |
| --- | --- |
| `AUTH-001` | Repeated failed logins for one account from one source |
| `AUTH-002` | One source targeting many distinct accounts |
| `AUTH-003` | Successful login shortly after a failed-login burst |
| `ACCESS-001` | Privilege change outside the maintenance window |
| `ACCESS-002` | Sensitive resource access outside the account allowlist |

Findings are idempotent: detection uses the event window start as the finding
key, so re-running analysis over the same data does not duplicate findings.

## Scenario Lab (attack replay)

The Scenario Lab is the project's differentiator: four built-in synthetic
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
| `GET` | `/api/v1/incidents` | Correlated incidents (severity/status filters) |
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
python test_scenarios.py  # 4 scenario replay, coverage, and commit/reset tests
```

`test_phase2.py` recreates the configured SQLite database, so run the tests
before loading demo data you want to keep.

The same commands run in GitHub Actions on every push and pull request; see
`.github/workflows/ci.yml`.

## Configuration

All settings are environment variables read by `backend/app/core/config.py`.
The most useful ones are listed in `.env.example`: upload limits, detection
thresholds, the maintenance window, the resource allowlist, CORS origins, and
the optional AI block (`AI_ENABLED`, `AI_PROVIDER`, `AI_BASE_URL`, `AI_MODEL`,
`AI_API_KEY`, `AI_TIMEOUT_SECONDS`, `AI_MAX_EVIDENCE_EVENTS`,
`AI_TEMPERATURE`, `AI_MAX_OUTPUT_TOKENS`, `AI_JSON_MODE`,
`AI_REASONING_EFFORT`).

## Frontend theme

The console uses a light “analyst console” palette (warm paper, ink text,
burgundy/rust accents, olive and gold charts). Design tokens live at the top of
`frontend/src/index.css`; chart colours live in `frontend/src/pages/Dashboard.tsx`.

## License

MIT — see [LICENSE](LICENSE).
