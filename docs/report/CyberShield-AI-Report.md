# CyberShield AI

## Project Report and Technical Dossier

**A local, defensive security-operations console with an honest blind-spot lab**

Version 1.0.0 · December 2026 · MIT License

Repository: <https://github.com/bharath609/CyberShield.ai>
Download: <https://github.com/bharath609/CyberShield.ai/releases/latest>

---

## Document control

| Item | Detail |
| --- | --- |
| Document type | Project report, technical dossier, and public explainer |
| Product | CyberShield AI v1.0.0 |
| Status | Released; CI green; 41 automated tests passing |
| Audience | Project owner, students, educators, blue teams, reviewers, general public |
| Scope | Purpose, differentiators, architecture, technology, validation, limitations, roadmap |
| License | MIT (free to use, modify, and share) |

---

## Table of contents

1. [Executive summary](#1-executive-summary)
2. [The problem it solves](#2-the-problem-it-solves)
3. [What CyberShield AI is](#3-what-cybershield-ai-is)
4. [The differentiator: Scenario Lab](#4-the-differentiator-scenario-lab)
5. [How it compares with other security tools](#5-how-it-compares-with-other-security-tools)
6. [Architecture and data flow](#6-architecture-and-data-flow)
7. [The detection engine](#7-the-detection-engine)
8. [The optional AI layer](#8-the-optional-ai-layer)
9. [Technology stack](#9-technology-stack)
10. [Security, privacy, and safety](#10-security-privacy-and-safety)
11. [Who it is useful for](#11-who-it-is-useful-for)
12. [Validation and quality](#12-validation-and-quality)
13. [Limitations and honest boundaries](#13-limitations-and-honest-boundaries)
14. [Roadmap](#14-roadmap)
15. [Getting started](#15-getting-started)
16. [How to explain the project](#16-how-to-explain-the-project)
17. [Conclusion](#17-conclusion)
18. [Appendix A — API reference](#appendix-a--api-reference)
19. [Appendix B — Scenario stage detail](#appendix-b--scenario-stage-detail)
20. [Appendix C — Configuration reference](#appendix-c--configuration-reference)
21. [Appendix D — Repository map](#appendix-d--repository-map)
22. [Appendix E — Glossary](#appendix-e--glossary)
23. [References](#references)

---

## 1. Executive summary

CyberShield AI is a **self-contained security-operations console** that runs on a single laptop with no cloud account, no database server, no paid API, and no mandatory AI key. It ingests normalized security events, runs deterministic detection rules, correlates findings into incidents, and lets an analyst triage those incidents in a purpose-built web interface.

Most security tools are built for organisations with budgets, data pipelines, and specialist staff. Most student projects stop at a dashboard mock-up. CyberShield AI deliberately occupies the space between them: **a real, working detection pipeline that is small enough to understand, honest enough to show its own blind spots, and polished enough to demonstrate.**

Its defining feature is the **Scenario Lab**. Four synthetic intrusions are replayed event-by-event through the *real* rule engine — not through a scripted animation — and the console reports which kill-chain stages were detected, which were missed, how quickly detection happened, and how many false positives were produced. One scenario deliberately scores **0% coverage**. That is not a bug; it is the point. The lab demonstrates what the rules see *and* what they cannot see.

### Key facts

| Metric | Value |
| --- | --- |
| Version | 1.0.0 |
| Rules | 5 deterministic detections across authentication and access |
| Scenario Lab replays | 4 (coverage 100%, 33%, 50%, 0%) |
| Demo dataset | 64 events, 6 accounts, 16 sources, 5 hosts |
| Demo results | 6 findings, 6 incidents, 5 rule hits |
| Automated tests | 41, all passing |
| Backend size | 25 Python files, ~4,585 lines |
| Frontend size | 17 TypeScript/TSX files, ~2,755 lines; ~1,768 lines of CSS |
| Dependencies | FastAPI, SQLAlchemy, SQLite, React, Vite, PyInstaller, PyWebView |
| Cost | £0 / $0 to run; AI is optional and free-tier compatible |
| Distribution | Portable Windows x64 zip; source available under MIT |

### The one-sentence pitch

> CyberShield AI is a free, local SOC-in-a-box that detects real attack patterns with transparent rules, then proves how good those rules are — including where they fail — by replaying attacks through the actual engine.

---

## 2. The problem it solves

### 2.1 Security operations is closed to most people

Enterprise security operations centres depend on a stack that most individuals and small teams cannot afford or operate:

- A SIEM or data lake for log storage and search.
- Log shippers and agents on every endpoint and server.
- Detection content written by specialist engineers.
- A ticketing or case-management workflow.
- A team available around the clock.
- A budget for licences, compute, and training.

The result is that a student, a career switcher, a small charity, or an IT generalist can read about detection engineering but rarely **run** an end-to-end pipeline, change a threshold, and see the effect immediately.

### 2.2 Alert volume and alert fatigue

Real SOC teams are overwhelmed by alerts. Vendor tools often optimise for "catching everything", which produces noise, duplicate alerts, and analyst burnout. A detection is only useful if it is:

- **Explainable** — an analyst can see exactly which events caused it.
- **Tunable** — thresholds and allowlists are visible and adjustable.
- **Measurable** — the team knows its coverage and its gaps.

CyberShield AI treats these as product requirements, not afterthoughts. Every finding carries its evidence event IDs, a plain-language explanation, and a transparent risk score.

### 2.3 The AI trust problem

Large language models are now bolted onto every security product. That creates three risks:

1. **Hallucination** — a model invents an event, an attacker, or a conclusion.
2. **Opacity** — the model becomes the source of truth, and nobody can reproduce its reasoning.
3. **Data leakage** — telemetry is sent to a third party without a clear boundary.

CyberShield AI takes the opposite position: **deterministic rules are the source of truth, and AI is an optional writing assistant.** Turning AI off changes nothing about detection. Turning it on only rewords an explanation that already exists, under schema validation, with a deterministic fallback on any failure.

### 2.4 Demos that lie

Many security demos are theatre. A scripted animation shows "attack detected" regardless of whether any detection logic ran. Metrics are hard-coded. Coverage is claimed rather than measured.

The Scenario Lab was built specifically to avoid this. The replay calls the same `detect_all()` function used by the production ingestion path. If a rule is broken, the scenario fails. If coverage is poor, the scorecard says so. The lab is therefore both a demo and a **regression test for detection quality**.

### 2.5 Design principles

The project follows six principles:

| Principle | Practical consequence |
| --- | --- |
| Local-first | One process, one SQLite file, no external services |
| Deterministic truth | Same events + same config = same findings, every time |
| AI is optional | Full functionality with no key; validated, cached, fallback-safe |
| Sandbox by default | Scenarios never write to the console unless explicitly committed |
| Honest measurement | Coverage and blind spots are computed, including a 0% case |
| Defensive only | No exploitation, credential theft, evasion, persistence, or destructive action |

---

## 3. What CyberShield AI is

### 3.1 Capability overview

CyberShield AI provides a complete, if deliberately compact, detection-and-triage workflow:

**Ingestion**

- Accepts single events or batches as JSON.
- Accepts CSV or JSON file uploads with a size and row limit.
- Ships with a synthetic demo dataset.
- Normalizes timestamps to UTC, validates IP addresses, event types, and metadata limits.

**Detection**

- Five deterministic rules covering brute force, password spraying, successful login after failures, out-of-hours privilege changes, and sensitive-resource access outside an allowlist.
- Stable finding keys make repeated runs idempotent.
- Findings carry severity, explanation, observed count, time window, account, source IP, evidence IDs, and a risk score.

**Correlation**

- Findings are grouped by account and source IP within a configurable window.
- Each group becomes an incident with a lead finding, severity, rule set, first/last seen, and risk score.
- Incident IDs are deterministic hashes, so the same activity maps to the same incident across runs.

**Triage**

- Incident list with severity and status filters.
- Detail view with timeline, evidence events, correlated findings, investigation checklist, and analyst notes.
- Status workflow: `new`, `reviewing`, `resolved`.
- Sanitized incident export.

**Analytics**

- Dashboard with event volume, incidents by severity, open incidents, high-severity count, and rule activity.
- Range selector (for example 7, 30, or 90 days).

**Scenario Lab**

- Four attack replays with live counters, stage coverage, blind spots, time-to-detect, and false-positive measurement.
- Sandbox by default; explicit commit and reset.

**Optional AI**

- On-demand incident explanation through any OpenAI-compatible endpoint.
- Cached, schema-validated output with deterministic fallback.

**Desktop delivery**

- Portable Windows application that serves the API and the compiled React console from one process.
- Native WebView2 window, maximized to fit the screen, with a browser fallback.

### 3.2 A day in the app

A typical session looks like this:

1. Open the desktop app. It starts the local API, opens the console, and loads the existing SQLite database.
2. On first use, click **Load demo data** to ingest 64 synthetic events.
3. The dashboard shows 6 incidents and 6 findings, with severity and event-volume charts.
4. Open an incident. Review the correlated findings, the evidence events, and the investigation checklist. Add a note and move it to `reviewing`.
5. Optionally, request an AI explanation. If no key is configured, the deterministic explanation is shown instead.
6. Open **Scenario Lab**. Replay an attack. Watch events, detections, incidents, and stage coverage accumulate.
7. Commit a scenario to the live console to practise triage on it, then reset to remove it cleanly.
8. Export the incident report for a handover or a write-up.

### 3.3 What is deliberately out of scope

CyberShield AI is **not**:

- A production SIEM or a replacement for Splunk, Microsoft Sentinel, Elastic, or Wazuh.
- An endpoint agent, network sensor, or log shipper.
- An intrusion-prevention or automated-response system.
- A malware analysis sandbox.
- An offensive tool.

This boundary is a feature. It keeps the project safe, understandable, and honest about what it demonstrates.

---

## 4. The differentiator: Scenario Lab

### 4.1 Why a replay lab

A dashboard can show that incidents exist. It cannot easily show **whether the detection logic is any good**. The Scenario Lab answers that question directly:

- Which stages of a known attack were seen?
- Which were missed?
- How long did detection take?
- Did the rules produce false positives on benign activity?
- Does the result match the scenario's expected outcome?

This turns detection quality from a claim into a measurement.

### 4.2 How it works — computed, not scripted

Each scenario is a Python definition containing:

- Metadata: name, tagline, narrative, difficulty, expected outcome.
- Kill-chain stages: label, tactic, MITRE technique, intent, and the rules expected to cover them.
- A list of synthetic events with timestamps, event types, accounts, sources, hosts, resources, and narratives.

When a replay runs, the backend:

1. Materializes the scenario events as in-memory event objects with stable IDs (`scn-<scenario>-NNN`).
2. Calls the **same deterministic engine** used for real ingestion.
3. Maps each finding back to stages using the evidence event IDs.
4. Marks a stage as detected if any finding covers at least one of its events.
5. Marks a stage as a blind spot if it has no covering finding.
6. Groups findings into incidents using the same correlation logic.
7. Computes coverage, time-to-detect, and false-positive counters.
8. Returns the full replay to the UI for animation.

Nothing is written to the console unless the user explicitly commits. The result is reproducible: the same scenario and configuration produce the same detections and coverage every time.

### 4.3 The four scenarios

| Scenario | Difficulty | Stages | Events | Coverage | Detections | Incidents | Mean time to detect |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Credential stuffing → account takeover | Guided | 5 | 24 | **100%** | 5 | 2 | 50 s |
| Insider data grab | Intermediate | 3 | 8 | **33%** | 3 | 1 | 240 s |
| Privilege escalation window | Advanced | 4 | 5 | **50%** | 2 | 2 | 720 s |
| Low-and-slow reconnaissance | Adversarial | 3 | 13 | **0%** | 0 | 0 | — |

**Account takeover** exercises the full chain: password spraying, brute force, a successful session, privilege escalation, and sensitive collection. Every stage is covered.

**Insider data grab** uses valid credentials and no failed logins. Only the sensitive-collection stage is caught; valid access and non-sensitive staging are blind spots.

**Privilege escalation window** catches the out-of-hours grant and the sensitive access, but misses the valid session and the grant hidden inside the maintenance window.

**Low-and-slow reconnaissance** is deliberately invisible: distributed attempts stay under thresholds, the grant occurs inside the maintenance window, and the data access is allowlisted. Coverage is 0%.

### 4.4 Reading the scorecard

The UI reports more than a percentage:

| Signal | What it tells you |
| --- | --- |
| Coverage | Share of kill-chain stages with at least one detection |
| Blind spots | Named stages with no detection, including MITRE technique |
| Detections | Findings produced by the real engine, with rule and severity |
| Incidents | How the console would correlate those findings |
| Mean time to detect | Seconds between first malicious event and first detection |
| False-positive events | Benign events touched by a finding |
| False-positive detections | Findings that include benign events |
| Verdict | Human-readable summary: full, partial, or blind spot |
| Expectation match | Whether the result matches the scenario's declared outcome |

### 4.5 Why 0% is the best demo

A demo that always shows 100% teaches nothing. The 0% scenario makes three valuable points at once:

1. **Threshold-based detection has edges.** Distributed, low-volume activity slips under burst thresholds.
2. **Allowlists create blind spots.** An allowlisted account can still be abused.
3. **Time windows create blind spots.** An attacker who waits for the maintenance window is invisible to an out-of-hours rule.

For an educator, this is a ready-made lesson. For an analyst, it is a communication tool: show management a concrete gap instead of arguing in the abstract. For a reviewer, it proves the project is measuring honestly rather than claiming perfection.

### 4.6 Sandbox versus commit

| Mode | What happens | When to use |
| --- | --- | --- |
| Run (default) | Computed in memory; console unchanged | Demos, teaching, testing rule changes |
| Commit | Scenario events are persisted, then detection and correlation run | Practise triage on realistic data |
| Reset | Scenario events are deleted by prefix, then detection re-runs | Return to a clean console |

Commit is idempotent: running it twice does not duplicate events. Reset removes stale findings and incidents as well as the events.

### 4.7 A two-minute demo script

1. **Dashboard (20 s).** "This is a working SOC console. Sixty-four events became six findings and six incidents using five transparent rules."
2. **Scenario Lab (40 s).** "This is not a scripted animation. Each replay runs the real engine. Watch the counters and the kill-chain rail."
3. **Run account takeover (30 s).** "Five stages, five detections, full coverage, mean time to detect 50 seconds."
4. **Run low-and-slow (20 s).** "Zero percent. Deliberately. The rules cannot see distributed attempts, maintenance-window changes, and allowlisted access. That honesty is the feature."
5. **Incident detail (10 s).** "Every finding shows its evidence events, an explanation, and a risk score. AI is optional and never overrides the rules."

---

## 5. How it compares with other security tools

### 5.1 Category, not competitor

CyberShield AI should not be compared naively with enterprise SIEM platforms. They solve different problems at different scales. The useful comparison is about **accessibility, transparency, and purpose**.

| Dimension | Commercial SIEM (Splunk, Sentinel, QRadar) | Open-source SIEM (Wazuh, Elastic) | Network IDS (Suricata, Zeek) | Typical student project | CyberShield AI |
| --- | --- | --- | --- | --- | --- |
| Cost | Licence + compute | Free software, operational cost | Free software | Free | **Free, local, no services** |
| Setup | Weeks to months | Days to weeks | Hours | Minutes | **Minutes; portable exe** |
| Detection logic | Proprietary + custom | Rules + modules | Signatures | Mock or none | **5 transparent rules, tunable** |
| Explainability | Varies | Good but complex | Signature-level | Low | **Evidence IDs + plain language** |
| AI | Increasingly embedded | Optional integrations | Rare | Often fake | **Optional, validated, cached, fallback** |
| Coverage measurement | Add-on / consulting | Partial | Signature testing | Claimed | **Computed, including blind spots** |
| Attack replay | Expensive simulation tools | Limited | PCAP replay | Scripted animation | **Real-engine replay + scorecard** |
| Best fit | Large enterprise | Organised IT team | Network monitoring | Learning basics | **Learning, demos, small-team practice** |

### 5.2 The unique combination

Individual features exist elsewhere. The distinctive part is the **combination**:

1. A complete ingest → detect → correlate → triage pipeline.
2. Fully deterministic and reproducible.
3. Zero-cost, local-first, privacy-preserving deployment.
4. A portable desktop build with no server required.
5. An attack-replay lab that uses the production engine.
6. An honest coverage scorecard that includes a deliberate 0% case.
7. An optional AI layer with hard guardrails and deterministic fallback.

A learner can read the whole codebase. An analyst can change a threshold and immediately see the effect on coverage. A presenter can demonstrate both strength and weakness in the same session. That is an unusual package.

### 5.3 What CyberShield AI does better than a general-purpose SIEM, for its audience

- **Time to first insight.** Download, extract, run, load demo data. No ingestion pipeline required.
- **Understanding.** Five rules, one process, one database, one UI. The whole system fits in a person's head.
- **Teaching detection trade-offs.** The Scenario Lab makes false negatives and false positives visible.
- **Privacy.** No telemetry leaves the machine unless the user explicitly enables a remote AI provider.
- **Cost.** Zero. Not "free tier with limits" — actually zero for the core product.

### 5.4 What a real SIEM does better

- Scale: millions of events per day, distributed storage, long retention.
- Integrations: hundreds of log sources, agents, and connectors.
- Governance: RBAC, audit trails, compliance reporting, high availability.
- Response: SOAR playbooks, case management, threat intelligence enrichment.
- Detection content: large rule libraries maintained by vendors and communities.

CyberShield AI does not try to match these. It tries to make the core ideas **accessible and demonstrable**.

---

## 6. Architecture and data flow

### 6.1 Component map

```text
┌──────────────────────────────────────────────────────────────────┐
│                        Desktop application                       │
│  PyInstaller bundle · PyWebView (WebView2) · single process      │
│                                                                  │
│  ┌────────────────────────┐        ┌──────────────────────────┐  │
│  │  React + TypeScript UI │  HTTP  │  FastAPI application     │  │
│  │  Vite build, served by │◄──────►│  REST API + SPA hosting  │  │
│  │  the same process      │        │                          │  │
│  └────────────────────────┘        │  ┌────────────────────┐  │  │
│                                    │  │ Detection engine   │  │  │
│                                    │  │ 5 deterministic    │  │  │
│                                    │  │ rules + correlation│  │  │
│                                    │  └─────────┬──────────┘  │  │
│                                    │            │             │  │
│                                    │  ┌─────────▼──────────┐  │  │
│                                    │  │ SQLAlchemy + SQLite│  │  │
│                                    │  │ events, findings,  │  │  │
│                                    │  │ incidents, notes   │  │  │
│                                    │  └────────────────────┘  │  │
│                                    │            │             │  │
│                                    │  ┌─────────▼──────────┐  │  │
│                                    │  │ Optional AI adapter│  │  │
│                                    │  │ OpenAI-compatible  │  │  │
│                                    │  └────────────────────┘  │  │
│                                    └──────────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
```

### 6.2 Request and data flow

**Ingestion path**

1. A request arrives at `POST /api/v1/events`, `/events/upload`, or `/demo/load`.
2. Normalization validates event type, timestamp, IP, account, host, resource, status, and metadata.
3. Events are persisted in SQLite.
4. Detection runs over the current event set.
5. Findings are upserted by stable key; stale findings are removed.
6. Findings are correlated into incidents by account and source.
7. Metrics and incident views read from the same database.

**Replay path**

1. `GET /api/v1/scenarios` returns the catalogue.
2. `GET /api/v1/scenarios/{id}/run` materializes the scenario in memory.
3. The same `detect_all()` function runs.
4. Findings are mapped back to stages and correlated.
5. Coverage, blind spots, time-to-detect, and false positives are computed.
6. Nothing is persisted unless `POST /commit` is called.

**AI path**

1. `POST /api/v1/incidents/{id}/explain` builds a bounded evidence packet.
2. If AI is disabled or unconfigured, a deterministic explanation is returned.
3. If enabled, the provider is called with a strict prompt and JSON mode.
4. The response is schema-validated, filtered against real IDs, and cached.
5. On timeout, rate limit, auth failure, or bad output, the deterministic explanation is returned.

### 6.3 Determinism and idempotency

Three design choices make the system trustworthy:

- **Stable finding keys** combine rule ID, account, source IP, and a time bucket. Re-running detection updates the same finding rather than duplicating it.
- **Deterministic incident IDs** hash account, source, and time bucket. The same activity always maps to the same incident.
- **Stale cleanup** removes findings and incidents that no longer have supporting events, which keeps the console consistent after data corrections or scenario resets.

### 6.4 Desktop packaging

The desktop build uses PyInstaller in one-folder mode. At runtime:

- The app determines its writable directory next to the executable.
- The FastAPI server starts in a background thread on `127.0.0.1` with an available port.
- A health check confirms readiness before the window opens.
- PyWebView opens a WebView2 window, maximized to the screen work area.
- The React build is served by the same process, so there is no separate frontend server.
- If WebView2 or PyWebView fails, the app falls back to the system browser plus a small control window.
- Data (SQLite, logs, optional `.env`) stays in the app folder and persists between launches.

This is why the application can be distributed as a zip and run with a double-click, without Python, Node, or Docker on the target machine.

---

## 7. The detection engine

### 7.1 Event model

Events use a small, explicit schema:

| Field | Meaning |
| --- | --- |
| `event_id` | Stable identifier |
| `timestamp` | UTC timestamp |
| `event_type` | `login_failed`, `login_success`, `file_access`, `privilege_change`, `process_start`, `other` |
| `username` | Account involved |
| `source_ip` | Source address (validated) |
| `hostname` | Host involved |
| `resource` | Optional file, share, or system |
| `status` | Optional outcome |
| `metadata` | Bounded key/value context |

### 7.2 Rule catalogue

| ID | Name | Logic | Default threshold | Severity |
| --- | --- | --- | --- | --- |
| AUTH-001 | Repeated failed logins for one account | ≥ N failures for the same account and source within a window | 10 failures / 5 min | High |
| AUTH-002 | Login attempts across multiple accounts | ≥ N distinct accounts targeted from one source within a window | 5 accounts / 5 min | High |
| AUTH-003 | Successful login after a failed-login burst | ≥ N failures followed by a success for the same account and source within a lookahead | 5 failures / 5 min, 10 min lookahead | Medium |
| ACCESS-001 | Privilege change outside maintenance window | Any privilege change outside the configured UTC maintenance window | 02:00–04:00 UTC | Medium |
| ACCESS-002 | Sensitive resource access outside allowlist | Access to a sensitive resource by an account not on its allowlist | Configurable list | Medium |

Every rule returns the same structure: rule ID and name, severity, explanation, observed count, window start and end, account, source, evidence event IDs, and risk score. This uniformity is what makes correlation and the UI simple.

### 7.3 Correlation into incidents

Correlation groups findings by `(account, source_ip)`. Within a group:

- The lead finding is chosen by severity, then risk score.
- First and last seen span the group.
- The incident inherits the union of rule IDs.
- The incident risk score is the maximum finding risk score.
- A deterministic incident ID is derived from account, source, and the first-seen time bucket.

This produces analyst-friendly incidents such as "Repeated failed logins for one account — alice / 203.0.113.77" rather than a flat alert list.

### 7.4 Risk scoring and severity

Risk is intentionally simple and transparent:

```
risk = min(100, base(severity) + min(2 × observed_count, 30))
```

Base scores are 15 (low), 35 (medium), and 60 (high). Risk is an ordering aid for analysts, **not** a probability of compromise. The formula is documented in code and easy to challenge or replace.

### 7.5 Tuning

Thresholds, windows, maintenance hours, sensitive resources, allowlists, and the correlation window are all configuration values. They can be changed through environment variables or a local `.env` file without editing code. This makes the engine suitable for classroom experiments: change a threshold, replay a scenario, observe the coverage change.

### 7.6 Why rules first, AI second

Rules have properties that matter in security:

- They are inspectable.
- They are reproducible.
- They fail predictably.
- They can be tested.
- They do not invent evidence.

AI is useful for language, not for truth. CyberShield AI therefore uses AI to **explain** a finding that already exists, never to decide whether a finding exists. This separation is the most important architectural decision in the project.

---

## 8. The optional AI layer

### 8.1 Design constraints

- **Off by default.** The application is fully functional without any key.
- **Explicit invocation only.** AI runs when the analyst clicks "Explain with AI", never in the background.
- **Bounded input.** A limited evidence packet (default 25 events) is sent, not the entire database.
- **Strict output.** The response must match a schema; unknown or hallucinated IDs are filtered.
- **Cached.** A successful explanation is stored with the incident.
- **Fallback-safe.** Timeout, rate limit, auth failure, malformed output, or missing key all return the deterministic explanation.
- **No actions.** The AI cannot change status, delete data, or trigger a response.

### 8.2 What it does and does not do

| Does | Does not |
| --- | --- |
| Reword an incident explanation for readability | Decide whether an incident exists |
| Summarise the evidence already attached | Invent events or attackers |
| Suggest investigation questions | Execute containment or response |
| Work with any OpenAI-compatible API | Require a specific vendor |

### 8.3 Provider presets and free tiers

| Preset | Default model | Key required | Notes |
| --- | --- | --- | --- |
| Groq | `openai/gpt-oss-120b` | Yes | Free tier; roughly 30 RPM, 1,000 requests/day, 200K tokens/day at release |
| Cerebras | `gpt-oss-120b` | Yes | Free tier; limits vary |
| OpenRouter | `openrouter/free` | Yes | Free model router; limits vary |
| Google Gemini | `gemini-2.5-flash-lite` | Yes | Generous free tier; free prompts may be used to improve Google products |
| Ollama | `llama3.2` | No | Fully local; no network egress |
| Custom | User-defined | Usually | Any OpenAI-compatible endpoint |

Free-tier limits change; the table reflects the defaults shipped with v1.0.0.

### 8.4 Failure handling

The AI adapter treats every failure as a normal outcome:

- HTTP 401 → fall back, report "authentication failed".
- HTTP 429 → fall back, report "rate limited".
- Timeout → fall back, report "timed out".
- Invalid JSON or schema → fall back, report "unusable response".
- Missing key → no network call at all.

This is why the product can claim "AI optional" without an asterisk.

### 8.5 Privacy

By default, no event data leaves the machine. If a remote provider is enabled, only the bounded evidence packet for one incident is sent, at the user's explicit request. A fully local option (Ollama) is available for users who want AI without any egress.

---

## 9. Technology stack

### 9.1 Stack summary

| Layer | Technology | Version / notes |
| --- | --- | --- |
| API | FastAPI | ≥0.115, <1 |
| ASGI server | Uvicorn | ≥0.30, <1 |
| Validation | Pydantic / pydantic-settings | ≥2.7, <3 |
| ORM | SQLAlchemy | ≥2.0, <3 |
| Database | SQLite | Single file, no server |
| HTTP client | httpx | ≥0.27 |
| Uploads | python-multipart | ≥0.0.9 |
| UI | React + React DOM | 18.3.1 |
| Routing | React Router | 6.26.2 |
| Charts | Recharts | ^3.11.3 |
| Build | Vite | 5.4.2 |
| Language | TypeScript | 5.5.4 |
| Styling | Hand-written CSS | ~1,768 lines, light analyst-console theme |
| Desktop shell | PyWebView + WebView2 | Native window, browser fallback |
| Packaging | PyInstaller | One-folder Windows build |
| Tests | Python scripts + TestClient | 41 checks |
| CI | GitHub Actions | Backend tests, frontend build, desktop release |

### 9.2 Codebase size

| Area | Files | Lines |
| --- | ---: | ---: |
| Backend Python | 25 | ~4,585 |
| Frontend TypeScript/TSX | 17 | ~2,755 |
| Frontend CSS | 1 | ~1,768 |
| Test scripts | 4 | ~1,046 |

The codebase is deliberately small enough for one person to read end-to-end. That is a design goal, not an accident.

### 9.3 Why these choices

- **FastAPI** gives typed request/response models, automatic OpenAPI docs, and a small runtime.
- **SQLite** removes operational complexity and keeps the app portable; the database is a single file next to the executable.
- **SQLAlchemy** keeps persistence explicit and testable.
- **React + TypeScript** provides a maintainable, component-based UI with type safety.
- **Vite** keeps the frontend build fast and simple.
- **Recharts** covers the dashboard needs without a heavy charting framework.
- **PyWebView + WebView2** gives a native-feeling desktop window without Electron's size and memory cost.
- **PyInstaller** produces a portable Windows build that does not require Python on the target machine.

---

## 10. Security, privacy, and safety

### 10.1 Defensive-only scope

CyberShield AI contains no offensive capability. Specifically, it does not include:

- Exploit code or vulnerability weaponisation.
- Credential theft, dumping, or cracking.
- Evasion, obfuscation, or anti-forensics.
- Persistence mechanisms.
- Command-and-control.
- Destructive or disruptive actions.
- Automated response that could affect a real system.

All attack scenarios are synthetic event sequences. They describe attacker behaviour at the log level; they do not execute anything.

### 10.2 Local-first privacy

- The API binds to `127.0.0.1` by default.
- Data is stored in a local SQLite file.
- No telemetry, analytics, or crash reporting is sent anywhere.
- The only outbound traffic is an optional, user-initiated AI request.
- A local Ollama preset provides AI without network egress.

### 10.3 Input hardening

- Event type is restricted to a known enum.
- Timestamps are normalized to UTC.
- IP addresses are validated.
- Metadata key count and value length are bounded.
- Upload size and row count are bounded.
- Incident notes are length-limited and stripped.
- Evidence IDs are capped to prevent unbounded payloads.
- The SPA fallback refuses to serve API, docs, or OpenAPI paths.

### 10.4 Secrets

- AI keys are stored as `SecretStr` and never returned by the status endpoint.
- `.env` is git-ignored and is not bundled into the desktop build.
- The app works with no key at all.

### 10.5 Packaging caveats

- The Windows executable is unsigned. SmartScreen may warn on first launch. This is a distribution limitation, not a functional one; code signing requires a paid certificate.
- The portable build stores data next to the executable, so the folder should be writable and should not be placed in a read-only location.
- WebView2 is bundled with Windows 11 and current Edge; older Windows 10 systems may need the Evergreen WebView2 Runtime.

---

## 11. Who it is useful for

### 11.1 Learners and students

CyberShield AI shows the whole pipeline, not just a dashboard. A learner can:

- Read a rule and understand exactly what it detects.
- Change a threshold and see coverage change.
- Inspect evidence events behind a finding.
- Learn why correlation reduces alert volume.
- Compare deterministic and AI-generated explanations.
- Study a full-stack project with a real security domain.

### 11.2 Educators and trainers

The Scenario Lab is a ready-made teaching aid:

- Run a full-coverage attack and discuss the kill chain.
- Run a partial-coverage attack and discuss visibility gaps.
- Run the 0% scenario and discuss threshold design, allowlists, and time windows.
- Ask students to propose a rule that would catch the missed stage, then test it.
- Use the scorecard as a grading or discussion artefact.

### 11.3 Small teams and IT generalists

For a small organisation without a SIEM, CyberShield AI is not a production monitoring replacement. It is useful for:

- Learning what normalized security events look like.
- Practising triage and note-taking.
- Demonstrating security concepts to non-specialists.
- Running tabletop exercises with realistic data.
- Prototyping detection ideas before investing in a larger platform.

### 11.4 Blue teams and detection engineers

- Test rule logic in isolation with deterministic replays.
- Communicate coverage gaps to management with concrete numbers.
- Use the scenario format as a lightweight detection test harness.
- Demonstrate the difference between "we have rules" and "we have coverage".

### 11.5 Developers and portfolio reviewers

The project demonstrates:

- Backend API design with typed schemas.
- Relational data modelling and idempotent processing.
- Deterministic algorithm design.
- Frontend engineering with React and TypeScript.
- Desktop packaging and release automation.
- Testing, CI, documentation, and security-minded defaults.

### 11.6 Privacy-sensitive users

Anyone who wants to explore security operations without sending telemetry to a vendor can run the entire stack locally, with AI disabled or pointed at a local model.

---

## 12. Validation and quality

### 12.1 Test suite

| Suite | Checks | What it covers |
| --- | ---: | --- |
| `test_ai.py` | 15 | Provider presets, disabled defaults, parsing, validation, failure handling, route persistence |
| `test_phase2.py` | 11 | Normalization, rule event types, finding construction, risk scoring, severity ordering, AI fallback, API routes |
| `test_unit.py` | 11 | Health, demo load and idempotency, events, metrics, incidents, upload, findings/rules/AI status, export, JSON ingest |
| `test_scenarios.py` | 4 | Catalogue, all four replays, determinism, commit/reset |
| **Total** | **41** | **All passing** |

### 12.2 Scenario expectations as tests

The Scenario Lab is not only a UI feature. The test suite asserts that:

- All four scenarios replay successfully.
- The same scenario produces the same detections and coverage on repeated runs.
- Commit adds events and reset removes them cleanly.
- Detection results remain consistent with the declared expected outcome.

This turns the lab into a regression harness for detection quality.

### 12.3 CI/CD

GitHub Actions runs on every push and pull request:

- Backend tests, sequentially, because the integration suite recreates the database.
- Frontend type check and production build.
- A separate desktop workflow builds the Windows package and, for a `v*` tag, publishes a GitHub Release with the zip attached.

The release process is therefore reproducible and requires no manual upload.

### 12.4 Reproducibility

- Deterministic rule evaluation.
- Stable finding and incident identifiers.
- Idempotent ingestion and detection.
- Scenario replays computed from fixed event definitions.
- A demo dataset that produces a known result: 64 events → 6 findings → 6 incidents.

Anyone can clone the repository, run the tests, and obtain the same results.

---

## 13. Limitations and honest boundaries

| Limitation | Impact | Mitigation / future work |
| --- | --- | --- |
| Not an enterprise SIEM | Cannot ingest millions of events or replace a production platform | Positioned as a learning and demonstration console |
| SQLite, single node | No horizontal scale, HA, or concurrent multi-user writes | PostgreSQL option and server deployment on the roadmap |
| No live connectors | Requires JSON/CSV input or the demo dataset | Syslog, file-tail, and webhook connectors planned |
| Five rules | Limited real-world detection breadth | Sigma import and a larger rule library planned |
| Synthetic scenarios | Not captured from a real network | Clearly labelled; designed for teaching and testing |
| No RBAC or authentication | Single-user local tool | Local-only binding; auth planned for server mode |
| No response actions | Cannot contain or remediate | Intentional: defensive analysis only |
| Unsigned Windows build | SmartScreen warning | Code signing requires a paid certificate |
| Windows-only packaged app | macOS/Linux users must run from source | Cross-platform packaging on the roadmap |
| English-only UI | Limited accessibility for non-English users | Localisation planned |
| Free AI tiers change | Rate limits and models may shift | Provider-agnostic design; deterministic fallback always works |

These limitations do not undermine the project's purpose. They define it. A tool that claims to do everything usually does nothing well.

---

## 14. Roadmap

### Near term

- Add more detection rules and more scenarios, including a scenario that demonstrates a false positive.
- Add a rule editor or detection-as-code workflow with validation.
- Improve the coverage scorecard with per-rule contribution and trend history.
- Add one-click export of a scenario report.

### Medium term

- Import Sigma rules and map them to the internal event model.
- Add log connectors: syslog listener, directory watcher, and webhook ingestion.
- Add authentication and role-based access for a shared server deployment.
- Support PostgreSQL as an alternative database.
- Add a signed Windows installer and automatic update check.

### Long term

- Multi-tenant or team mode with case assignment.
- Threat-intelligence enrichment (STIX/TAXII, MITRE ATT&CK mapping).
- Detection regression benchmarking across rule versions.
- Cross-platform desktop builds.
- Optional local-model integration tuned for security explanations.

---

## 15. Getting started

### 15.1 Download the Windows app

1. Open <https://github.com/bharath609/CyberShield.ai/releases/latest>.
2. Download `CyberShieldAI-windows-x64.zip` from the **Assets** section.
3. Extract the zip and run `CyberShieldAI.exe`.
4. Keep `CyberShieldAI.exe` next to the `_internal` folder.
5. If SmartScreen appears, choose **More info → Run anyway**.

The app stores its database and logs in a `data` folder next to the executable.

### 15.2 Run from source

Requirements: Python 3.11+ and Node.js 20+.

```bash
git clone https://github.com/bharath609/CyberShield.ai.git
cd CyberShield.ai
./start.ps1
```

Or manually:

```bash
# Backend
python -m venv .venv
.venv\Scripts\activate
pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload

# Frontend
cd frontend
npm install
npm run dev
```

### 15.3 First run checklist

1. Open the dashboard.
2. Click **Load demo data**.
3. Confirm 64 events, 6 findings, and 6 incidents.
4. Open an incident and review its evidence.
5. Open **Scenario Lab** and replay all four scenarios.
6. Compare the 100% and 0% results.
7. Optionally configure an AI provider and request an explanation.

### 15.4 Run the tests

```bash
python test_ai.py
python test_phase2.py
python test_unit.py
python test_scenarios.py
```

Run them sequentially: the integration suite recreates the database.

---

## 16. How to explain the project

### 16.1 Elevator pitch (15 seconds)

> "It's a free, local security-operations console that detects attacks with transparent rules — and then proves how good those rules are by replaying attacks through the real engine, including one it completely misses."

### 16.2 Thirty-second version

> "Most security dashboards either cost a fortune or are fake. CyberShield AI runs on one laptop with no cloud and no paid services. It ingests events, detects suspicious behaviour with five deterministic rules, and groups findings into incidents you can triage. The special part is the Scenario Lab: it replays four attacks through the actual detection engine and shows coverage, blind spots, and time-to-detect. One scenario scores zero percent on purpose, because honest measurement is more useful than a perfect demo."

### 16.3 Two-minute version

1. **Problem.** Security operations is expensive and opaque; student projects are usually mock-ups.
2. **Solution.** A complete local pipeline: ingest, detect, correlate, triage, export.
3. **Differentiator.** Scenario Lab replays real attacks through the real engine and measures coverage, including a deliberate blind spot.
4. **Trust.** Deterministic rules are the source of truth; AI is optional, validated, and never decides detection.
5. **Access.** Free, MIT-licensed, portable Windows app, source available.
6. **Proof.** 41 tests, green CI, reproducible demo results.

### 16.4 Questions people will ask

**Is this a SIEM?**
No. It is a compact SOC console and teaching lab. It shares concepts with a SIEM but does not aim for enterprise scale.

**Does the AI detect attacks?**
No. Rules detect. AI only rewords an explanation on request, with validation and fallback.

**Can I use it at work?**
You can use it to learn, teach, prototype rules, and run tabletop exercises. Do not treat it as a production monitoring or response system.

**Why only five rules?**
To keep the engine understandable and the trade-offs visible. The architecture supports more rules; the Scenario Lab is designed to show what happens when coverage is incomplete.

**Why does one scenario score zero?**
To demonstrate that thresholds, allowlists, and time windows create blind spots. A tool that only shows success is not measuring anything.

**Is my data sent anywhere?**
No, by default. The app is local-only. If you enable a remote AI provider, only a bounded evidence packet for one incident is sent, on explicit request.

---

## 17. Conclusion

CyberShield AI is complete as a v1.0.0 product: a working detection pipeline, a polished analyst console, a portable desktop build, a documented API, a tested codebase, and a published release.

Its value is not that it out-scales enterprise platforms. Its value is that it makes the core of security operations **visible**: the rules, the evidence, the correlation, the trade-offs, and the gaps. The Scenario Lab turns detection quality into something you can watch, measure, and explain.

For a learner, it is a map of the field. For an educator, it is a lab bench. For a small team, it is a safe place to practise. For a reviewer, it is proof of engineering discipline. And for the public, it is a rare thing in security software: a tool that is honest about what it cannot do.

---

## Appendix A — API reference

Base path: `/api/v1`

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/demo/load` | Load the bundled demo dataset idempotently |
| GET | `/scenarios` | List the Scenario Lab catalogue |
| GET | `/scenarios/{id}/run` | Replay a scenario in memory (no writes) |
| POST | `/scenarios/{id}/commit` | Persist scenario events and correlate |
| DELETE | `/scenarios/{id}/commit` | Remove scenario events and re-run detection |
| GET | `/events` | List and filter events |
| POST | `/events` | Ingest one event or a batch |
| POST | `/events/upload` | Upload CSV or JSON events |
| GET | `/metrics/summary` | Dashboard metrics for a time range |
| GET | `/incidents` | List incidents with filters |
| GET | `/incidents/{id}` | Incident detail with findings, evidence, notes |
| PATCH | `/incidents/{id}` | Update status and/or add a note |
| GET | `/incidents/{id}/export` | Export a sanitized incident report |
| POST | `/incidents/{id}/explain` | Run the optional AI explanation |
| GET | `/findings` | List findings |
| GET | `/rules` | List detection rules and metadata |
| GET | `/ai/status` | Report AI configuration without exposing secrets |

System routes: `GET /health`, `GET /healthz`, `GET /`, `GET /docs`, `GET /openapi.json`. The packaged build also serves the React SPA and its assets.

---

## Appendix B — Scenario stage detail

### Account takeover (100%)

| Stage | Tactic | Technique | Detected | Rules |
| --- | --- | --- | --- | --- |
| Password spraying | Credential Access | T1110.003 | Yes | AUTH-002 |
| Brute force | Credential Access | T1110.001 | Yes | AUTH-001, AUTH-003 |
| Valid account session | Initial Access | T1078 | Yes | AUTH-003 |
| Privilege escalation | Privilege Escalation | T1098 | Yes | ACCESS-001 |
| Sensitive collection | Collection | T1005 | Yes | ACCESS-002 |

### Insider data grab (33%)

| Stage | Tactic | Technique | Detected | Rules |
| --- | --- | --- | --- | --- |
| Valid account access | Initial Access | T1078 | No | — |
| Sensitive collection | Collection | T1005 | Yes | ACCESS-002 |
| Non-sensitive staging | Staging | T1074 | No | — |

### Privilege escalation window (50%)

| Stage | Tactic | Technique | Detected | Rules |
| --- | --- | --- | --- | --- |
| Valid account session | Initial Access | T1078 | No | — |
| Out-of-hours escalation | Privilege Escalation | T1098 | Yes | ACCESS-001 |
| Maintenance-window grant | Privilege Escalation | T1098 | No | — |
| Sensitive collection | Collection | T1005 | Yes | ACCESS-002 |

### Low-and-slow reconnaissance (0%)

| Stage | Tactic | Technique | Detected | Rules |
| --- | --- | --- | --- | --- |
| Distributed reconnaissance | Credential Access | T1110.003 | No | — |
| Maintenance-window grant | Privilege Escalation | T1098 | No | — |
| Allowlisted data access | Collection | T1005 | No | — |

---

## Appendix C — Configuration reference

Environment variables are case-insensitive and may also be set in a local `.env` file.

### Application and storage

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_NAME` | CyberShield AI | Display name |
| `APP_VERSION` | 1.0.0 | Version string |
| `ENVIRONMENT` | local | Environment label |
| `API_PREFIX` | /api/v1 | API base path |
| `LOG_LEVEL` | INFO | Log verbosity |
| `DOCS_ENABLED` | true | Enable `/docs` and `/redoc` |
| `DATABASE_URL` | local SQLite file | Database connection |
| `UPLOAD_MAX_BYTES` | 2,000,000 | Upload size limit |
| `UPLOAD_MAX_ROWS` | 10,000 | Upload row limit |
| `MAX_METADATA_KEYS` | 20 | Metadata key limit |
| `MAX_METADATA_VALUE_LENGTH` | 512 | Metadata value limit |
| `DEMO_DATA_PATH` | bundled CSV | Demo dataset location |
| `FRONTEND_DIST` | bundled UI | Compiled React location |

### Detection and correlation

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_001_THRESHOLD` | 10 | Failures per account/source |
| `AUTH_001_WINDOW_MINUTES` | 5 | AUTH-001 window |
| `AUTH_002_ACCOUNT_THRESHOLD` | 5 | Distinct accounts per source |
| `AUTH_002_WINDOW_MINUTES` | 5 | AUTH-002 window |
| `AUTH_003_FAILURE_THRESHOLD` | 5 | Failures before a success |
| `AUTH_003_WINDOW_MINUTES` | 5 | AUTH-003 burst window |
| `AUTH_003_LOOKAHEAD_MINUTES` | 10 | Success lookahead |
| `MAINTENANCE_START_HOUR` | 2 | UTC maintenance start |
| `MAINTENANCE_END_HOUR` | 4 | UTC maintenance end |
| `SENSITIVE_RESOURCES` | finance-share,hr-records,prod-secrets | Sensitive resources |
| `RESOURCE_ALLOWLIST_JSON` | demo allowlist | Resource-to-account allowlist |
| `CORRELATION_WINDOW_MINUTES` | 60 | Incident correlation bucket |

### AI (all optional)

| Variable | Default | Purpose |
| --- | --- | --- |
| `AI_ENABLED` | false | Enable the AI layer |
| `AI_PROVIDER` | groq | Preset name |
| `AI_BASE_URL` | preset | Override endpoint |
| `AI_MODEL` | preset | Override model |
| `AI_API_KEY` | empty | Provider key (stored as a secret) |
| `AI_TIMEOUT_SECONDS` | 30 | Request timeout |
| `AI_MAX_EVIDENCE_EVENTS` | 25 | Evidence packet size |
| `AI_TEMPERATURE` | 0.2 | Sampling temperature |
| `AI_MAX_OUTPUT_TOKENS` | 700 | Output limit |
| `AI_JSON_MODE` | true | Request JSON output |
| `AI_REASONING_EFFORT` | low | Reasoning effort where supported |

---

## Appendix D — Repository map

```text
backend/
  app/
    main.py                 FastAPI app, SPA hosting, health routes
    api/routes.py           REST endpoints
    core/config.py          Typed settings, thresholds, AI presets
    core/time.py            UTC helpers and time bucketing
    db/session.py           Engine, session, schema bootstrap
    models/                 ORM tables
    rules/base.py           Rule primitives, titles, risk scoring
    schemas/                Pydantic request/response models
    services/normalization.py  Event validation and normalization
    services/detection.py   Rule evaluation, persistence, correlation
    services/scenarios.py   Scenario definitions and replay engine
    services/ai.py          Optional OpenAI-compatible explanation layer
frontend/
  src/
    pages/Dashboard.tsx     Metrics and charts
    pages/Events.tsx        Event explorer and upload
    pages/Incidents.tsx     Incident list and filters
    pages/IncidentDetail.tsx  Evidence, notes, export, AI
    pages/Rules.tsx         Rule catalogue
    pages/ScenarioLab.tsx   Replay theatre and coverage scorecard
    api/                    Typed client and models
    components/             Layout, shared UI
    index.css               Analyst-console theme
test_ai.py                  15 AI-layer checks
test_phase2.py              11 unit/integration checks
test_unit.py                11 API checks
test_scenarios.py           4 Scenario Lab checks
desktop.py                  Desktop launcher and window
CyberShieldAI.spec          PyInstaller configuration
build_app.ps1               Windows build script
start.ps1                   Source-mode launcher
docs/                        Screenshots and reports
```

---

## Appendix E — Glossary

| Term | Meaning |
| --- | --- |
| SIEM | Security Information and Event Management; central log search and correlation |
| SOC | Security Operations Centre; the team and function that monitors and responds |
| Detection rule | Logic that turns events into a finding |
| Finding | A rule hit with evidence and context |
| Incident | Correlated findings grouped for triage |
| Alert fatigue | Desensitisation caused by too many low-value alerts |
| False positive | A detection triggered by benign activity |
| False negative | Malicious activity that is not detected |
| Coverage | Share of an attack's stages with at least one detection |
| Blind spot | A stage or behaviour the rules cannot see |
| MTTD | Mean time to detect |
| Kill chain | The stages of an intrusion, from access to impact |
| MITRE ATT&CK | A public knowledge base of adversary tactics and techniques |
| Deterministic | Same input and configuration always produce the same output |
| Idempotent | Repeating an operation does not duplicate its effect |
| WebView2 | Microsoft's embedded browser runtime used by the desktop app |
| Sigma | A vendor-neutral format for writing detection rules |

---

## References

- Repository: <https://github.com/bharath609/CyberShield.ai>
- Latest release: <https://github.com/bharath609/CyberShield.ai/releases/latest>
- MITRE ATT&CK: <https://attack.mitre.org/>
- FastAPI: <https://fastapi.tiangolo.com/>
- React: <https://react.dev/>
- Vite: <https://vitejs.dev/>
- SQLAlchemy: <https://www.sqlalchemy.org/>
- PyWebView: <https://pywebview.flowrl.com/>
- PyInstaller: <https://pyinstaller.org/>
- Groq: <https://groq.com/>
- Ollama: <https://ollama.com/>
- Sigma: <https://sigmahq.io/>

---

*This report describes CyberShield AI v1.0.0. Figures such as test counts, coverage, and demo results were taken from the released codebase and verified by running the test suite and scenario replays. Free-tier AI limits are provided by the respective providers and may change.*
