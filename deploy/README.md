# Hosted multi-tenant deployment

CyberShield AI ships as a single container: the FastAPI backend serves both the
API and the compiled React console on port 8000. Each customer workspace
(tenant) has its own users, events, findings, incidents, connectors, playbooks,
and alert channels.

This guide covers a self-hosted single-node deployment with Docker Compose. The
database is SQLite on a persistent volume, which is sufficient for a pilot or
small team. For high availability or many concurrent writers, point
`DATABASE_URL` at a PostgreSQL-compatible database (SQLAlchemy URL) and run
behind a managed load balancer.

## Prerequisites

- Docker Engine 24+ with the Compose plugin (`docker compose version`)
- A long random `AUTH_SECRET` (never reuse the local development default)
- Optional: a domain name and TLS-terminating reverse proxy for public access

## Quick start

```bash
# 1. Generate and export a signing secret (store it safely; rotating it signs
#    every user out).
export AUTH_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"

# 2. Build and start the container.
docker compose up -d --build

# 3. Check health and open the console.
curl http://127.0.0.1:8000/healthz
# Open http://127.0.0.1:8000, choose "Create one", and register the first
# organization + admin account.
```

The compose file binds the port to `127.0.0.1` only. Put a TLS reverse proxy in
front, or change the port mapping deliberately after reading the security
checklist below.

## What the compose file sets

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_ENABLED` | `true` | Requires a bearer token or `X-API-Key` on every API request |
| `AUTH_SECRET` | required | HMAC signing key for access tokens and response webhook signatures |
| `ALLOW_PUBLIC_SIGNUP` | `true` | Lets new organizations self-register; set `false` after onboarding |
| `RESPONSE_DRY_RUN` | `true` | Containment actions are recorded as `simulated` and never call out |
| `RESPONSE_WEBHOOK_URL` | empty | Your SOAR/automation endpoint for live containment actions |
| `CONNECTOR_SYNC_ENABLED` | `true` | Background scheduler for pull connectors |
| `CONNECTOR_SYNC_INTERVAL_SECONDS` | `300` | Scheduler sweep interval |
| `NOTIFICATION_MIN_SEVERITY` | `high` | Global minimum for automatic incident alerts |
| `PUBLIC_BASE_URL` | `http://localhost:8000` | Used for clickable links in alert messages |
| `DATABASE_URL` | `sqlite:////app/data/cybershield.db` | Persistent store inside the `cybershield_data` volume |
| `AI_ENABLED` | `false` | Optional advisory explainer; detection never depends on it |

## Multi-tenant accounts and roles

- **Registration** creates an isolated tenant plus its first `admin` user.
- **Roles**: `admin` manages users, API keys, connectors, playbooks, alert
  channels, and approves containment actions. `analyst` ingests events, triages
  incidents, runs playbooks, and tests/sends alerts. `viewer` is read-only.
- **API keys** are created under Administration → API keys and authenticate with
  `X-API-Key: csk_...`. The plaintext key is shown once; only its SHA-256 hash is
  stored.
- **Isolation**: every event, finding, incident, connector, playbook, response
  action, alert channel, and delivery log is scoped by `tenant_id`.

To shut down public registration after onboarding your customers:

```bash
ALLOW_PUBLIC_SIGNUP=false docker compose up -d
```

Admins can then create additional users inside their own organization from
Administration → Users.

## Live log connectors

Configure connectors under Administration → Connectors (admin only).

| Connector | Mode | Requirements |
| --- | --- | --- |
| Microsoft Entra ID / Microsoft 365 | pull | `azure_tenant_id`, `client_id`, `client_secret`; app permission `AuditLog.Read.All` (application) |
| AWS CloudTrail | pull | `region`, `access_key_id`, `secret_access_key`, optional `session_token`; IAM permission `cloudtrail:LookupEvents` |
| Google Workspace | pull | `client_id`, `client_secret`, `refresh_token`, optional `applications` list (defaults to `login`); Admin SDK Reports read scope |
| Windows / Sysmon drop folder | pull | `directory` inside the container (mount a volume with JSON, JSONL, NDJSON, or CSV exports) |
| Webhook / log forwarder | push | Create the connector to receive a one-time ingest URL; forwarders `POST` canonical event JSON to `/api/v1/connectors/webhook/<token>` |

Pulling runs on the scheduler when `CONNECTOR_SYNC_ENABLED=true`, or immediately
with **Sync now**. Fetched records are mapped to the canonical schema, validated,
deduplicated per tenant, and passed through detection and playbooks.

For the Sysmon drop-folder connector, mount a host directory and point the
connector at it, for example:

```yaml
    volumes:
      - cybershield_data:/app/data
      - /var/log/sysmon-export:/var/log/sysmon-export:ro
```

then set `directory` to `/var/log/sysmon-export`.

## Alerts

Add one or more channels under Administration → Notifications:

- **Email (SMTP)**: `host`, `port`, `use_tls`, optional `username`/`password`,
  `from_address`, `to_addresses` (comma separated).
- **Slack / Teams**: incoming `webhook_url`.
- **Generic webhook**: `url`; receives `{"subject", "body", "text", "incident"}`.

High-severity incidents notify matching enabled channels automatically through
the starter alert playbook or any custom playbook with **Send alert**. Analysts
can also press **Send alert** on an incident. Every attempt is recorded in the
delivery log; secrets are masked in API responses.

## Automated response playbooks

Starter playbooks are seeded per tenant:

1. **Alert on high-severity incidents** — sends alerts and stores a report
   snapshot (auto-run).
2. **Contain suspected compromised identity** — requests disable account and
   revoke sessions for takeover/MFA/AI-agent rules (approval required).
3. **Contain malicious AI agent activity** — requests block source IP and a
   report snapshot (approval required).

Containment actions are **always simulated by default** (`status: simulated`).
To go live, set `RESPONSE_DRY_RUN=false` and `RESPONSE_WEBHOOK_URL` to your SOAR
/ identity / firewall automation endpoint. Each approved action is sent as
signed JSON:

- Header `X-CyberShield-Signature: sha256=<HMAC-SHA256 of the raw body using AUTH_SECRET>`
- Body includes `action`, `target`, `incident`, `parameters`, `requested_by`,
  `approved_by`, `actor`, and `timestamp`.

Verify the signature and idempotency on the receiving side. The webhook is
never called while dry-run is enabled, and every action requires an admin
approval in the console.

## Operations

- **Backups**: back up the `cybershield_data` Docker volume (contains
  `cybershield.db`). Stop the container or use SQLite online backup for a
  consistent snapshot.
- **Upgrades**: `docker compose build --pull && docker compose up -d`. Schema
  migrations are additive and idempotent on startup; existing SQLite data is
  preserved and upgraded in place.
- **Logs**: `docker compose logs -f cybershield`.
- **Health**: `GET /healthz` (liveness) and `GET /health`.
- **Scaling**: run one replica per SQLite volume. Multiple replicas require a
  shared database and shared connector state, and connector scheduling should
  run on a single worker. The remote pull connectors work at any scale; the
  local `sysmon_file` connector reads the container filesystem.

## Security checklist before exposing the instance

- [ ] `AUTH_SECRET` is long, random, unique per deployment, and stored in a
      secret manager (not in `.env.example` or git).
- [ ] `AUTH_ENABLED=true` (the compose file sets it; startup logs a warning if
      the default secret is still in use).
- [ ] `ALLOW_PUBLIC_SIGNUP=false` once your organizations are onboarded.
- [ ] TLS is terminated by a reverse proxy or load balancer; only the proxy is
      publicly reachable.
- [ ] `RESPONSE_DRY_RUN=true` until your response webhook is implemented,
      signature-verified, and tested in a lab.
- [ ] Alert channel and connector secrets are entered through the admin UI and
      never committed to the repository.
- [ ] Backups of the data volume are scheduled and restore-tested.
- [ ] The optional AI explainer stays off unless your data-handling policy
      allows sending incident summaries to the chosen provider.
