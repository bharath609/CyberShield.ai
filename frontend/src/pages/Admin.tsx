import { useEffect, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'

import { api } from '../api/client'
import type {
  ActionTypeInfo,
  ApiKeyCreated,
  ApiKeyRecord,
  AuditEntry,
  ConnectorInfo,
  ConnectorSyncResult,
  ConnectorTypeInfo,
  NotificationChannelInfo,
  NotificationChannelTypeInfo,
  NotificationDelivery,
  Playbook,
  ResponseAction,
  User,
  UserRole,
} from '../api/types'
import { ErrorNotice, Loading } from '../components/State'
import { useToast } from '../components/Toast'
import { useAuth } from '../lib/auth'
import { formatDate, humanize } from '../lib/format'
import { useAsync } from '../lib/useAsync'
import { notifyWorkflowChanged } from '../lib/workflow'

type Tab = 'users' | 'keys' | 'connectors' | 'playbooks' | 'alerts' | 'audit'

const TABS: { id: Tab; label: string }[] = [
  { id: 'users', label: 'Users' },
  { id: 'keys', label: 'API keys' },
  { id: 'connectors', label: 'Connectors' },
  { id: 'playbooks', label: 'Playbooks & response' },
  { id: 'alerts', label: 'Notifications' },
  { id: 'audit', label: 'Audit log' },
]

function messageOf(caught: unknown): string {
  return caught instanceof Error ? caught.message : String(caught)
}

async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // Fall through to the legacy execCommand path.
  }
  try {
    const area = document.createElement('textarea')
    area.value = text
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand('copy')
    area.remove()
    return ok
  } catch {
    return false
  }
}

function buildConfig(
  fields: string[],
  values: Record<string, string>,
): Record<string, unknown> {
  const config: Record<string, unknown> = {}
  for (const field of fields) {
    const raw = (values[field] ?? '').trim()
    if (raw === '') continue
    if (field === 'port') {
      const parsed = Number(raw)
      if (Number.isFinite(parsed)) config[field] = parsed
    } else if (field === 'use_tls') {
      config[field] = raw === 'true'
    } else if (field === 'applications') {
      config[field] = raw
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)
    } else {
      config[field] = raw
    }
  }
  return config
}

function ConfigInputs({
  fields,
  secretFields,
  values,
  onChange,
}: {
  fields: string[]
  secretFields: string[]
  values: Record<string, string>
  onChange: (next: Record<string, string>) => void
}) {
  return (
    <div className="form-grid">
      {fields.map((field) => {
        const label = humanize(field)
        const value = values[field] ?? ''
        if (field === 'use_tls') {
          return (
            <label className="field" key={field}>
              <span>{label}</span>
              <select
                value={value || 'true'}
                onChange={(event) => onChange({ ...values, [field]: event.target.value })}
              >
                <option value="true">Yes</option>
                <option value="false">No</option>
              </select>
            </label>
          )
        }
        return (
          <label className="field" key={field}>
            <span>{label}</span>
            <input
              type={secretFields.includes(field) ? 'password' : 'text'}
              value={value}
              onChange={(event) => onChange({ ...values, [field]: event.target.value })}
              placeholder={
                field === 'to_addresses'
                  ? 'soc@company.com, oncall@company.com'
                  : field === 'applications'
                    ? 'login, admin, drive'
                    : secretFields.includes(field)
                      ? 'stored on the server, never shown again'
                      : field
              }
            />
          </label>
        )
      })}
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Users                                                              */
/* ------------------------------------------------------------------ */

function UsersTab() {
  const { notify } = useToast()
  const { data, loading, error, reload } = useAsync<User[]>(() => api.users(), [])
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<UserRole>('analyst')
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [success, setSuccess] = useState<string | null>(null)

  async function createUser(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setActionError(null)
    setSuccess(null)
    try {
      await api.createUser({ email: email.trim(), name: name.trim(), password, role })
      setEmail('')
      setName('')
      setPassword('')
      setRole('analyst')
      setSuccess('User created.')
      notify('User created.')
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    } finally {
      setBusy(false)
    }
  }

  async function updateUser(userId: number, patch: { role?: UserRole; is_active?: boolean }) {
    setActionError(null)
    setSuccess(null)
    try {
      await api.updateUser(userId, patch)
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  if (loading && !data) return <Loading label="Loading users…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />

  return (
    <div className="admin-stack">
      {actionError ? <ErrorNotice message={actionError} /> : null}
      {success ? <div className="notice notice--success">{success}</div> : null}

      <section className="panel">
        <h2>Invite a user</h2>
        <p className="muted small">
          Roles: <strong>admin</strong> manages users, connectors, playbooks and approvals;{' '}
          <strong>analyst</strong> triages incidents and runs playbooks; <strong>viewer</strong> is
          read-only.
        </p>
        <form className="admin-form" onSubmit={createUser}>
          <div className="form-grid">
            <label className="field">
              <span>Email</span>
              <input
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                required
              />
            </label>
            <label className="field">
              <span>Name</span>
              <input value={name} onChange={(event) => setName(event.target.value)} />
            </label>
            <label className="field">
              <span>Temporary password</span>
              <input
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
                minLength={8}
              />
            </label>
            <label className="field">
              <span>Role</span>
              <select value={role} onChange={(event) => setRole(event.target.value as UserRole)}>
                <option value="analyst">Analyst</option>
                <option value="admin">Admin</option>
                <option value="viewer">Viewer</option>
              </select>
            </label>
          </div>
          <button className="button button--primary" type="submit" disabled={busy}>
            {busy ? 'Creating…' : 'Create user'}
          </button>
        </form>
      </section>

      <section className="panel">
        <h2>Organization users</h2>
        {!data || data.length === 0 ? (
          <p className="muted">No users yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Name</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last login</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.map((user) => (
                  <tr key={user.id}>
                    <td>{user.email}</td>
                    <td>{user.name || '—'}</td>
                    <td>
                      <select
                        value={user.role}
                        onChange={(event) =>
                          void updateUser(user.id, { role: event.target.value as UserRole })
                        }
                        aria-label={`Role for ${user.email}`}
                      >
                        <option value="admin">admin</option>
                        <option value="analyst">analyst</option>
                        <option value="viewer">viewer</option>
                      </select>
                    </td>
                    <td>
                      <span className={`badge badge--${user.is_active ? 'teal' : 'slate'}`}>
                        {user.is_active ? 'active' : 'disabled'}
                      </span>
                    </td>
                    <td>{formatDate(user.last_login_at)}</td>
                    <td>
                      <button
                        className="button button--ghost button--small"
                        type="button"
                        onClick={() => void updateUser(user.id, { is_active: !user.is_active })}
                      >
                        {user.is_active ? 'Deactivate' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* API keys                                                           */
/* ------------------------------------------------------------------ */

function ApiKeysTab() {
  const { notify } = useToast()
  const { data, loading, error, reload } = useAsync<ApiKeyRecord[]>(() => api.apiKeys(), [])
  const [name, setName] = useState('')
  const [role, setRole] = useState<UserRole>('analyst')
  const [created, setCreated] = useState<ApiKeyCreated | null>(null)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  async function createKey(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setActionError(null)
    try {
      const result = await api.createApiKey({ name: name.trim(), role })
      setCreated(result)
      setName('')
      notify('API key created — copy it now, it is shown only once.')
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    } finally {
      setBusy(false)
    }
  }

  async function revokeKey(keyId: number) {
    setActionError(null)
    try {
      await api.revokeApiKey(keyId)
      notify('API key revoked.', 'info')
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  if (loading && !data) return <Loading label="Loading API keys…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />

  return (
    <div className="admin-stack">
      {actionError ? <ErrorNotice message={actionError} /> : null}
      <p className="muted small">
        API keys authenticate automation with the <span className="mono">X-API-Key</span> header.
        The full key is shown once — store it in your secret manager.
      </p>

      {created ? (
        <section className="panel secret-panel">
          <h2>New API key: {created.record.name}</h2>
          <p className="muted small">Copy this key now. It cannot be recovered later.</p>
          <code className="secret-value">{created.api_key}</code>
          <div className="header-actions">
            <button
              className="button button--ghost button--small"
              type="button"
              onClick={() =>
                void copyToClipboard(created.api_key).then((ok) =>
                  notify(ok ? 'API key copied to clipboard.' : 'Copy failed — select the key manually.', ok ? 'success' : 'error'),
                )
              }
            >
              Copy
            </button>
            <button
              className="button button--ghost button--small"
              type="button"
              onClick={() => setCreated(null)}
            >
              Dismiss
            </button>
          </div>
        </section>
      ) : null}

      <section className="panel">
        <h2>Create an API key</h2>
        <form className="admin-form admin-form--row" onSubmit={createKey}>
          <label className="field field--grow">
            <span>Name</span>
            <input
              value={name}
              onChange={(event) => setName(event.target.value)}
              required
              placeholder="SIEM forwarder"
            />
          </label>
          <label className="field">
            <span>Role</span>
            <select value={role} onChange={(event) => setRole(event.target.value as UserRole)}>
              <option value="analyst">Analyst</option>
              <option value="admin">Admin</option>
              <option value="viewer">Viewer</option>
            </select>
          </label>
          <button className="button button--primary" type="submit" disabled={busy}>
            {busy ? 'Creating…' : 'Create key'}
          </button>
        </form>
      </section>

      <section className="panel">
        <h2>API keys</h2>
        {!data || data.length === 0 ? (
          <p className="muted">No API keys yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last used</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.map((key) => (
                  <tr key={key.id}>
                    <td>{key.name}</td>
                    <td className="mono">{key.prefix}…</td>
                    <td>{key.role}</td>
                    <td>
                      <span className={`badge badge--${key.is_active ? 'teal' : 'slate'}`}>
                        {key.is_active ? 'active' : 'revoked'}
                      </span>
                    </td>
                    <td>{formatDate(key.last_used_at)}</td>
                    <td>{formatDate(key.created_at)}</td>
                    <td>
                      {key.is_active ? (
                        <button
                          className="button button--ghost button--small"
                          type="button"
                          onClick={() => void revokeKey(key.id)}
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="muted tiny">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Connectors                                                         */
/* ------------------------------------------------------------------ */

interface ConnectorData {
  types: Record<string, ConnectorTypeInfo>
  connectors: ConnectorInfo[]
}

function ConnectorsTab() {
  const { notify } = useToast()
  const { data, loading, error, reload } = useAsync<ConnectorData>(async () => {
    const [types, connectors] = await Promise.all([api.connectorTypes(), api.connectors()])
    return { types, connectors }
  }, [])
  const [name, setName] = useState('')
  const [sourceType, setSourceType] = useState('entra')
  const [interval, setIntervalSeconds] = useState('300')
  const [enabled, setEnabled] = useState(true)
  const [values, setValues] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [syncResult, setSyncResult] = useState<ConnectorSyncResult | null>(null)
  const [secret, setSecret] = useState<{ name: string; token: string; url: string } | null>(null)

  useEffect(() => {
    setValues({})
  }, [sourceType])

  async function createConnector(event: FormEvent) {
    event.preventDefault()
    if (!data) return
    setBusy(true)
    setActionError(null)
    setSyncResult(null)
    try {
      const typeInfo = data.types[sourceType]
      const fields = typeInfo?.config_fields ?? []
      const result = await api.createConnector({
        name: name.trim(),
        source_type: sourceType,
        config: buildConfig(fields, values),
        enabled,
        sync_interval_seconds: Math.max(30, Number(interval) || 300),
      })
      if (result.ingest_token && result.ingest_url) {
        const url = result.ingest_url.startsWith('http')
          ? result.ingest_url
          : `${window.location.origin}${result.ingest_url}`
        setSecret({ name: result.connector.name, token: result.ingest_token, url })
      }
      setName('')
      setValues({})
      notify('Connector created.')
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    } finally {
      setBusy(false)
    }
  }

  async function syncConnector(connectorId: number) {
    setActionError(null)
    setSyncResult(null)
    try {
      const result = await api.syncConnector(connectorId)
      setSyncResult(result)
      notify(
        result.status === 'ok'
          ? `Sync complete — ${result.accepted} accepted, ${result.rejected} rejected.`
          : `Sync failed: ${result.error ?? 'unknown error'}`,
        result.status === 'ok' ? 'success' : 'error',
      )
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function toggleConnector(connector: ConnectorInfo) {
    setActionError(null)
    try {
      await api.updateConnector(connector.id, { enabled: !connector.enabled })
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function removeConnector(connector: ConnectorInfo) {
    if (!window.confirm(`Delete connector "${connector.name}"?`)) return
    setActionError(null)
    try {
      await api.deleteConnector(connector.id)
      notify('Connector deleted.', 'info')
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function rotateToken(connector: ConnectorInfo) {
    setActionError(null)
    try {
      const result = await api.rotateConnectorToken(connector.id)
      if (result.ingest_token && result.ingest_url) {
        const url = result.ingest_url.startsWith('http')
          ? result.ingest_url
          : `${window.location.origin}${result.ingest_url}`
        setSecret({ name: result.connector.name, token: result.ingest_token, url })
      }
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  if (loading && !data) return <Loading label="Loading connectors…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null

  const selectedType = data.types[sourceType]
  const fields = selectedType?.config_fields ?? []

  return (
    <div className="admin-stack">
      {actionError ? <ErrorNotice message={actionError} /> : null}
      {syncResult ? (
        <div className={`notice ${syncResult.status === 'ok' ? 'notice--success' : 'notice--error'}`}>
          {syncResult.status === 'ok'
            ? `Sync complete: ${syncResult.accepted} accepted, ${syncResult.duplicates} duplicates, ${syncResult.rejected} rejected.`
            : `Sync failed: ${syncResult.error ?? 'unknown error'}`}
        </div>
      ) : null}

      {secret ? (
        <section className="panel secret-panel">
          <h2>Push token for {secret.name}</h2>
          <p className="muted small">
            Send events with <span className="mono">POST</span> to this URL. The token is shown once.
          </p>
          <code className="secret-value">{secret.url}</code>
          <div className="header-actions">
            <button
              className="button button--ghost button--small"
              type="button"
              onClick={() =>
                void copyToClipboard(secret.url).then((ok) =>
                  notify(ok ? 'Webhook URL copied to clipboard.' : 'Copy failed — select the URL manually.', ok ? 'success' : 'error'),
                )
              }
            >
              Copy URL
            </button>
            <button
              className="button button--ghost button--small"
              type="button"
              onClick={() => setSecret(null)}
            >
              Dismiss
            </button>
          </div>
        </section>
      ) : null}

      <section className="panel">
        <h2>Add a live log connector</h2>
        <p className="muted small">
          Pull connectors fetch new events on demand or on a schedule; webhook connectors accept
          pushes from a log forwarder. Fetched events pass through the same normalization,
          deterministic detection, and approval-gated playbooks as manual uploads.
        </p>
        <form className="admin-form" onSubmit={createConnector}>
          <div className="form-grid">
            <label className="field">
              <span>Name</span>
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                required
                placeholder="Production Entra ID"
              />
            </label>
            <label className="field">
              <span>Source</span>
              <select value={sourceType} onChange={(event) => setSourceType(event.target.value)}>
                {Object.entries(data.types).map(([key, info]) => (
                  <option key={key} value={key}>
                    {info.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Sync interval (seconds)</span>
              <input
                type="number"
                min={30}
                value={interval}
                onChange={(event) => setIntervalSeconds(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Enabled</span>
              <select
                value={enabled ? 'true' : 'false'}
                onChange={(event) => setEnabled(event.target.value === 'true')}
              >
                <option value="true">Yes</option>
                <option value="false">No</option>
              </select>
            </label>
          </div>
          {selectedType ? <p className="muted small">{selectedType.description}</p> : null}
          {fields.length > 0 ? (
            <ConfigInputs
              fields={fields}
              secretFields={selectedType?.secret_fields ?? []}
              values={values}
              onChange={setValues}
            />
          ) : null}
          <button className="button button--primary" type="submit" disabled={busy}>
            {busy ? 'Saving…' : 'Create connector'}
          </button>
        </form>
      </section>

      <section className="panel">
        <h2>Configured connectors</h2>
        {data.connectors.length === 0 ? (
          <p className="muted">No connectors yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Last sync</th>
                  <th>Events</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.connectors.map((connector) => (
                  <tr key={connector.id}>
                    <td>
                      <strong>{connector.name}</strong>
                      {connector.last_error ? (
                        <div className="muted tiny">{connector.last_error}</div>
                      ) : null}
                    </td>
                    <td>{data.types[connector.source_type]?.label ?? connector.source_type}</td>
                    <td>
                      <span
                        className={`badge badge--${
                          !connector.enabled
                            ? 'slate'
                            : connector.last_status === 'error'
                              ? 'rose'
                              : connector.last_status === 'ok'
                                ? 'teal'
                                : 'amber'
                        }`}
                      >
                        {!connector.enabled ? 'disabled' : connector.last_status}
                      </span>
                    </td>
                    <td>{formatDate(connector.last_sync_at)}</td>
                    <td>{connector.last_event_count}</td>
                    <td>
                      <div className="header-actions">
                        {connector.source_type !== 'webhook' ? (
                          <button
                            className="button button--ghost button--small"
                            type="button"
                            onClick={() => void syncConnector(connector.id)}
                          >
                            Sync now
                          </button>
                        ) : (
                          <button
                            className="button button--ghost button--small"
                            type="button"
                            onClick={() => void rotateToken(connector)}
                          >
                            Rotate token
                          </button>
                        )}
                        <button
                          className="button button--ghost button--small"
                          type="button"
                          onClick={() => void toggleConnector(connector)}
                        >
                          {connector.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          className="button button--ghost button--small"
                          type="button"
                          onClick={() => void removeConnector(connector)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Playbooks & response actions                                       */
/* ------------------------------------------------------------------ */

interface PlaybookData {
  actionTypes: Record<string, ActionTypeInfo>
  playbooks: Playbook[]
  actions: ResponseAction[]
}

function PlaybooksTab() {
  const { user } = useAuth()
  const { notify } = useToast()
  const [pendingOnly, setPendingOnly] = useState(false)
  const { data, loading, error, reload } = useAsync<PlaybookData>(async () => {
    const [actionTypes, playbooks, actions] = await Promise.all([
      api.actionTypes(),
      api.playbooks(),
      api.responseActions({ limit: 100 }),
    ])
    return { actionTypes, playbooks, actions }
  }, [])
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [ruleIds, setRuleIds] = useState('')
  const [minSeverity, setMinSeverity] = useState('high')
  const [requiresApproval, setRequiresApproval] = useState(true)
  const [enabled, setEnabled] = useState(true)
  const [selectedActions, setSelectedActions] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  async function createPlaybook(event: FormEvent) {
    event.preventDefault()
    if (selectedActions.length === 0) {
      setActionError('Select at least one action.')
      return
    }
    setBusy(true)
    setActionError(null)
    try {
      await api.createPlaybook({
        name: name.trim(),
        description: description.trim(),
        rule_ids: ruleIds
          .split(',')
          .map((item) => item.trim().toUpperCase())
          .filter(Boolean),
        min_severity: minSeverity,
        actions: selectedActions.map((type) => ({ type, params: {} })),
        requires_approval: requiresApproval,
        enabled,
      })
      setName('')
      setDescription('')
      setRuleIds('')
      setSelectedActions([])
      notify('Playbook created.')
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    } finally {
      setBusy(false)
    }
  }

  async function togglePlaybook(playbook: Playbook) {
    setActionError(null)
    try {
      await api.updatePlaybook(playbook.id, { enabled: !playbook.enabled })
      notify(playbook.enabled ? 'Playbook disabled.' : 'Playbook enabled.', 'info')
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function removePlaybook(playbook: Playbook) {
    if (!window.confirm(`Delete playbook "${playbook.name}"?`)) return
    setActionError(null)
    try {
      await api.deletePlaybook(playbook.id)
      notify('Playbook deleted.', 'info')
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function decideAction(actionId: number, decision: 'approve' | 'reject') {
    setActionError(null)
    try {
      if (decision === 'approve') {
        await api.approveResponseAction(actionId)
        notify('Action approved and executed.')
      } else {
        await api.rejectResponseAction(actionId)
        notify('Action rejected.', 'info')
      }
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  if (loading && !data) return <Loading label="Loading playbooks…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null

  const canApprove = user?.role === 'admin'
  const pendingCount = data.actions.filter(
    (action) => action.status === 'pending_approval',
  ).length
  const visibleActions = pendingOnly
    ? data.actions.filter((action) => action.status === 'pending_approval')
    : data.actions

  return (
    <div className="admin-stack">
      {actionError ? <ErrorNotice message={actionError} /> : null}
      {pendingCount > 0 ? (
        <div className="notice notice--warn approval-banner" role="status">
          <span>
            <strong>
              {pendingCount} response action{pendingCount === 1 ? '' : 's'} awaiting approval.
            </strong>{' '}
            {canApprove
              ? 'Review each containment step below before it runs.'
              : 'An administrator must approve these before they run.'}
          </span>
          <button
            className="button button--ghost button--small"
            type="button"
            onClick={() => setPendingOnly((current) => !current)}
          >
            {pendingOnly ? 'Show all actions' : 'Show pending only'}
          </button>
        </div>
      ) : null}
      <p className="muted small">
        Playbooks match new incidents by severity and rule. Alerting and reporting run
        automatically; containment actions (disable account, revoke sessions, block IP, isolate
        host) require explicit admin approval and are simulated by default until{' '}
        <span className="mono">RESPONSE_DRY_RUN=false</span> and a response webhook are configured.
      </p>

      <section className="panel">
        <h2>Response queue</h2>
        {visibleActions.length === 0 ? (
          <p className="muted">
            {pendingOnly ? 'No actions are awaiting approval.' : 'No response actions yet.'}
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Playbook</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Result</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {visibleActions.map((action) => (
                  <tr key={action.id}>
                    <td>
                      <Link className="mono tiny" to={`/incidents/${action.incident_id}`}>
                        {action.incident_id}
                      </Link>
                    </td>
                    <td>{action.playbook_name || '—'}</td>
                    <td>
                      {data.actionTypes[action.action_type]?.label ?? humanize(action.action_type)}
                      {data.actionTypes[action.action_type]?.high_impact ? (
                        <span className="chip chip--rose tiny">containment</span>
                      ) : null}
                    </td>
                    <td className="mono tiny">{action.target ?? '—'}</td>
                    <td>
                      <span
                        className={`badge badge--${
                          action.status === 'pending_approval'
                            ? 'amber'
                            : action.status === 'failed' || action.status === 'rejected'
                              ? 'rose'
                              : 'teal'
                        }`}
                      >
                        {humanize(action.status)}
                      </span>
                    </td>
                    <td className="small">
                      {action.error
                        ? action.error
                        : action.result
                          ? JSON.stringify(action.result).slice(0, 140)
                          : '—'}
                    </td>
                    <td>
                      {action.status === 'pending_approval' ? (
                        canApprove ? (
                          <div className="header-actions">
                            <button
                              className="button button--primary button--small"
                              type="button"
                              onClick={() => void decideAction(action.id, 'approve')}
                            >
                              Approve
                            </button>
                            <button
                              className="button button--ghost button--small"
                              type="button"
                              onClick={() => void decideAction(action.id, 'reject')}
                            >
                              Reject
                            </button>
                          </div>
                        ) : (
                          <span className="muted tiny">Admin approval required</span>
                        )
                      ) : (
                        <span className="muted tiny">{action.approved_by ?? action.rejected_by ?? '—'}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <h2>Create a playbook</h2>
        <form className="admin-form" onSubmit={createPlaybook}>
          <div className="form-grid">
            <label className="field">
              <span>Name</span>
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                required
                placeholder="Contain compromised finance account"
              />
            </label>
            <label className="field">
              <span>Minimum severity</span>
              <select value={minSeverity} onChange={(event) => setMinSeverity(event.target.value)}>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <label className="field">
              <span>Rule IDs (comma separated, blank = any)</span>
              <input
                value={ruleIds}
                onChange={(event) => setRuleIds(event.target.value)}
                placeholder="AUTH-003, AI-002"
              />
            </label>
            <label className="field">
              <span>Requires approval</span>
              <select
                value={requiresApproval ? 'true' : 'false'}
                onChange={(event) => setRequiresApproval(event.target.value === 'true')}
              >
                <option value="true">Yes (recommended)</option>
                <option value="false">No — safe actions only</option>
              </select>
            </label>
          </div>
          <label className="field">
            <span>Description</span>
            <input
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              maxLength={2000}
            />
          </label>
          <fieldset className="check-grid">
            <legend>Actions</legend>
            {Object.entries(data.actionTypes).map(([type, info]) => (
              <label className="check-item" key={type}>
                <input
                  type="checkbox"
                  checked={selectedActions.includes(type)}
                  onChange={(event) =>
                    setSelectedActions((current) =>
                      event.target.checked
                        ? [...current, type]
                        : current.filter((item) => item !== type),
                    )
                  }
                />
                <span>
                  <strong>{info.label}</strong>
                  {info.high_impact ? <span className="chip chip--rose tiny">approval</span> : null}
                  <span className="muted tiny block">{info.description}</span>
                </span>
              </label>
            ))}
          </fieldset>
          <label className="check-inline">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(event) => setEnabled(event.target.checked)}
            />
            Enabled
          </label>
          <button className="button button--primary" type="submit" disabled={busy}>
            {busy ? 'Creating…' : 'Create playbook'}
          </button>
        </form>
      </section>

      <section className="panel">
        <h2>Playbooks</h2>
        {data.playbooks.length === 0 ? (
          <p className="muted">No playbooks yet.</p>
        ) : (
          <div className="playbook-list">
            {data.playbooks.map((playbook) => (
              <div className="playbook-card" key={playbook.id}>
                <div className="playbook-head">
                  <div>
                    <strong>{playbook.name}</strong>{' '}
                    {playbook.is_starter ? <span className="chip chip--slate tiny">starter</span> : null}
                    <span className={`badge badge--${playbook.enabled ? 'teal' : 'slate'}`}>
                      {playbook.enabled ? 'enabled' : 'disabled'}
                    </span>
                    <span className={`badge badge--${playbook.requires_approval ? 'amber' : 'teal'}`}>
                      {playbook.requires_approval ? 'approval required' : 'auto-run'}
                    </span>
                  </div>
                  <div className="header-actions">
                    <button
                      className="button button--ghost button--small"
                      type="button"
                      onClick={() => void togglePlaybook(playbook)}
                    >
                      {playbook.enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button
                      className="button button--ghost button--small"
                      type="button"
                      onClick={() => void removePlaybook(playbook)}
                    >
                      Delete
                    </button>
                  </div>
                </div>
                {playbook.description ? <p className="muted small">{playbook.description}</p> : null}
                <div className="chip-row">
                  <span className="muted tiny">min severity: {playbook.min_severity}</span>
                  <span className="muted tiny">
                    rules: {playbook.rule_ids.length ? playbook.rule_ids.join(', ') : 'any'}
                  </span>
                  {playbook.actions.map((action) => (
                    <span className="chip chip--accent tiny" key={`${playbook.id}-${action.type}`}>
                      {data.actionTypes[action.type]?.label ?? action.type}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Notification channels                                              */
/* ------------------------------------------------------------------ */

interface AlertsData {
  types: Record<string, NotificationChannelTypeInfo>
  channels: NotificationChannelInfo[]
  deliveries: NotificationDelivery[]
}

const CHANNEL_DEFAULTS: Record<string, Record<string, string>> = {
  email: { port: '587', use_tls: 'true' },
  slack: {},
  teams: {},
  webhook: {},
}

function AlertsTab() {
  const { notify } = useToast()
  const { data, loading, error, reload } = useAsync<AlertsData>(async () => {
    const [types, channels, deliveries] = await Promise.all([
      api.channelTypes(),
      api.channels(),
      api.deliveries(100),
    ])
    return { types, channels, deliveries }
  }, [])
  const [name, setName] = useState('')
  const [channelType, setChannelType] = useState('email')
  const [minSeverity, setMinSeverity] = useState('high')
  const [enabled, setEnabled] = useState(true)
  const [values, setValues] = useState<Record<string, string>>(CHANNEL_DEFAULTS.email)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [lastTest, setLastTest] = useState<NotificationDelivery | null>(null)

  useEffect(() => {
    setValues(CHANNEL_DEFAULTS[channelType] ?? {})
  }, [channelType])

  async function createChannel(event: FormEvent) {
    event.preventDefault()
    if (!data) return
    setBusy(true)
    setActionError(null)
    setLastTest(null)
    try {
      const fields = data.types[channelType]?.fields ?? []
      await api.createChannel({
        name: name.trim(),
        channel_type: channelType,
        config: buildConfig(fields, values),
        enabled,
        min_severity: minSeverity,
      })
      setName('')
      setValues(CHANNEL_DEFAULTS[channelType] ?? {})
      notify('Alert channel created.')
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    } finally {
      setBusy(false)
    }
  }

  async function toggleChannel(channel: NotificationChannelInfo) {
    setActionError(null)
    try {
      await api.updateChannel(channel.id, { enabled: !channel.enabled })
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function removeChannel(channel: NotificationChannelInfo) {
    if (!window.confirm(`Delete channel "${channel.name}"?`)) return
    setActionError(null)
    try {
      await api.deleteChannel(channel.id)
      notify('Alert channel deleted.', 'info')
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  async function testChannel(channel: NotificationChannelInfo) {
    setActionError(null)
    setLastTest(null)
    try {
      const delivery = await api.testChannel(channel.id)
      setLastTest(delivery)
      notify(
        delivery.status === 'delivered'
          ? `Test alert delivered via ${delivery.channel_name}.`
          : `Test alert ${delivery.status}: ${delivery.detail ?? 'no detail'}`,
        delivery.status === 'delivered' ? 'success' : 'error',
      )
      reload()
    } catch (caught) {
      setActionError(messageOf(caught))
    }
  }

  if (loading && !data) return <Loading label="Loading alert channels…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null

  const fields = data.types[channelType]?.fields ?? []

  return (
    <div className="admin-stack">
      {actionError ? <ErrorNotice message={actionError} /> : null}
      {lastTest ? (
        <div className={`notice ${lastTest.status === 'delivered' ? 'notice--success' : 'notice--error'}`}>
          Test alert {lastTest.status}: {lastTest.detail ?? 'no detail'}
        </div>
      ) : null}
      <p className="muted small">
        When a high-severity incident is created (or you click <strong>Send alert</strong> on an
        incident), matching enabled channels receive the alert. Every attempt is logged below.
      </p>

      <section className="panel">
        <h2>Add an alert channel</h2>
        <form className="admin-form" onSubmit={createChannel}>
          <div className="form-grid">
            <label className="field">
              <span>Name</span>
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                required
                placeholder="SOC Slack channel"
              />
            </label>
            <label className="field">
              <span>Type</span>
              <select value={channelType} onChange={(event) => setChannelType(event.target.value)}>
                {Object.entries(data.types).map(([key, info]) => (
                  <option key={key} value={key}>
                    {info.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Minimum severity</span>
              <select value={minSeverity} onChange={(event) => setMinSeverity(event.target.value)}>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <label className="field">
              <span>Enabled</span>
              <select
                value={enabled ? 'true' : 'false'}
                onChange={(event) => setEnabled(event.target.value === 'true')}
              >
                <option value="true">Yes</option>
                <option value="false">No</option>
              </select>
            </label>
          </div>
          <ConfigInputs
            fields={fields}
            secretFields={['password', 'token', 'secret','webhook_secret']}
            values={values}
            onChange={setValues}
          />
          <button className="button button--primary" type="submit" disabled={busy}>
            {busy ? 'Saving…' : 'Create channel'}
          </button>
        </form>
      </section>

      <section className="panel">
        <h2>Alert channels</h2>
        {data.channels.length === 0 ? (
          <p className="muted">No alert channels configured. Playbooks will log that nothing was sent.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Min severity</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.channels.map((channel) => (
                  <tr key={channel.id}>
                    <td>
                      <strong>{channel.name}</strong>
                      <div className="muted tiny mono">
                        {Object.entries(channel.config)
                          .slice(0, 2)
                          .map(([key, value]) => `${key}=${String(value).slice(0, 40)}`)
                          .join(' · ')}
                      </div>
                    </td>
                    <td>{data.types[channel.channel_type]?.label ?? channel.channel_type}</td>
                    <td>{channel.min_severity}</td>
                    <td>
                      <span className={`badge badge--${channel.enabled ? 'teal' : 'slate'}`}>
                        {channel.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </td>
                    <td>
                      <div className="header-actions">
                        <button
                          className="button button--ghost button--small"
                          type="button"
                          onClick={() => void testChannel(channel)}
                        >
                          Send test
                        </button>
                        <button
                          className="button button--ghost button--small"
                          type="button"
                          onClick={() => void toggleChannel(channel)}
                        >
                          {channel.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          className="button button--ghost button--small"
                          type="button"
                          onClick={() => void removeChannel(channel)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <h2>Delivery log</h2>
        {data.deliveries.length === 0 ? (
          <p className="muted">No alert attempts yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Channel</th>
                  <th>Incident</th>
                  <th>Subject</th>
                  <th>Status</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {data.deliveries.map((delivery) => (
                  <tr key={delivery.id}>
                    <td>{formatDate(delivery.created_at)}</td>
                    <td>{delivery.channel_name}</td>
                    <td>
                      {delivery.incident_id ? (
                        <Link className="mono tiny" to={`/incidents/${delivery.incident_id}`}>
                          {delivery.incident_id}
                        </Link>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td>{delivery.subject}</td>
                    <td>
                      <span
                        className={`badge badge--${delivery.status === 'delivered' ? 'teal' : 'rose'}`}
                      >
                        {delivery.status}
                      </span>
                    </td>
                    <td className="small">{delivery.detail ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Audit log                                                          */
/* ------------------------------------------------------------------ */

function AuditTab() {
  const { data, loading, error, reload } = useAsync<AuditEntry[]>(() => api.auditLog(200), [])
  if (loading && !data) return <Loading label="Loading audit log…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null
  return (
    <section className="panel">
      <h2>Administrative audit log</h2>
      {data.length === 0 ? (
        <p className="muted">No audit entries yet.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {data.map((entry) => (
                <tr key={entry.id}>
                  <td>{formatDate(entry.created_at)}</td>
                  <td>{entry.actor}</td>
                  <td className="mono tiny">{entry.action}</td>
                  <td>{entry.target ?? '—'}</td>
                  <td className="small">
                    {entry.detail ? JSON.stringify(entry.detail).slice(0, 160) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

/* ------------------------------------------------------------------ */
/* Page                                                               */
/* ------------------------------------------------------------------ */

export function Admin() {
  const { user, status } = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()
  const tabParam = searchParams.get('tab')
  const tab: Tab = TABS.some((item) => item.id === tabParam)
    ? (tabParam as Tab)
    : 'users'

  function selectTab(next: Tab) {
    setSearchParams({ tab: next }, { replace: true })
  }

  if (user?.role !== 'admin') {
    return (
      <div className="page">
        <header className="page-header">
          <div>
            <p className="eyebrow">Administration</p>
            <h1>Administrator access required</h1>
            <p className="muted">
              Only organization admins can manage users, connectors, playbooks, and alert channels.
            </p>
          </div>
        </header>
      </div>
    )
  }

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <p className="eyebrow">Administration</p>
          <h1>Workspace settings</h1>
          <p className="muted">
            Manage accounts, machine credentials, live log connectors, approval-gated response
            playbooks, and alert delivery.
          </p>
        </div>
      </header>

      {status?.local_mode ? (
        <div className="notice">
          Running in local single-user mode (<span className="mono">AUTH_ENABLED=false</span>).
          Set <span className="mono">AUTH_ENABLED=true</span> and a strong{' '}
          <span className="mono">AUTH_SECRET</span> to require sign-in for hosted deployments.
        </div>
      ) : null}

      <nav className="tab-bar" aria-label="Administration sections">
        {TABS.map((item) => (
          <button
            key={item.id}
            className={`tab-button${tab === item.id ? ' tab-button--active' : ''}`}
            type="button"
            onClick={() => selectTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </nav>

      {tab === 'users' ? <UsersTab /> : null}
      {tab === 'keys' ? <ApiKeysTab /> : null}
      {tab === 'connectors' ? <ConnectorsTab /> : null}
      {tab === 'playbooks' ? <PlaybooksTab /> : null}
      {tab === 'alerts' ? <AlertsTab /> : null}
      {tab === 'audit' ? <AuditTab /> : null}
    </div>
  )
}
