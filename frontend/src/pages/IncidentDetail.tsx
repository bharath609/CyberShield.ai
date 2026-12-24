import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'

import { api } from '../api/client'
import type {
  AIExplainResponse,
  IncidentDetail as IncidentDetailType,
  IncidentStatus,
  NotificationDelivery,
  ResponseAction,
} from '../api/types'
import { MitreBadges } from '../components/MitreBadges'
import { SeverityBadge } from '../components/SeverityBadge'
import { StatusBadge } from '../components/StatusBadge'
import { ErrorNotice, Loading } from '../components/State'
import { useToast } from '../components/Toast'
import { useAuth } from '../lib/auth'
import { downloadJson, eventTypeTone, formatDate, humanize } from '../lib/format'
import { useAsync } from '../lib/useAsync'
import { notifyWorkflowChanged } from '../lib/workflow'

const TRIAGE_FLOW: IncidentStatus[] = ['new', 'reviewing', 'resolved']

const TRIAGE_HINT: Record<IncidentStatus, string> = {
  new: 'Review the evidence and start triage.',
  reviewing: 'Document your findings in a note, then resolve once handled.',
  resolved: 'Closed out. Reopen if new evidence appears.',
}

export function IncidentDetail() {
  const { incidentId = '' } = useParams()
  const { user } = useAuth()
  const { notify } = useToast()
  const { data, error, loading, reload } = useAsync<IncidentDetailType>(
    () => api.incident(incidentId),
    [incidentId],
  )

  const [note, setNote] = useState('')
  const [author, setAuthor] = useState('analyst')
  const [saving, setSaving] = useState(false)
  const [explaining, setExplaining] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [explanation, setExplanation] = useState<AIExplainResponse | null>(null)
  const [actions, setActions] = useState<ResponseAction[]>([])
  const [actionsLoading, setActionsLoading] = useState(true)
  const [responseBusy, setResponseBusy] = useState(false)
  const [deliveries, setDeliveries] = useState<NotificationDelivery[] | null>(null)

  useEffect(() => {
    setExplanation(data?.ai_explanation ?? null)
  }, [data])

  useEffect(() => {
    if (user) setAuthor(user.name || user.email)
    // Set the default note author once per signed-in identity.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.id, user?.email])

  const loadActions = useCallback(async () => {
    if (!incidentId) return
    setActionsLoading(true)
    try {
      setActions(await api.responseActions({ incident_id: incidentId }))
    } catch {
      setActions([])
    } finally {
      setActionsLoading(false)
    }
  }, [incidentId])

  useEffect(() => {
    void loadActions()
  }, [loadActions])

  const canWrite = user?.role !== 'viewer'
  const canApprove = user?.role === 'admin'

  async function refreshActions() {
    await loadActions()
    reload()
  }

  async function runPlaybooks() {
    setResponseBusy(true)
    setActionError(null)
    try {
      const created = await api.evaluatePlaybooks([data!.incident_id])
      if (created.length === 0) {
        notify('No enabled playbooks matched this incident.', 'info')
      } else if (created.some((action) => action.status === 'pending_approval')) {
        notify(
          `${created.length} response action(s) queued — admin approval required.`,
          'info',
        )
      } else {
        notify(`${created.length} response action(s) executed.`)
      }
      notifyWorkflowChanged()
      await refreshActions()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setResponseBusy(false)
    }
  }

  async function decideAction(actionId: number, decision: 'approve' | 'reject') {
    setResponseBusy(true)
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
      await refreshActions()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setResponseBusy(false)
    }
  }

  async function notifyChannels() {
    setResponseBusy(true)
    setActionError(null)
    setDeliveries(null)
    try {
      const result = await api.notifyIncident(data!.incident_id)
      setDeliveries(result)
      if (result.length === 0) {
        notify('No matching alert channels — configure one under Administration → Notifications.', 'info')
      } else {
        const delivered = result.filter((delivery) => delivery.status === 'delivered').length
        notify(`Alert sent: ${delivered} of ${result.length} channel(s) delivered.`)
      }
      await loadActions()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setResponseBusy(false)
    }
  }

  if (loading && !data) return <Loading label="Loading incident…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null

  async function updateStatus(status: IncidentStatus) {
    setSaving(true)
    setActionError(null)
    try {
      await api.updateIncident(data!.incident_id, { status })
      notify(`Incident marked ${status}.`)
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setSaving(false)
    }
  }

  async function addNote(event: React.FormEvent) {
    event.preventDefault()
    const trimmed = note.trim()
    if (!trimmed) return
    setSaving(true)
    setActionError(null)
    try {
      await api.updateIncident(data!.incident_id, { note: trimmed, author: author.trim() || 'analyst' })
      setNote('')
      notify('Note added to the incident.')
      reload()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setSaving(false)
    }
  }

  async function exportReport() {
    setActionError(null)
    try {
      const report = await api.exportIncident(data!.incident_id)
      downloadJson(`${data!.incident_id}-report.json`, report)
      notify('Incident report downloaded.')
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    }
  }

  async function refreshExplanation() {
    setExplaining(true)
    setActionError(null)
    try {
      const result = await api.explainIncident(data!.incident_id)
      setExplanation(result)
      notify(
        result.mode === 'ai'
          ? 'AI-assisted explanation generated.'
          : 'Deterministic explanation is ready.',
        result.mode === 'ai' ? 'success' : 'info',
      )
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setExplaining(false)
    }
  }

  const modeTone =
    explanation?.mode === 'ai' ? 'plum' : explanation?.mode === 'fallback' ? 'medium' : 'slate'
  const modeLabel = explanation?.mode === 'ai' ? 'AI-assisted' : explanation?.mode ?? 'deterministic'

  return (
    <div className="page">
      <div className="breadcrumb">
        <Link to="/incidents">← Incidents</Link>
      </div>

      <header className="page-header page-header--detail">
        <div>
          <div className="detail-badges">
            <SeverityBadge severity={data.severity} />
            <StatusBadge status={data.status} />
            <span className="chip chip--slate mono">{data.incident_id}</span>
          </div>
          <h1>{data.title}</h1>
          <p className="muted">
            {data.account ?? 'Unknown account'} · <span className="mono">{data.source_ip ?? 'unknown source'}</span> ·
            risk {data.risk_score.toFixed(0)} / 100
          </p>
        </div>
        <div className="header-actions">
          <button className="button button--ghost" type="button" onClick={exportReport}>
            Export JSON
          </button>
          <label className="field field--inline">
            <span>Status</span>
            <select
              value={data.status}
              disabled={saving || !canWrite}
              onChange={(event) => void updateStatus(event.target.value as IncidentStatus)}
            >
              <option value="new">New</option>
              <option value="reviewing">Reviewing</option>
              <option value="resolved">Resolved</option>
            </select>
          </label>
        </div>
      </header>

      {error ? <ErrorNotice message={error} onRetry={reload} /> : null}
      {actionError ? <ErrorNotice message={actionError} /> : null}

      <section className="panel triage-panel" aria-label="Triage workflow">
        <div className="triage-steps">
          {TRIAGE_FLOW.map((step, index) => {
            const currentIndex = TRIAGE_FLOW.indexOf(data.status)
            const isCurrent = data.status === step
            const isComplete = index < currentIndex
            return (
              <button
                key={step}
                type="button"
                className={`triage-step${isCurrent ? ' triage-step--current' : ''}${
                  isComplete ? ' triage-step--done' : ''
                }`}
                aria-current={isCurrent ? 'step' : undefined}
                disabled={saving || !canWrite || isCurrent}
                onClick={() => void updateStatus(step)}
                title={
                  canWrite && !isCurrent ? `Mark incident as ${step}` : humanize(step)
                }
              >
                <span className="triage-step-index" aria-hidden="true">
                  {isComplete ? '✓' : index + 1}
                </span>
                {humanize(step)}
              </button>
            )
          })}
        </div>
        <div className="triage-next">
          <span className="muted small">{TRIAGE_HINT[data.status]}</span>
          {canWrite ? (
            data.status === 'new' ? (
              <button
                className="button button--primary button--small"
                type="button"
                disabled={saving}
                onClick={() => void updateStatus('reviewing')}
              >
                Start triage
              </button>
            ) : data.status === 'reviewing' ? (
              <button
                className="button button--primary button--small"
                type="button"
                disabled={saving}
                onClick={() => void updateStatus('resolved')}
              >
                Resolve incident
              </button>
            ) : (
              <button
                className="button button--ghost button--small"
                type="button"
                disabled={saving}
                onClick={() => void updateStatus('new')}
              >
                Reopen incident
              </button>
            )
          ) : null}
        </div>
      </section>

      <section className="detail-grid">
        <div className="detail-main">
          {explanation ? (
            <article className="panel ai-panel">
              <div className="panel-header">
                <div>
                  <h2>Explanation</h2>
                  <p className="muted small">
                    {explanation.provider ?? 'deterministic'}
                    {explanation.model ? ` · ${explanation.model}` : ''} · generated{' '}
                    {formatDate(explanation.generated_at)}
                  </p>
                </div>
                <div className="header-actions">
                  <span className={`badge badge--${modeTone}`}>{modeLabel}</span>
                  <button
                    className="button button--ghost button--small"
                    type="button"
                    onClick={refreshExplanation}
                    disabled={explaining || !canWrite}
                  >
                    {explaining
                      ? 'Generating…'
                      : explanation.mode === 'ai'
                        ? 'Regenerate'
                        : 'Generate explanation'}
                  </button>
                </div>
              </div>

              <p className="ai-summary">{explanation.explanation.summary}</p>
              {explanation.reason ? <p className="muted small">{explanation.reason}</p> : null}

              <div className="ai-columns">
                <div>
                  <h3>Possible explanations</h3>
                  <ul className="list">
                    {explanation.explanation.possible_explanations.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3>Recommended checks</h3>
                  <ul className="list">
                    {explanation.explanation.recommended_checks.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="ai-footer">
                <span className="muted small">
                  Evidence used: {explanation.evidence_event_ids.length}
                  {explanation.evidence_truncated ? ' (truncated)' : ''}
                </span>
                <p className="muted small">{explanation.explanation.uncertainty}</p>
                <p className="warning-text">{explanation.warning}</p>
              </div>
            </article>
          ) : null}

          <article className="panel">
            <div className="panel-header">
              <div>
                <h2>Response actions</h2>
                <p className="muted small">
                  Approval-gated playbook steps. Containment is simulated unless live response is
                  explicitly enabled.
                </p>
              </div>
              <div className="header-actions">
                <button
                  className="button button--ghost button--small"
                  type="button"
                  onClick={() => void notifyChannels()}
                  disabled={responseBusy || !canWrite}
                >
                  Send alert
                </button>
                <button
                  className="button button--ghost button--small"
                  type="button"
                  onClick={() => void runPlaybooks()}
                  disabled={responseBusy || !canWrite}
                >
                  {responseBusy ? 'Working…' : 'Run playbooks'}
                </button>
              </div>
            </div>

            {deliveries ? (
              deliveries.length === 0 ? (
                <p className="muted small">
                  No matching enabled notification channels were found. Add one under
                  Administration → Notifications.
                </p>
              ) : (
                <div className="delivery-list">
                  {deliveries.map((delivery) => (
                    <div className="delivery-row" key={delivery.id}>
                      <span className={`badge badge--${delivery.status === 'delivered' ? 'teal' : 'rose'}`}>
                        {delivery.status}
                      </span>
                      <span>
                        <strong>{delivery.channel_name}</strong>{' '}
                        <span className="muted small">{delivery.detail ?? ''}</span>
                      </span>
                    </div>
                  ))}
                </div>
              )
            ) : null}

            {actionsLoading ? (
              <p className="muted">Loading response actions…</p>
            ) : actions.length === 0 ? (
              <p className="muted">
                No response actions queued for this incident. Use <strong>Run playbooks</strong> to
                evaluate enabled playbooks.
              </p>
            ) : (
              <div className="action-list">
                {actions.map((action) => (
                  <div className="action-row" key={action.id}>
                    <div className="action-main">
                      <div className="finding-tags">
                        <span className="chip chip--accent tiny mono">{humanize(action.action_type)}</span>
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
                        {action.target ? (
                          <span className="muted tiny mono">{action.target}</span>
                        ) : null}
                      </div>
                      <p className="muted tiny">
                        {action.playbook_name || 'Manual action'} · requested by {action.requested_by}
                      </p>
                      {action.result ? (
                        <p className="small action-result">
                          {typeof action.result.message === 'string'
                            ? action.result.message
                            : JSON.stringify(action.result).slice(0, 300)}
                        </p>
                      ) : null}
                      {action.error ? <p className="warning-text">{action.error}</p> : null}
                    </div>
                    {action.status === 'pending_approval' ? (
                      canApprove ? (
                        <div className="header-actions">
                          <button
                            className="button button--primary button--small"
                            type="button"
                            disabled={responseBusy}
                            onClick={() => void decideAction(action.id, 'approve')}
                          >
                            Approve
                          </button>
                          <button
                            className="button button--ghost button--small"
                            type="button"
                            disabled={responseBusy}
                            onClick={() => void decideAction(action.id, 'reject')}
                          >
                            Reject
                          </button>
                        </div>
                      ) : (
                        <span className="muted tiny">Admin approval required</span>
                      )
                    ) : action.approved_by || action.rejected_by ? (
                      <span className="muted tiny">
                        {action.approved_by ? `Approved by ${action.approved_by}` : `Rejected by ${action.rejected_by}`}
                      </span>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </article>

          <article className="panel">
            <div className="panel-header">
              <div>
                <h2>Findings</h2>
                <p className="muted small">{data.findings.length} deterministic rule hit(s)</p>
              </div>
            </div>
            <div className="finding-list">
              {data.findings.map((finding) => (
                <div className="finding" key={finding.id}>
                  <div className="finding-head">
                    <div className="finding-tags">
                      <span className="chip chip--accent mono">{finding.rule_id}</span>
                      <SeverityBadge severity={finding.severity} />
                      <span className="muted tiny">risk {finding.risk_score.toFixed(0)}</span>
                    </div>
                    <span className="muted tiny">
                      {formatDate(finding.window_start)} → {formatDate(finding.window_end)}
                    </span>
                  </div>
                  <MitreBadges
                    framework={finding.mitre_framework}
                    tactics={finding.mitre_tactics}
                    techniques={finding.mitre_techniques}
                  />
                  <p>{finding.explanation}</p>
                  <div className="finding-foot">
                    <span className="muted tiny">Observed {finding.observed_count} time(s)</span>
                    <div className="chip-row">
                      {finding.evidence_event_ids.slice(0, 8).map((eventId) => (
                        <span className="chip chip--slate mono tiny" key={eventId}>
                          {eventId}
                        </span>
                      ))}
                      {finding.evidence_event_ids.length > 8 ? (
                        <span className="muted tiny">+{finding.evidence_event_ids.length - 8} more</span>
                      ) : null}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </article>

          <article className="panel">
            <div className="panel-header">
              <div>
                <h2>Evidence events</h2>
                <p className="muted small">
                  {data.evidence_events.length} of {data.evidence_total} referenced event(s)
                  {data.evidence_truncated ? ' · truncated' : ''}
                </p>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Type</th>
                    <th>User</th>
                    <th>Source IP</th>
                    <th>Host</th>
                    <th>Resource</th>
                    <th>Status</th>
                    <th>Event ID</th>
                  </tr>
                </thead>
                <tbody>
                  {data.evidence_events.map((event) => (
                    <tr key={event.event_id}>
                      <td title={formatDate(event.timestamp)}>{formatDate(event.timestamp)}</td>
                      <td>
                        <span className={`chip chip--${eventTypeTone(event.event_type)}`}>
                          {humanize(event.event_type)}
                        </span>
                      </td>
                      <td>{event.username}</td>
                      <td className="mono">{event.source_ip}</td>
                      <td>{event.hostname}</td>
                      <td>{event.resource ?? '—'}</td>
                      <td>{event.status ?? '—'}</td>
                      <td className="mono tiny muted">{event.event_id}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </article>

          <article className="panel">
            <div className="panel-header">
              <div>
                <h2>Analyst notes</h2>
                <p className="muted small">Append-only triage log</p>
              </div>
            </div>

            {data.notes.length === 0 ? (
              <p className="muted">No notes yet.</p>
            ) : (
              <ul className="notes">
                {data.notes.map((item) => (
                  <li key={item.id}>
                    <div className="note-meta">
                      <strong>{item.author}</strong>
                      <span className="muted tiny">{formatDate(item.created_at)}</span>
                    </div>
                    <p>{item.note}</p>
                  </li>
                ))}
              </ul>
            )}

            <form className="note-form" onSubmit={addNote}>
              <label className="field">
                <span>Author</span>
                <input value={author} onChange={(event) => setAuthor(event.target.value)} maxLength={64} />
              </label>
              <label className="field field--grow">
                <span>Note</span>
                <textarea
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  maxLength={2000}
                  rows={3}
                  placeholder="What did you check? What is the conclusion?"
                />
              </label>
              <button
                className="button button--primary"
                type="submit"
                disabled={saving || !note.trim() || !canWrite}
              >
                {saving ? 'Saving…' : 'Add note'}
              </button>
            </form>
          </article>
        </div>

        <aside className="detail-side">
          <article className="panel">
            <h2>Summary</h2>
            <dl className="facts">
              <div>
                <dt>Severity</dt>
                <dd>
                  <SeverityBadge severity={data.severity} />
                </dd>
              </div>
              <div>
                <dt>Status</dt>
                <dd>
                  <StatusBadge status={data.status} />
                </dd>
              </div>
              <div>
                <dt>Risk score</dt>
                <dd>{data.risk_score.toFixed(0)} / 100</dd>
              </div>
              <div>
                <dt>Account</dt>
                <dd>{data.account ?? '—'}</dd>
              </div>
              <div>
                <dt>Source IP</dt>
                <dd className="mono">{data.source_ip ?? '—'}</dd>
              </div>
              <div>
                <dt>First seen</dt>
                <dd>{formatDate(data.first_seen)}</dd>
              </div>
              <div>
                <dt>Last seen</dt>
                <dd>{formatDate(data.last_seen)}</dd>
              </div>
              <div>
                <dt>Event types</dt>
                <dd>{data.event_types.length ? data.event_types.map(humanize).join(', ') : '—'}</dd>
              </div>
            </dl>
          </article>

          <article className="panel">
            <h2>Rules involved</h2>
            <div className="chip-row">
              {data.rule_ids.map((ruleId) => (
                <span className="chip chip--accent mono" key={ruleId}>
                  {ruleId}
                </span>
              ))}
            </div>
            <MitreBadges
              framework={data.mitre_framework}
              tactics={data.mitre_tactics}
              techniques={data.mitre_techniques}
              showTactics
            />
            <p className="muted small">
              Rules are deterministic. Changing thresholds requires a backend configuration change
              and a fresh analysis run.
            </p>
          </article>
        </aside>
      </section>
    </div>
  )
}
