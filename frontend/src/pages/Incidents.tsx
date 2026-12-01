import { useState } from 'react'
import { Link } from 'react-router-dom'

import { api } from '../api/client'
import type { Incident } from '../api/types'
import { SeverityBadge } from '../components/SeverityBadge'
import { StatusBadge } from '../components/StatusBadge'
import { EmptyState, ErrorNotice, Loading } from '../components/State'
import { formatDate, formatRelative } from '../lib/format'
import { useAsync } from '../lib/useAsync'

export function Incidents() {
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const { data, error, loading, reload } = useAsync<Incident[]>(
    () => api.incidents({ severity: severity || undefined, status: status || undefined, limit: 200 }),
    [severity, status],
  )

  const incidents = data ?? []
  const high = incidents.filter((incident) => incident.severity === 'high').length
  const open = incidents.filter((incident) => incident.status === 'new').length

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <p className="eyebrow">Triage</p>
          <h1>Incidents</h1>
          <p className="muted">Correlated groups of deterministic rule findings.</p>
        </div>
        <div className="header-actions">
          <button className="button button--ghost" type="button" onClick={reload} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </header>

      {error ? <ErrorNotice message={error} onRetry={reload} /> : null}

      <section className="filter-bar" aria-label="Incident filters">
        <label className="field">
          <span>Severity</span>
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All severities</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </label>
        <label className="field">
          <span>Status</span>
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All statuses</option>
            <option value="new">New</option>
            <option value="reviewing">Reviewing</option>
            <option value="resolved">Resolved</option>
          </select>
        </label>
        <div className="filter-summary">
          <span>{incidents.length} shown</span>
          <span className="dot dot--rose" aria-hidden="true" /> {high} high
          <span className="dot dot--amber" aria-hidden="true" /> {open} open
        </div>
      </section>

      <section className="panel panel--flush">
        {loading && !data ? (
          <Loading label="Loading incidents…" />
        ) : incidents.length === 0 ? (
          <EmptyState title="No incidents match these filters">
            Load the demo dataset from the dashboard, or clear the filters.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Incident</th>
                  <th>Status</th>
                  <th>Account</th>
                  <th>Source IP</th>
                  <th>Findings</th>
                  <th>Risk</th>
                  <th>First seen</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((incident) => (
                  <tr key={incident.incident_id}>
                    <td>
                      <SeverityBadge severity={incident.severity} />
                    </td>
                    <td className="cell-title">
                      <Link className="table-link" to={`/incidents/${incident.incident_id}`}>
                        {incident.title}
                      </Link>
                      <div className="muted tiny">{incident.rule_ids.join(' · ')}</div>
                    </td>
                    <td>
                      <StatusBadge status={incident.status} />
                    </td>
                    <td>{incident.account ?? '—'}</td>
                    <td className="mono">{incident.source_ip ?? '—'}</td>
                    <td>{incident.finding_count}</td>
                    <td>{incident.risk_score.toFixed(0)}</td>
                    <td title={formatDate(incident.first_seen)}>{formatRelative(incident.first_seen)}</td>
                    <td title={formatDate(incident.last_seen)}>{formatRelative(incident.last_seen)}</td>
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
