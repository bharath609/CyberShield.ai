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
  const [draftQuery, setDraftQuery] = useState('')
  const [query, setQuery] = useState('')
  const [limit, setLimit] = useState(25)
  const [offset, setOffset] = useState(0)

  // Request one extra row so we know whether another page exists without
  // changing the list response shape.
  const { data, error, loading, reload } = useAsync<Incident[]>(
    () =>
      api.incidents({
        severity: severity || undefined,
        status: status || undefined,
        q: query || undefined,
        limit: limit + 1,
        offset,
      }),
    [severity, status, query, limit, offset],
  )

  const rows = data ?? []
  const incidents = rows.slice(0, limit)
  const hasMore = rows.length > limit
  const high = incidents.filter((incident) => incident.severity === 'high').length
  const open = incidents.filter((incident) => incident.status === 'new').length
  const hasFilters = Boolean(severity || status || query)

  function applySearch(event: React.FormEvent) {
    event.preventDefault()
    setQuery(draftQuery.trim())
    setOffset(0)
  }

  function clearFilters() {
    setSeverity('')
    setStatus('')
    setDraftQuery('')
    setQuery('')
    setOffset(0)
  }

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
        <form className="filter-form" onSubmit={applySearch}>
          <label className="field field--grow">
            <span>Search</span>
            <input
              value={draftQuery}
              onChange={(event) => setDraftQuery(event.target.value)}
              placeholder="Title, account, source IP, rule ID…"
              aria-label="Search incidents"
            />
          </label>
          <button className="button button--primary" type="submit">
            Search
          </button>
        </form>
        <label className="field">
          <span>Severity</span>
          <select
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value)
              setOffset(0)
            }}
          >
            <option value="">All severities</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </label>
        <label className="field">
          <span>Status</span>
          <select
            value={status}
            onChange={(event) => {
              setStatus(event.target.value)
              setOffset(0)
            }}
          >
            <option value="">All statuses</option>
            <option value="new">New</option>
            <option value="reviewing">Reviewing</option>
            <option value="resolved">Resolved</option>
          </select>
        </label>
        {hasFilters ? (
          <button className="button button--ghost button--small" type="button" onClick={clearFilters}>
            Clear filters
          </button>
        ) : null}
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
            {hasFilters
              ? 'Try a different search term or clear the filters.'
              : 'Load the demo dataset from the dashboard to run detection rules.'}
            {hasFilters ? (
              <div className="empty-actions">
                <button className="button button--ghost button--small" type="button" onClick={clearFilters}>
                  Clear filters
                </button>
              </div>
            ) : null}
          </EmptyState>
        ) : (
          <>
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
                      <td title={formatDate(incident.first_seen)}>
                        {formatRelative(incident.first_seen)}
                      </td>
                      <td title={formatDate(incident.last_seen)}>
                        {formatRelative(incident.last_seen)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="table-footer">
              <span className="muted small">
                Showing {offset + 1}–{offset + incidents.length}
              </span>
              <div className="header-actions">
                <label className="field field--inline">
                  <span>Page size</span>
                  <select
                    value={limit}
                    onChange={(event) => {
                      setLimit(Number(event.target.value))
                      setOffset(0)
                    }}
                  >
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                  </select>
                </label>
                <button
                  className="button button--ghost button--small"
                  type="button"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                >
                  Previous
                </button>
                <button
                  className="button button--ghost button--small"
                  type="button"
                  disabled={!hasMore}
                  onClick={() => setOffset(offset + limit)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  )
}
