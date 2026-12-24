import { useState } from 'react'

import { api } from '../api/client'
import type { IngestResult, SecurityEvent } from '../api/types'
import { EmptyState, ErrorNotice, Loading } from '../components/State'
import { useToast } from '../components/Toast'
import { eventTypeTone, formatDate, humanize } from '../lib/format'
import { useAsync } from '../lib/useAsync'
import { notifyWorkflowChanged } from '../lib/workflow'

const CSV_TEMPLATE = [
  'event_id,timestamp,event_type,username,source_ip,hostname,resource,status,metadata',
  'upload-0001,2026-01-15T09:00:00Z,login_failed,alice,198.51.100.10,workstation-1,,failure,',
  'upload-0002,2026-01-15T09:01:00Z,login_success,alice,198.51.100.10,workstation-1,,success,',
].join('\n')

interface Filters {
  username: string
  event_type: string
  source_ip: string
}

const EMPTY_FILTERS: Filters = { username: '', event_type: '', source_ip: '' }

const EVENT_TYPES = [
  'login_failed',
  'login_success',
  'mfa_denied',
  'mfa_approved',
  'file_access',
  'privilege_change',
  'ai_prompt',
  'ai_tool_call',
  'process_start',
  'other',
]

export function Events() {
  const [draft, setDraft] = useState<Filters>(EMPTY_FILTERS)
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS)
  const [limit, setLimit] = useState(100)
  const [offset, setOffset] = useState(0)

  const { notify } = useToast()
  const [file, setFile] = useState<File | null>(null)
  const [dragActive, setDragActive] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [uploadResult, setUploadResult] = useState<IngestResult | null>(null)
  const [uploadError, setUploadError] = useState<string | null>(null)

  const { data, error, loading, reload } = useAsync<SecurityEvent[]>(
    () =>
      api.events({
        username: filters.username || undefined,
        event_type: filters.event_type || undefined,
        source_ip: filters.source_ip || undefined,
        limit,
        offset,
      }),
    [filters, limit, offset],
  )

  const events = data ?? []

  function applyFilters(event: React.FormEvent) {
    event.preventDefault()
    setFilters({ ...draft })
    setOffset(0)
  }

  function clearFilters() {
    setDraft(EMPTY_FILTERS)
    setFilters(EMPTY_FILTERS)
    setOffset(0)
  }

  async function upload(event: React.FormEvent) {
    event.preventDefault()
    if (!file) return
    setUploading(true)
    setUploadError(null)
    setUploadResult(null)
    try {
      const result = await api.upload(file)
      setUploadResult(result)
      setFile(null)
      const input = document.getElementById('event-file') as HTMLInputElement | null
      if (input) input.value = ''
      notify(
        `Upload complete — ${result.accepted} accepted, ${result.rejected} rejected, ${result.duplicates} duplicate(s).`,
        result.rejected > 0 ? 'info' : 'success',
      )
      notifyWorkflowChanged()
      reload()
    } catch (caught) {
      setUploadError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setUploading(false)
    }
  }

  function downloadTemplate() {
    const blob = new Blob([CSV_TEMPLATE], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'cybershield-upload-template.csv'
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
    notify('CSV template downloaded.', 'info')
  }

  function handleDrop(event: React.DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setDragActive(false)
    const dropped = event.dataTransfer.files?.[0]
    if (dropped) setFile(dropped)
  }

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <p className="eyebrow">Telemetry</p>
          <h1>Events</h1>
          <p className="muted">Normalized security events across all ingested sources.</p>
        </div>
        <div className="header-actions">
          <button className="button button--ghost" type="button" onClick={reload} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </header>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Upload telemetry</h2>
            <p className="muted small">
              CSV or JSON. Rows are validated individually; invalid rows are reported without
              aborting the upload.
            </p>
          </div>
        </div>
        <form onSubmit={upload}>
          <div
            className={`dropzone${dragActive ? ' dropzone--active' : ''}`}
            onDragOver={(event) => {
              event.preventDefault()
              setDragActive(true)
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
          >
            <input
              id="event-file"
              type="file"
              accept=".csv,.json,.jsonl,.ndjson,.txt,.log,text/csv,application/json,application/x-ndjson,text/plain"
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
            <span className="muted small">
              {file
                ? `Selected: ${file.name}`
                : 'Drag and drop a CSV, JSON, or JSONL file here, or choose a file.'}
            </span>
            <div className="header-actions">
              <button
                className="button button--primary"
                type="submit"
                disabled={!file || uploading}
              >
                {uploading ? 'Uploading…' : 'Upload'}
              </button>
              <button
                className="button button--ghost"
                type="button"
                onClick={downloadTemplate}
              >
                Download CSV template
              </button>
            </div>
          </div>
        </form>

        {uploadError ? <ErrorNotice message={uploadError} /> : null}
        {uploadResult ? (
          <div className="notice notice--success">
            <div>
              <strong>Upload complete.</strong> Accepted {uploadResult.accepted}, rejected{' '}
              {uploadResult.rejected}, duplicates {uploadResult.duplicates} of {uploadResult.total_rows}{' '}
              row(s).
            </div>
            {uploadResult.errors.length > 0 ? (
              <details>
                <summary>{uploadResult.errors.length} row error(s)</summary>
                <ul className="list list--compact">
                  {uploadResult.errors.map((rowError, index) => (
                    <li key={`${rowError.row}-${index}`}>
                      Row {rowError.row}
                      {rowError.field ? ` · ${rowError.field}` : ''}: {rowError.message}
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </div>
        ) : null}
      </section>

      <section className="filter-bar" aria-label="Event filters">
        <form className="filter-form" onSubmit={applyFilters}>
          <label className="field">
            <span>Username</span>
            <input
              value={draft.username}
              onChange={(event) => setDraft({ ...draft, username: event.target.value })}
              placeholder="alice"
            />
          </label>
          <label className="field">
            <span>Event type</span>
            <select
              value={draft.event_type}
              onChange={(event) => setDraft({ ...draft, event_type: event.target.value })}
            >
              <option value="">All types</option>
              {EVENT_TYPES.map((type) => (
                <option key={type} value={type}>
                  {humanize(type)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Source IP</span>
            <input
              value={draft.source_ip}
              onChange={(event) => setDraft({ ...draft, source_ip: event.target.value })}
              placeholder="192.0.2.50"
            />
          </label>
          <button className="button button--primary" type="submit">
            Apply
          </button>
          <button className="button button--ghost" type="button" onClick={clearFilters}>
            Clear
          </button>
        </form>
      </section>

      {error ? <ErrorNotice message={error} onRetry={reload} /> : null}

      <section className="panel panel--flush">
        {loading && !data ? (
          <Loading label="Loading events…" />
        ) : events.length === 0 ? (
          <EmptyState title="No events match these filters">
            Clear the filters or load the demo dataset from the dashboard.
          </EmptyState>
        ) : (
          <>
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
                  {events.map((event) => (
                    <tr key={event.id}>
                      <td>{formatDate(event.timestamp)}</td>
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
            <div className="table-footer">
              <span className="muted small">
                Showing {offset + 1}–{offset + events.length}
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
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                    <option value={250}>250</option>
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
                  disabled={events.length < limit}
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
