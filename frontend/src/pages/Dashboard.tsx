import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

import { api } from '../api/client'
import type { AIStatus, Incident, MetricsSummary, WorkflowStatus } from '../api/types'
import { Onboarding, isSetupComplete } from '../components/Onboarding'
import { SeverityBadge } from '../components/SeverityBadge'
import { StatusBadge } from '../components/StatusBadge'
import { EmptyState, ErrorNotice, Loading } from '../components/State'
import { useToast } from '../components/Toast'
import { useAuth } from '../lib/auth'
import { formatDate, formatRelative, humanize } from '../lib/format'
import { useAsync } from '../lib/useAsync'
import { WORKFLOW_CHANGED_EVENT, notifyWorkflowChanged } from '../lib/workflow'

const SEVERITY_COLORS: Record<string, string> = {
  high: '#b03a48',
  medium: '#c08a24',
  low: '#5b7a45',
}

const SERIES_COLORS = ['#8c2f3d', '#b3522c', '#5b6b36', '#a9761f', '#46607a', '#8b8175']

const AXIS_TICK = { fill: '#6b6156', fontSize: 12 }
const GRID_STROKE = '#ece3d5'

const tooltipStyle = {
  background: '#fffdf9',
  border: '1px solid #e4dacb',
  borderRadius: 8,
  color: '#241f1b',
  boxShadow: '0 8px 24px -12px rgba(74, 57, 38, 0.45)',
}

interface DashboardData {
  metrics: MetricsSummary
  incidents: Incident[]
  ai: AIStatus
  workflow: WorkflowStatus
}

type RangeValue = 7 | 30 | 90 | 'all'

const GUIDE_KEY = 'cybershield_onboarding_dismissed_v1'

function readGuideDismissed(): boolean {
  try {
    return window.localStorage.getItem(GUIDE_KEY) === '1'
  } catch {
    return false
  }
}

function rangeStart(value: RangeValue): string | undefined {
  if (value === 'all') return '2000-01-01T00:00:00Z'
  const start = new Date()
  start.setDate(start.getDate() - value)
  return start.toISOString()
}

export function Dashboard() {
  const { user } = useAuth()
  const { notify } = useToast()
  const [range, setRange] = useState<RangeValue>('all')
  const [loadingDemo, setLoadingDemo] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [guideDismissed, setGuideDismissed] = useState(readGuideDismissed)
  const { data, error, loading, reload } = useAsync<DashboardData>(async () => {
    const [metrics, incidents, ai, workflow] = await Promise.all([
      api.metrics({ start: rangeStart(range) }),
      api.incidents({ limit: 6 }),
      api.aiStatus(),
      api.workflowStatus(),
    ])
    return { metrics, incidents, ai, workflow }
  }, [range])

  useEffect(() => {
    const onWorkflowChanged = () => reload()
    window.addEventListener(WORKFLOW_CHANGED_EVENT, onWorkflowChanged)
    return () => window.removeEventListener(WORKFLOW_CHANGED_EVENT, onWorkflowChanged)
  }, [reload])

  function dismissGuide() {
    setGuideDismissed(true)
    try {
      window.localStorage.setItem(GUIDE_KEY, '1')
    } catch {
      // Storage may be unavailable; the guide simply returns next reload.
    }
  }

  function showGuide() {
    setGuideDismissed(false)
    try {
      window.localStorage.removeItem(GUIDE_KEY)
    } catch {
      // Ignore storage failures.
    }
  }

  async function loadDemo() {
    setLoadingDemo(true)
    setActionError(null)
    try {
      const result = await api.demoLoad()
      notify(
        `Demo dataset loaded — ${result.ingestion.accepted} events accepted and ${result.detection.incidents_created} new incident(s) created.`,
      )
      // The workflow-changed event reloads this dashboard and the nav badge.
      notifyWorkflowChanged()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setLoadingDemo(false)
    }
  }

  if (loading && !data) return <Loading label="Loading security overview…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null

  const { metrics, incidents, ai, workflow } = data
  const setupDone = isSetupComplete(workflow)
  const canWrite = user?.role !== 'viewer'
  const severityData = metrics.severity_distribution.filter((item) => item.count > 0)
  const trendData = metrics.trend.map((point) => ({
    ...point,
    label: new Date(point.bucket_start).toLocaleDateString(undefined, {
      month: 'short',
      day: 'numeric',
    }),
  }))

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <p className="eyebrow">Overview</p>
          <h1>Security posture</h1>
          <p className="muted">
            {range === 'all' ? 'All recorded activity' : `Last ${range} days`} ·{' '}
            {formatDate(metrics.range_start)} → {formatDate(metrics.range_end)}
          </p>
        </div>
        <div className="header-actions">
          <label className="field field--inline">
            <span>Range</span>
            <select
              value={range}
              onChange={(event) => setRange(event.target.value === 'all' ? 'all' : (Number(event.target.value) as RangeValue))}
            >
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
              <option value="all">All time</option>
            </select>
          </label>
          {guideDismissed && !setupDone ? (
            <button className="button button--ghost" type="button" onClick={showGuide}>
              Setup guide
            </button>
          ) : null}
          <button className="button button--ghost" type="button" onClick={reload} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
          {canWrite ? (
            <button
              className="button button--primary"
              type="button"
              onClick={loadDemo}
              disabled={loadingDemo}
            >
              {loadingDemo ? 'Loading…' : metrics.demo_loaded ? 'Reload demo data' : 'Load demo data'}
            </button>
          ) : null}
        </div>
      </header>

      {error ? <ErrorNotice message={error} onRetry={reload} /> : null}
      {actionError ? <ErrorNotice message={actionError} /> : null}

      {workflow.pending_approvals > 0 ? (
        <section className="workflow-alert" role="status" aria-label="Pending approvals">
          <div>
            <strong>
              {workflow.pending_approvals} response action
              {workflow.pending_approvals === 1 ? '' : 's'} awaiting approval.
            </strong>{' '}
            <span className="muted small">
              Containment steps stay on hold until an administrator reviews them.
            </span>
          </div>
          {user?.role === 'admin' ? (
            <Link className="button button--primary button--small" to="/admin?tab=playbooks">
              Review approvals
            </Link>
          ) : (
            <span className="muted tiny">Admin approval required</span>
          )}
        </section>
      ) : null}

      {!guideDismissed ? (
        <Onboarding
          status={workflow}
          role={user?.role}
          loadingDemo={loadingDemo}
          onLoadDemo={loadDemo}
          onDismiss={dismissGuide}
        />
      ) : null}

      <section className="kpi-grid" aria-label="Key metrics">
        <Kpi label="Total events" value={metrics.total_events} detail={`${metrics.events_in_range} in range`} tone="accent" />
        <Kpi label="Open incidents" value={metrics.open_incidents} detail={`${metrics.incidents_in_range} total in range`} tone="amber" />
        <Kpi label="High severity" value={metrics.high_severity_incidents} detail="Requires triage" tone="rose" />
        <Kpi
          label="Explanation mode"
          value={ai.configured ? 'AI ready' : 'Deterministic'}
          detail={`${ai.provider} · ${ai.model}`}
          tone="plum"
          text
        />
      </section>

      <section className="grid grid--two">
        <article className="panel">
          <div className="panel-header">
            <div>
              <h2>Event volume</h2>
              <p className="muted small">Normalized events and correlated incidents per day</p>
            </div>
          </div>
          {trendData.length === 0 ? (
            <EmptyState title="No events yet">
              Load the bundled demo dataset or upload a CSV/JSON file to populate the dashboard.
            </EmptyState>
          ) : (
            <div className="chart chart--tall">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="eventsFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#8c2f3d" stopOpacity={0.32} />
                      <stop offset="100%" stopColor="#8c2f3d" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke={GRID_STROKE} strokeDasharray="4 4" vertical={false} />
                  <XAxis dataKey="label" tick={AXIS_TICK} tickLine={false} axisLine={false} />
                  <YAxis tick={AXIS_TICK} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area
                    type="monotone"
                    dataKey="events"
                    name="Events"
                    stroke="#8c2f3d"
                    strokeWidth={2}
                    fill="url(#eventsFill)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </article>

        <article className="panel">
          <div className="panel-header">
            <div>
              <h2>Incidents by severity</h2>
              <p className="muted small">Correlated findings, not raw alerts</p>
            </div>
          </div>
          {severityData.length === 0 ? (
            <EmptyState title="No incidents yet">Run detection by loading the demo dataset.</EmptyState>
          ) : (
            <div className="donut-wrap">
              <div className="chart chart--donut">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityData}
                      dataKey="count"
                      nameKey="label"
                      innerRadius="62%"
                      outerRadius="88%"
                      paddingAngle={3}
                      stroke="none"
                    >
                      {severityData.map((entry) => (
                        <Cell key={entry.label} fill={SEVERITY_COLORS[entry.label] ?? '#8b8175'} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={tooltipStyle} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <ul className="legend">
                {severityData.map((entry) => (
                  <li key={entry.label}>
                    <span
                      className="legend-swatch"
                      style={{ background: SEVERITY_COLORS[entry.label] ?? '#8b8175' }}
                    />
                    <span className="legend-label">{humanize(entry.label)}</span>
                    <span className="legend-value">{entry.count}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </article>
      </section>

      <section className="grid grid--two">
        <article className="panel">
          <div className="panel-header">
            <div>
              <h2>Event types</h2>
              <p className="muted small">Composition of ingested telemetry</p>
            </div>
          </div>
          {metrics.event_type_distribution.length === 0 ? (
            <EmptyState title="No telemetry" />
          ) : (
            <div className="chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={metrics.event_type_distribution.map((item) => ({
                    ...item,
                    label: humanize(item.label),
                  }))}
                  margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
                >
                  <CartesianGrid stroke={GRID_STROKE} strokeDasharray="4 4" vertical={false} />
                  <XAxis dataKey="label" tick={{ ...AXIS_TICK, fontSize: 11 }} tickLine={false} axisLine={false} />
                  <YAxis tick={AXIS_TICK} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(140, 47, 61, 0.05)' }} />
                  <Bar dataKey="count" name="Events" radius={[6, 6, 0, 0]}>
                    {metrics.event_type_distribution.map((entry, index) => (
                      <Cell key={entry.label} fill={SERIES_COLORS[index % SERIES_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </article>

        <article className="panel">
          <div className="panel-header">
            <div>
              <h2>Top source IPs</h2>
              <p className="muted small">Highest event volume, not a reputation score</p>
            </div>
          </div>
          {metrics.top_source_ips.length === 0 ? (
            <EmptyState title="No source activity" />
          ) : (
            <div className="chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={[...metrics.top_source_ips].reverse()}
                  layout="vertical"
                  margin={{ top: 4, right: 20, left: 24, bottom: 0 }}
                >
                  <CartesianGrid stroke={GRID_STROKE} strokeDasharray="4 4" horizontal={false} />
                  <XAxis type="number" tick={AXIS_TICK} tickLine={false} axisLine={false} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="label"
                    width={110}
                    tick={{ ...AXIS_TICK, fontSize: 11 }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(140, 47, 61, 0.05)' }} />
                  <Bar dataKey="count" name="Events" fill="#5b6b36" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </article>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2>Latest incidents</h2>
            <p className="muted small">Most recent correlated findings</p>
          </div>
          <Link className="button button--ghost" to="/incidents">
            View all
          </Link>
        </div>
        {incidents.length === 0 ? (
          <EmptyState title="No incidents yet">Load the demo dataset to run all detection rules.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Incident</th>
                  <th>Status</th>
                  <th>Account / source</th>
                  <th>Risk</th>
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
                    <td>
                      <div>{incident.account ?? '—'}</div>
                      <div className="muted tiny mono">{incident.source_ip ?? '—'}</div>
                    </td>
                    <td>{incident.risk_score.toFixed(0)}</td>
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

function Kpi({
  label,
  value,
  detail,
  tone,
  text = false,
}: {
  label: string
  value: number | string
  detail: string
  tone: 'accent' | 'amber' | 'rose' | 'plum'
  text?: boolean
}) {
  return (
    <article className={`kpi kpi--${tone}`}>
      <span className="kpi-label">{label}</span>
      <span className={`kpi-value${text ? ' kpi-value--text' : ''}`}>{value}</span>
      <span className="kpi-detail">{detail}</span>
    </article>
  )
}
