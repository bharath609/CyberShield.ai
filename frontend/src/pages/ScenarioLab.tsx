import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'

import { api } from '../api/client'
import type {
  ScenarioDetection,
  ScenarioInfo,
  ScenarioOutcome,
  ScenarioRun,
} from '../api/types'
import { frameworkLabel, MitreBadges } from '../components/MitreBadges'
import { SeverityBadge } from '../components/SeverityBadge'
import { EmptyState, ErrorNotice, Loading } from '../components/State'
import { eventTypeTone, humanize } from '../lib/format'
import { useAsync } from '../lib/useAsync'

type Speed = 1 | 2 | 4
type StageStatus = 'detected' | 'blind' | 'active' | 'pending'

const SPEEDS: Speed[] = [1, 2, 4]
const BASE_TICK_MS = 380

export function ScenarioLab() {
  const catalogue = useAsync<ScenarioInfo[]>(() => api.scenarios(), [])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const activeId = selectedId ?? catalogue.data?.[0]?.id ?? null

  const runState = useAsync<ScenarioRun | null>(async () => {
    if (!activeId) return null
    return api.scenarioRun(activeId)
  }, [activeId])

  const run = runState.data && runState.data.scenario.id === activeId ? runState.data : null

  const [revealed, setRevealed] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState<Speed>(2)
  const [actionBusy, setActionBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [actionNotice, setActionNotice] = useState<string | null>(null)

  // A freshly loaded run is shown complete; "Replay" rewinds it.
  useEffect(() => {
    if (!run) return
    setRevealed(run.events.length)
    setPlaying(false)
  }, [run])

  useEffect(() => {
    if (!playing || !run) return
    const timer = window.setInterval(() => {
      setRevealed((value) => Math.min(value + 1, run.events.length))
    }, BASE_TICK_MS / speed)
    return () => window.clearInterval(timer)
  }, [playing, speed, run])

  useEffect(() => {
    if (playing && run && revealed >= run.events.length) setPlaying(false)
  }, [playing, revealed, run])

  const eventIndex = useMemo(() => {
    const map = new Map<string, number>()
    if (run) for (const event of run.events) map.set(event.event_id, event.index)
    return map
  }, [run])

  const visibleEvents = useMemo(() => (run ? run.events.slice(0, revealed) : []), [run, revealed])

  const visibleDetections = useMemo(() => {
    if (!run) return []
    return run.detections.filter((detection) =>
      detection.evidence_event_ids.every(
        (eventId) => (eventIndex.get(eventId) ?? Number.POSITIVE_INFINITY) < revealed,
      ),
    )
  }, [run, revealed, eventIndex])

  const liveRuleByEvent = useMemo(() => {
    const map = new Map<string, string[]>()
    for (const detection of visibleDetections) {
      for (const eventId of detection.evidence_event_ids) {
        const rules = map.get(eventId) ?? []
        if (!rules.includes(detection.rule_id)) rules.push(detection.rule_id)
        map.set(eventId, rules)
      }
    }
    return map
  }, [visibleDetections])

  const liveStageRules = useMemo(() => {
    const map: Record<string, string[]> = {}
    for (const detection of visibleDetections) {
      for (const key of detection.stage_keys) {
        const rules = map[key] ?? []
        if (!rules.includes(detection.rule_id)) rules.push(detection.rule_id)
        map[key] = rules
      }
    }
    return map
  }, [visibleDetections])

  const visibleIncidents = useMemo(() => {
    if (!run) return []
    const ids = new Set(
      visibleDetections
        .map((detection) => detection.incident_id)
        .filter((value): value is string => Boolean(value)),
    )
    return run.incidents.filter((incident) => ids.has(incident.incident_id))
  }, [run, visibleDetections])

  if (catalogue.loading && !catalogue.data) return <Loading label="Loading the Scenario Lab…" />
  if (catalogue.error && !catalogue.data) {
    return <ErrorNotice message={catalogue.error} onRetry={catalogue.reload} />
  }
  if (!catalogue.data || catalogue.data.length === 0) {
    return (
      <div className="page">
        <EmptyState title="No scenarios available">
          The built-in scenario catalogue could not be loaded.
        </EmptyState>
      </div>
    )
  }

  const complete = Boolean(run) && revealed >= (run?.events.length ?? 0)
  const totalStages = run?.stages.length ?? 0
  const liveDetectedStages = run
    ? run.stages.filter((stage) => (liveStageRules[stage.key]?.length ?? 0) > 0).length
    : 0
  const liveCoverage = totalStages ? Math.round((100 * liveDetectedStages) / totalStages) : 0
  const liveIncidents = visibleIncidents.length
  const displayVerdict = !run
    ? 'Loading replay'
    : complete
      ? run.verdict
      : revealed === 0
        ? 'Ready to replay'
        : 'Detection in progress'
  const displayDetail = !run
    ? 'Fetching the deterministic replay.'
    : complete
      ? run.verdict_detail
      : revealed === 0
        ? 'Press Play replay to walk the intrusion event by event.'
        : `${revealed} of ${run.events.length} events replayed. Coverage updates as each piece of evidence lands.`

  const progress = run && run.events.length ? (100 * revealed) / run.events.length : 0
  const progressLabel = run ? `${revealed} / ${run.events.length} events` : '0 / 0 events'

  function togglePlay() {
    if (!run) return
    if (playing) {
      setPlaying(false)
      return
    }
    if (revealed >= run.events.length) setRevealed(0)
    setPlaying(true)
  }

  function step() {
    if (!run) return
    setPlaying(false)
    setRevealed((value) => Math.min(value + 1, run.events.length))
  }

  function skipToEnd() {
    if (!run) return
    setPlaying(false)
    setRevealed(run.events.length)
  }

  async function sendToConsole() {
    if (!activeId) return
    setActionBusy(true)
    setActionError(null)
    setActionNotice(null)
    try {
      const result = await api.commitScenario(activeId)
      runState.reload()
      setActionNotice(
        `Simulation committed: ${result.events_added} event(s) added, ${result.events_existing} already present. ` +
          `${result.incident_ids.length} incident(s) are now live in the console.`,
      )
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setActionBusy(false)
    }
  }

  async function clearSimulation() {
    if (!activeId) return
    setActionBusy(true)
    setActionError(null)
    setActionNotice(null)
    try {
      const result = await api.resetScenario(activeId)
      runState.reload()
      setActionNotice(
        `Simulation removed: ${result.events_removed} event(s) deleted. ` +
          'Detection cleaned up the related findings and incidents.',
      )
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setActionBusy(false)
    }
  }

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <p className="eyebrow">Scenario Lab · Attack Replay Theater</p>
          <h1>Watch the rules think</h1>
          <p className="muted">
            Synthetic intrusions replayed through the real deterministic engine. Every detection,
            incident and blind spot below is computed — not scripted. The sandbox writes nothing
            until you send it to the console.
          </p>
        </div>
        <div className="header-actions">
          <span className="chip chip--slate">Defensive simulation</span>
          <button
            className="button button--ghost"
            type="button"
            onClick={() => {
              catalogue.reload()
              runState.reload()
            }}
            disabled={catalogue.loading || runState.loading}
          >
            {catalogue.loading || runState.loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </header>

      {catalogue.error ? <ErrorNotice message={catalogue.error} onRetry={catalogue.reload} /> : null}
      {runState.error ? <ErrorNotice message={runState.error} onRetry={runState.reload} /> : null}
      {actionError ? <ErrorNotice message={actionError} /> : null}
      {actionNotice ? (
        <div className="notice notice--success" role="status">
          <div>{actionNotice}</div>
          {run?.committed ? (
            <button
              className="button button--ghost button--small"
              type="button"
              onClick={clearSimulation}
              disabled={actionBusy}
            >
              Remove simulation
            </button>
          ) : null}
        </div>
      ) : null}

      <section className="scenario-grid" aria-label="Scenarios">
        {catalogue.data.map((scenario) => (
          <button
            key={scenario.id}
            type="button"
            className={`scenario-card${scenario.id === activeId ? ' scenario-card--active' : ''}`}
            onClick={() => setSelectedId(scenario.id)}
            aria-pressed={scenario.id === activeId}
          >
            <div className="scenario-card-top">
              <span className={`chip chip--${outcomeTone(scenario.expected_outcome)}`}>
                {outcomeLabel(scenario.expected_outcome)}
              </span>
              <span className="muted tiny">{scenario.difficulty}</span>
            </div>
            <h2 className="scenario-title">{scenario.name}</h2>
            <p className="small muted">{scenario.tagline}</p>
            <div className="scenario-meta">
              <span>{scenario.event_count} events</span>
              <span>{scenario.stage_count} stages</span>
            </div>
            <div className="chip-row">
              {scenario.rules_exercised.length === 0 ? (
                <span className="chip chip--slate">No rule coverage — by design</span>
              ) : (
                scenario.rules_exercised.map((rule) => (
                  <span className="chip chip--slate mono" key={rule}>
                    {rule}
                  </span>
                ))
              )}
            </div>
          </button>
        ))}
      </section>

      {!run ? (
        <Loading label={runState.error ? 'Replay unavailable.' : 'Recomputing the replay…'} />
      ) : (
        <section className="lab-grid">
          <div className="lab-main">
            <article className="panel">
              <div className="panel-header">
                <div>
                  <p className="eyebrow">Live replay</p>
                  <h2>{run.scenario.name}</h2>
                  <p className="muted small">{run.scenario.tagline}</p>
                </div>
                <div className="chip-row">
                  {run.committed ? (
                    <span className="chip chip--teal">In console</span>
                  ) : (
                    <span className="chip chip--slate">Sandbox</span>
                  )}
                  <span className={`chip chip--${outcomeTone(run.expected_outcome)}`}>
                    {outcomeLabel(run.expected_outcome)}
                  </span>
                </div>
              </div>

              <div className="replay-controls">
                <button className="button button--primary" type="button" onClick={togglePlay}>
                  {playing ? '❚❚ Pause' : complete ? '▶ Replay' : revealed === 0 ? '▶ Play replay' : '▶ Resume'}
                </button>
                <button
                  className="button button--ghost"
                  type="button"
                  onClick={step}
                  disabled={playing || complete}
                >
                  Step
                </button>
                <button
                  className="button button--ghost"
                  type="button"
                  onClick={skipToEnd}
                  disabled={complete}
                >
                  Skip to end
                </button>
                <label className="field field--inline replay-speed">
                  <span>Speed</span>
                  <select
                    value={speed}
                    onChange={(event) => setSpeed(Number(event.target.value) as Speed)}
                  >
                    {SPEEDS.map((value) => (
                      <option key={value} value={value}>
                        {value}×
                      </option>
                    ))}
                  </select>
                </label>
                <div className="replay-actions">
                  {run.committed ? (
                    <button
                      className="button button--ghost"
                      type="button"
                      onClick={clearSimulation}
                      disabled={actionBusy}
                    >
                      {actionBusy ? 'Working…' : 'Remove simulation'}
                    </button>
                  ) : (
                    <button
                      className="button button--ghost"
                      type="button"
                      onClick={sendToConsole}
                      disabled={actionBusy}
                    >
                      {actionBusy ? 'Working…' : 'Send to console'}
                    </button>
                  )}
                </div>
              </div>

              <div className="replay-progress" aria-hidden="true">
                <div className="replay-bar">
                  <span style={{ width: `${progress}%` }} />
                </div>
                <div className="replay-progress-meta">
                  <span className="mono tiny">{progressLabel}</span>
                  <span className="tiny muted">{complete ? 'Replay complete' : playing ? 'Replaying…' : 'Paused'}</span>
                </div>
              </div>

              <div className="replay-counters">
                <Counter label="Events" value={`${revealed}/${run.events.length}`} />
                <Counter label="Detections" value={visibleDetections.length} tone="rose" />
                <Counter label="Incidents" value={liveIncidents} tone="amber" />
                <Counter label="Coverage" value={`${liveCoverage}%`} tone="olive" />
              </div>

              <ul className="replay-feed" aria-live="polite" aria-label="Replayed events">
                {[...visibleEvents].reverse().map((event) => {
                  const tone = eventTypeTone(event.event_type)
                  const rules = liveRuleByEvent.get(event.event_id) ?? []
                  return (
                    <li
                      key={event.event_id}
                      className={`feed-item${event.stage ? ' feed-item--attack' : ' feed-item--ambient'}${
                        rules.length ? ' feed-item--flagged' : ''
                      }`}
                    >
                      <span className={`feed-dot feed-dot--${tone}`} aria-hidden="true" />
                      <time className="feed-time mono">{clockUtc(event.timestamp)}</time>
                      <div className="feed-body">
                        <div className="feed-line">
                          <span className={`chip chip--${tone}`}>{humanize(event.event_type)}</span>
                          <strong>{event.username}</strong>
                          <span className="mono tiny muted">{event.source_ip}</span>
                          {event.resource ? (
                            <span className="tiny muted">→ {event.resource}</span>
                          ) : null}
                          {event.stage_label ? (
                            <span className="chip chip--slate">{event.stage_label}</span>
                          ) : null}
                        </div>
                        {event.narrative ? <p className="feed-note tiny muted">{event.narrative}</p> : null}
                        {rules.length ? (
                          <div className="chip-row">
                            {rules.map((rule) => (
                              <span className="chip chip--accent mono" key={rule}>
                                {rule}
                              </span>
                            ))}
                          </div>
                        ) : null}
                      </div>
                      <span className="feed-index mono tiny">#{event.index + 1}</span>
                    </li>
                  )
                })}
              </ul>
            </article>

            <section className="grid grid--two">
              <article className="panel">
                <div className="panel-header">
                  <div>
                    <h2>Detections</h2>
                    <p className="muted small">Emitted by the rule engine as evidence lands</p>
                  </div>
                  <span className="chip chip--accent mono">{visibleDetections.length}</span>
                </div>
                {visibleDetections.length === 0 ? (
                  <EmptyState
                    title={complete ? 'No detection fired' : 'Waiting for evidence'}
                  >
                    {complete
                      ? run.blind_spots.length
                        ? `Blind spots: ${run.blind_spots.join(' · ')}`
                        : 'The replay produced no findings.'
                      : 'Play the replay to watch detections appear one by one.'}
                  </EmptyState>
                ) : (
                  <div className="detection-list">
                    {visibleDetections.map((detection) => (
                      <DetectionCard
                        key={`${detection.rule_id}-${detection.window_start}-${detection.source_ip ?? 'na'}-${detection.account ?? 'na'}`}
                        detection={detection}
                        run={run}
                      />
                    ))}
                  </div>
                )}
              </article>

              <article className="panel">
                <div className="panel-header">
                  <div>
                    <h2>Correlated incidents</h2>
                    <p className="muted small">What the console would group from these findings</p>
                  </div>
                  <span className="chip chip--slate mono">{visibleIncidents.length}</span>
                </div>
                {visibleIncidents.length === 0 ? (
                  <EmptyState title={complete ? 'No incident formed' : 'No incident yet'}>
                    {complete
                      ? 'Without a finding there is nothing to correlate. That is the blind spot.'
                      : 'Incidents appear when their findings are fully replayed.'}
                  </EmptyState>
                ) : (
                  <div className="lab-incidents">
                    {visibleIncidents.map((incident) => (
                      <div className="lab-incident" key={incident.incident_id}>
                        <SeverityBadge severity={incident.severity} />
                        <div className="lab-incident-main">
                          <strong>{incident.title}</strong>
                          <span className="muted tiny">
                            {incident.account ?? 'unknown account'} ·{' '}
                            {incident.source_ip ?? 'unknown source'} ·{' '}
                            {incident.finding_count} finding(s) · risk{' '}
                            {incident.risk_score.toFixed(0)}
                          </span>
                          <div className="chip-row">
                            {incident.rule_ids.map((rule) => (
                              <span className="chip chip--slate mono" key={rule}>
                                {rule}
                              </span>
                            ))}
                          </div>
                        </div>
                        {incident.in_console ? (
                          <Link
                            className="button button--ghost button--small"
                            to={`/incidents/${incident.incident_id}`}
                          >
                            Open incident
                          </Link>
                        ) : (
                          <span className="chip chip--slate">Sandbox only</span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </article>
            </section>
          </div>

          <aside className="lab-side">
            <article className="panel lab-scorecard">
              <div className="panel-header">
                <div>
                  <h2>Coverage scorecard</h2>
                  <p className="muted small">Actual rule coverage, not expected coverage</p>
                </div>
                <span className="chip chip--slate mono">live</span>
              </div>

              <div className="coverage-wrap">
                <CoverageRing pct={liveCoverage} />
                <div>
                  <p className="coverage-verdict">{displayVerdict}</p>
                  <p className="muted small">{displayDetail}</p>
                </div>
              </div>

              <dl className="facts">
                <div>
                  <dt>Detected stages</dt>
                  <dd>
                    {liveDetectedStages} / {totalStages}
                  </dd>
                </div>
                <div>
                  <dt>Detections fired</dt>
                  <dd>{visibleDetections.length}</dd>
                </div>
                <div>
                  <dt>Incidents formed</dt>
                  <dd>{liveIncidents}</dd>
                </div>
                <div>
                  <dt>Mean time to detect</dt>
                  <dd>{formatDuration(run.mean_time_to_detect_seconds)}</dd>
                </div>
                <div>
                  <dt>False-positive events</dt>
                  <dd>{run.false_positive_events}</dd>
                </div>
                <div>
                  <dt>Design check</dt>
                  <dd>{run.matches_expectation ? 'Matches design' : 'Unexpected result'}</dd>
                </div>
              </dl>

              {complete && run.blind_spots.length ? (
                <div className="blind-list">
                  <strong>Blind spots</strong>
                  <ul className="list list--compact">
                    {run.blind_spots.map((spot) => (
                      <li key={spot}>{spot}</li>
                    ))}
                  </ul>
                  <p className="muted tiny">
                    These stages produced no finding under the current thresholds. That is a
                    tuning gap, not a scoring failure.
                  </p>
                </div>
              ) : null}
            </article>

            <article className="panel">
              <div className="panel-header">
                <div>
                  <h2>Kill-chain stages</h2>
                  <p className="muted small">Evidence mapped back to each stage</p>
                </div>
              </div>
              <ol className="stage-rail">
                {run.stages.map((stage, index) => {
                  const rules = liveStageRules[stage.key] ?? []
                  const seen = visibleEvents.some((event) => event.stage === stage.key)
                  const status: StageStatus = rules.length
                    ? 'detected'
                    : complete
                      ? 'blind'
                      : seen
                        ? 'active'
                        : 'pending'
                  return (
                    <li key={stage.key} className={`stage stage--${status}`}>
                      <span className="stage-index">{index + 1}</span>
                      <div className="stage-body">
                        <div className="stage-head">
                          <strong>{stage.label}</strong>
                          <span className={`chip chip--${stageTone(status)}`}>
                            {stageStatusLabel(status)}
                          </span>
                        </div>
                        <p className="muted tiny">
                          {frameworkLabel(stage.framework)} · {stage.tactic} ·{' '}
                          <span className="mono">{stage.technique}</span>
                        </p>
                        <p className="muted tiny">{stage.intent}</p>
                        <div className="chip-row">
                          {rules.length ? (
                            rules.map((rule) => (
                              <span className="chip chip--accent mono" key={rule}>
                                {rule}
                              </span>
                            ))
                          ) : (
                            <span className="muted tiny">No detection from this stage</span>
                          )}
                        </div>
                      </div>
                    </li>
                  )
                })}
              </ol>
            </article>

            <article className="panel">
              <p className="eyebrow">Scenario brief</p>
              <h2>{run.scenario.name}</h2>
              <p className="muted small scenario-brief">{run.scenario.narrative}</p>
              <h3>Rules exercised</h3>
              <div className="chip-row">
                {run.scenario.rules_exercised.length === 0 ? (
                  <span className="chip chip--slate">None — deliberate blind spot</span>
                ) : (
                  run.scenario.rules_exercised.map((rule) => (
                    <span className="chip chip--slate mono" key={rule}>
                      {rule}
                    </span>
                  ))
                )}
              </div>
              <p className="muted tiny scenario-brief">
                Coverage is derived by mapping each finding&apos;s evidence back to the stage it
                belongs to. A stage with no evidence hit is reported as a blind spot even when its
                events look suspicious to a human.
              </p>
            </article>
          </aside>
        </section>
      )}
    </div>
  )
}

function Counter({
  label,
  value,
  tone = 'slate',
}: {
  label: string
  value: number | string
  tone?: 'slate' | 'rose' | 'amber' | 'olive'
}) {
  return (
    <div className={`replay-counter replay-counter--${tone}`}>
      <span className="replay-counter-label">{label}</span>
      <span className="replay-counter-value">{value}</span>
    </div>
  )
}

function CoverageRing({ pct }: { pct: number }) {
  const radius = 46
  const circumference = 2 * Math.PI * radius
  const filled = (circumference * Math.min(100, Math.max(0, pct))) / 100
  const color = pct >= 100 ? 'var(--olive)' : pct >= 50 ? 'var(--gold)' : 'var(--rose)'

  return (
    <svg className="coverage-ring" viewBox="0 0 120 120" role="img" aria-label={`${pct}% coverage`}>
      <circle cx="60" cy="60" r={radius} fill="none" stroke="var(--border)" strokeWidth="10" />
      <circle
        cx="60"
        cy="60"
        r={radius}
        fill="none"
        stroke={color}
        strokeWidth="10"
        strokeLinecap="round"
        strokeDasharray={`${filled} ${circumference}`}
        transform="rotate(-90 60 60)"
      />
      <text x="60" y="58" textAnchor="middle" className="coverage-ring-value">
        {pct}%
      </text>
      <text x="60" y="76" textAnchor="middle" className="coverage-ring-label">
        coverage
      </text>
    </svg>
  )
}

function DetectionCard({ detection, run }: { detection: ScenarioDetection; run: ScenarioRun }) {
  return (
    <article className="lab-detection">
      <div className="finding-head">
        <div className="finding-tags">
          <SeverityBadge severity={detection.severity} />
          <span className="chip chip--accent mono">{detection.rule_id}</span>
          <span className="muted tiny">{detection.rule_name}</span>
        </div>
        <span className="muted tiny">risk {detection.risk_score.toFixed(0)}</span>
      </div>
      <p>{detection.explanation}</p>
      <div className="finding-foot">
        <div className="chip-row">
          {detection.stage_keys.map((key) => (
            <span className="chip chip--slate" key={key}>
              {stageLabel(run, key)}
            </span>
          ))}
          <span className="muted tiny">{detection.observed_count} observed</span>
        </div>
        {detection.incident_id ? (
          <span className="muted tiny mono">{detection.incident_id}</span>
        ) : null}
      </div>
      <MitreBadges
        framework={detection.mitre_framework}
        tactics={detection.mitre_tactics}
        techniques={detection.mitre_techniques}
      />
    </article>
  )
}

function stageLabel(run: ScenarioRun, key: string): string {
  return run.stages.find((stage) => stage.key === key)?.label ?? key
}

function stageTone(status: StageStatus): string {
  switch (status) {
    case 'detected':
      return 'teal'
    case 'blind':
      return 'rose'
    case 'active':
      return 'amber'
    default:
      return 'slate'
  }
}

function stageStatusLabel(status: StageStatus): string {
  switch (status) {
    case 'detected':
      return 'detected'
    case 'blind':
      return 'blind spot'
    case 'active':
      return 'watching'
    default:
      return 'pending'
  }
}

function outcomeTone(outcome: ScenarioOutcome): string {
  switch (outcome) {
    case 'full':
      return 'teal'
    case 'partial':
      return 'amber'
    default:
      return 'rose'
  }
}

function outcomeLabel(outcome: ScenarioOutcome): string {
  switch (outcome) {
    case 'full':
      return 'Full coverage'
    case 'partial':
      return 'Partial coverage'
    default:
      return 'Blind spot by design'
  }
}

function clockUtc(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toISOString().slice(11, 19)
}

function formatDuration(seconds: number | null): string {
  if (seconds === null || seconds === undefined) return '—'
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  const rest = seconds % 60
  return rest ? `${minutes}m ${rest}s` : `${minutes}m`
}

export default ScenarioLab
