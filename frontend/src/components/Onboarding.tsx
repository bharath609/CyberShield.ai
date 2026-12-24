import { Link } from 'react-router-dom'

import type { UserRole, WorkflowStatus } from '../api/types'

export interface SetupStep {
  key: string
  title: string
  description: string
  done: boolean
  detail: string
}

export function setupSteps(status: WorkflowStatus): SetupStep[] {
  const telemetryDone = status.events_total > 0
  const triageDone = status.incidents_total > 0 && status.incidents_reviewed > 0
  const alertingDone = status.alert_channels_enabled > 0
  const connectorDone = status.connectors_total > 0
  return [
    {
      key: 'telemetry',
      title: 'Bring in telemetry',
      description:
        'Load the bundled demo dataset or upload a CSV / JSON / JSONL export to see detections.',
      done: telemetryDone,
      detail: telemetryDone ? `${status.events_total} event(s) analyzed` : 'No events yet',
    },
    {
      key: 'triage',
      title: 'Triage an incident',
      description: 'Open a correlated incident, review its evidence, and move it out of New.',
      done: triageDone,
      detail: triageDone
        ? `${status.incidents_reviewed} of ${status.incidents_total} reviewed`
        : status.incidents_total > 0
          ? `${status.incidents_open} awaiting triage`
          : 'Waiting for detections',
    },
    {
      key: 'alerting',
      title: 'Set up alerting',
      description: 'Route high-severity alerts to email, Slack, Teams, or a webhook.',
      done: alertingDone,
      detail: alertingDone
        ? `${status.alert_channels_enabled} channel(s) enabled`
        : 'No alert channels configured',
    },
    {
      key: 'connectors',
      title: 'Connect a live source',
      description:
        'Pull from Microsoft 365, AWS CloudTrail, Google Workspace, a drop folder, or a webhook.',
      done: connectorDone,
      detail: connectorDone
        ? `${status.connectors_enabled} enabled of ${status.connectors_total}`
        : 'Demo data only',
    },
  ]
}

export function isSetupComplete(status: WorkflowStatus): boolean {
  return setupSteps(status).every((step) => step.done)
}

export function Onboarding({
  status,
  role,
  loadingDemo,
  onLoadDemo,
  onDismiss,
}: {
  status: WorkflowStatus
  role: UserRole | undefined
  loadingDemo: boolean
  onLoadDemo: () => void
  onDismiss: () => void
}) {
  const steps = setupSteps(status)
  const completed = steps.filter((step) => step.done).length
  const percent = Math.round((completed / steps.length) * 100)
  const isAdmin = role === 'admin'
  const canWrite = role !== 'viewer'
  const allDone = completed === steps.length

  if (allDone) {
    return (
      <section className="panel onboarding onboarding--done" aria-label="Workspace setup complete">
        <div className="onboarding-head">
          <div>
            <p className="eyebrow">Workspace ready</p>
            <h2>You’re all set — detection, triage, and alerting are configured.</h2>
            <p className="muted small">
              Tip: replay the Scenario Lab to validate your rules, or open Incidents to keep
              triaging new detections.
            </p>
          </div>
          <div className="header-actions">
            <Link className="button button--ghost button--small" to="/scenario-lab">
              Open Scenario Lab
            </Link>
            <button className="button button--ghost button--small" type="button" onClick={onDismiss}>
              Dismiss
            </button>
          </div>
        </div>
      </section>
    )
  }

  return (
    <section className="panel onboarding" aria-label="Getting started checklist">
      <div className="onboarding-head">
        <div>
          <p className="eyebrow">Getting started</p>
          <h2>Finish setting up your security workspace</h2>
          <p className="muted small">
            Follow these steps to go from raw telemetry to triaged incidents with alerts.
          </p>
        </div>
        <div className="onboarding-progress">
          <span className="onboarding-progress-label">
            {completed} of {steps.length} complete
          </span>
          <div
            className="onboarding-bar"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={percent}
          >
            <span style={{ width: `${percent}%` }} />
          </div>
        </div>
      </div>

      <ol className="onboarding-steps">
        {steps.map((step, index) => (
          <li
            key={step.key}
            className={`onboarding-step${step.done ? ' onboarding-step--done' : ''}`}
          >
            <span className="onboarding-step-index" aria-hidden="true">
              {step.done ? '✓' : index + 1}
            </span>
            <div className="onboarding-step-body">
              <strong>{step.title}</strong>
              <p className="muted small">{step.description}</p>
              <span className="muted tiny">{step.detail}</span>
            </div>
            <div className="onboarding-step-action">
              {step.key === 'telemetry' && !step.done ? (
                <div className="header-actions">
                  {canWrite ? (
                    <button
                      className="button button--primary button--small"
                      type="button"
                      onClick={onLoadDemo}
                      disabled={loadingDemo}
                    >
                      {loadingDemo ? 'Loading…' : 'Load demo data'}
                    </button>
                  ) : null}
                  <Link className="button button--ghost button--small" to="/events">
                    Upload events
                  </Link>
                </div>
              ) : null}
              {step.key === 'triage' && !step.done ? (
                <Link className="button button--ghost button--small" to="/incidents">
                  {status.incidents_total > 0 ? 'Open incidents' : 'View incidents'}
                </Link>
              ) : null}
              {step.key === 'alerting' && !step.done ? (
                isAdmin ? (
                  <Link className="button button--ghost button--small" to="/admin?tab=alerts">
                    Configure alerts
                  </Link>
                ) : (
                  <span className="muted tiny">Ask an admin</span>
                )
              ) : null}
              {step.key === 'connectors' && !step.done ? (
                isAdmin ? (
                  <Link className="button button--ghost button--small" to="/admin?tab=connectors">
                    Add connector
                  </Link>
                ) : (
                  <span className="muted tiny">Ask an admin</span>
                )
              ) : null}
            </div>
          </li>
        ))}
      </ol>

      <div className="onboarding-foot">
        <span className="muted tiny">
          Every step is optional — you can dismiss this guide and reopen it any time.
        </span>
        <button className="link-button small" type="button" onClick={onDismiss}>
          Dismiss guide
        </button>
      </div>
    </section>
  )
}
