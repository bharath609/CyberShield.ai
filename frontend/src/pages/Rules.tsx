import { api } from '../api/client'
import type { AIStatus, RuleInfo } from '../api/types'
import { MitreBadges } from '../components/MitreBadges'
import { ErrorNotice, Loading } from '../components/State'
import { humanize } from '../lib/format'
import { useAsync } from '../lib/useAsync'

interface RulesData {
  rules: RuleInfo[]
  ai: AIStatus
}

export function Rules() {
  const { data, error, loading, reload } = useAsync<RulesData>(async () => {
    const [rules, ai] = await Promise.all([api.rules(), api.aiStatus()])
    return { rules, ai }
  }, [])

  if (loading && !data) return <Loading label="Loading detection rules…" />
  if (error && !data) return <ErrorNotice message={error} onRetry={reload} />
  if (!data) return null

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <p className="eyebrow">Detection</p>
          <h1>Rules &amp; explanation mode</h1>
          <p className="muted">
            Rules are deterministic and auditable — including the AI-era pack for MFA fatigue,
            impossible travel, bulk collection, and AI agent abuse. Each rule maps to MITRE
            ATT&amp;CK or MITRE ATLAS. AI is an optional explanation layer only.
          </p>
        </div>
        <div className="header-actions">
          <button className="button button--ghost" type="button" onClick={reload} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </header>

      {error ? <ErrorNotice message={error} onRetry={reload} /> : null}

      <section className={`panel ai-status ${data.ai.configured ? 'ai-status--on' : ''}`}>
        <div>
          <p className="eyebrow">Explanation layer</p>
          <h2>{data.ai.configured ? 'AI provider configured' : 'Deterministic mode only'}</h2>
          <p className="muted">{data.ai.detail}</p>
        </div>
        <dl className="facts facts--row">
          <div>
            <dt>Provider</dt>
            <dd>{data.ai.provider}</dd>
          </div>
          <div>
            <dt>Model</dt>
            <dd>{data.ai.model}</dd>
          </div>
          <div>
            <dt>State</dt>
            <dd>
              <span className={`badge badge--${data.ai.configured ? 'plum' : 'slate'}`}>
                {data.ai.configured ? 'available' : 'off'}
              </span>
            </dd>
          </div>
        </dl>
        <p className="muted small">
          When configured, the AI rephrases the rule-derived evidence into a structured,
          schema-validated explanation. It cannot raise or lower severity, and it never
          triggers a response action. Provider failures automatically fall back to the
          deterministic summary.
        </p>
        <p className="muted small">
          Endpoint: <span className="mono">{data.ai.base_url ?? 'not set'}</span>
          {data.ai.free_tier ? ` · ${data.ai.free_tier}` : ''}
        </p>
      </section>

      <section className="rule-grid">
        {data.rules.map((rule) => (
          <article className="panel rule-card" key={rule.rule_id}>
            <div className="rule-head">
              <span className="chip chip--accent mono">{rule.rule_id}</span>
              <div className="chip-row">
                {rule.event_types.map((eventType) => (
                  <span className="chip chip--slate" key={eventType}>
                    {humanize(eventType)}
                  </span>
                ))}
              </div>
            </div>
            <h2>{rule.title}</h2>
            <MitreBadges
              framework={rule.framework}
              tactics={rule.tactics}
              techniques={rule.techniques}
              showTactics
            />
            <h3>Investigation checks</h3>
            <ul className="list">
              {rule.investigation_checks.map((check) => (
                <li key={check}>{check}</li>
              ))}
            </ul>
          </article>
        ))}
      </section>
    </div>
  )
}
