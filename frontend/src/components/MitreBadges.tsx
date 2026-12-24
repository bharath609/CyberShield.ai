import type { MitreTechnique } from '../api/types'

export function frameworkLabel(framework: string): string {
  if (framework === 'atlas') return 'MITRE ATLAS'
  if (framework === 'mixed') return 'ATT&CK + ATLAS'
  return 'MITRE ATT&CK'
}

export function frameworkTone(framework: string): string {
  if (framework === 'atlas') return 'violet'
  if (framework === 'mixed') return 'amber'
  return 'blue'
}

export function MitreBadges({
  framework,
  tactics,
  techniques,
  showTactics = false,
}: {
  framework: string
  tactics: string[]
  techniques: MitreTechnique[]
  showTactics?: boolean
}) {
  if (!techniques.length) return null

  return (
    <div className="mitre-row">
      <span className={`chip chip--${frameworkTone(framework)}`}>{frameworkLabel(framework)}</span>
      {techniques.map((technique) => (
        <span className="chip chip--slate" key={technique.id} title={technique.name}>
          <span className="mono">{technique.id}</span>
          {technique.name ? ` · ${technique.name}` : ''}
        </span>
      ))}
      {showTactics && tactics.length ? (
        <span className="muted tiny">Tactics: {tactics.join(' · ')}</span>
      ) : null}
    </div>
  )
}
