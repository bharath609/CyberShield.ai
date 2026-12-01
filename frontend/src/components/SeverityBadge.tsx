import type { Severity } from '../api/types'

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const tone = severity === 'high' ? 'high' : severity === 'medium' ? 'medium' : 'low'
  return <span className={`badge badge--${tone}`}>{severity.toUpperCase()}</span>
}
