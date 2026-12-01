import type { IncidentStatus } from '../api/types'

export function StatusBadge({ status }: { status: IncidentStatus | string }) {
  const tone = status === 'resolved' ? 'resolved' : status === 'reviewing' ? 'reviewing' : 'new'
  return <span className={`badge badge--${tone}`}>{status}</span>
}
