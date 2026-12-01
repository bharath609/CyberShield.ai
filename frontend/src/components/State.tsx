import type { ReactNode } from 'react'

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="state" role="status">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  )
}

export function ErrorNotice({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="notice notice--error" role="alert">
      <div>
        <strong>Request failed.</strong> {message}
      </div>
      {onRetry ? (
        <button className="button button--ghost" type="button" onClick={onRetry}>
          Retry
        </button>
      ) : null}
    </div>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state state--empty">
      <span className="empty-mark" aria-hidden="true">
        ◇
      </span>
      <div>
        <strong>{title}</strong>
        {children ? <div className="muted small">{children}</div> : null}
      </div>
    </div>
  )
}
