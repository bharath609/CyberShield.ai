import { Suspense, useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'

import { api } from '../api/client'
import { useAuth } from '../lib/auth'
import { WORKFLOW_CHANGED_EVENT } from '../lib/workflow'
import { Loading } from './State'

const links = [
  { to: '/', label: 'Dashboard', icon: '▦', end: true },
  { to: '/scenario-lab', label: 'Scenario Lab', icon: '◐' },
  { to: '/incidents', label: 'Incidents', icon: '◈' },
  { to: '/events', label: 'Events', icon: '≣' },
  { to: '/rules', label: 'Detection rules', icon: '⌘' },
]

export function Layout() {
  const { status, user, tenant, logout } = useAuth()
  const location = useLocation()
  const [pendingApprovals, setPendingApprovals] = useState(0)
  const linksWithAdmin =
    user?.role === 'admin'
      ? [...links, { to: '/admin', label: 'Administration', icon: '⚙' }]
      : links

  useEffect(() => {
    if (user?.role !== 'admin') {
      setPendingApprovals(0)
      return
    }
    let cancelled = false
    const load = () => {
      api
        .workflowStatus()
        .then((result) => {
          if (!cancelled) setPendingApprovals(result.pending_approvals)
        })
        .catch(() => {
          // The badge is an enhancement; never interrupt navigation on failure.
        })
    }
    void load()
    const onChanged = () => void load()
    window.addEventListener(WORKFLOW_CHANGED_EVENT, onChanged)
    return () => {
      cancelled = true
      window.removeEventListener(WORKFLOW_CHANGED_EVENT, onChanged)
    }
  }, [user?.role, location.pathname])

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            CS
          </div>
          <div>
            <div className="brand-name">CyberShield AI</div>
            <div className="brand-sub">{tenant?.name ?? 'Security operations'}</div>
          </div>
        </div>

        <nav className="nav" aria-label="Primary">
          {linksWithAdmin.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              end={link.end}
              className={({ isActive }) => `nav-link${isActive ? ' nav-link--active' : ''}`}
            >
              <span className="nav-icon" aria-hidden="true">
                {link.icon}
              </span>
              {link.label}
              {link.to === '/admin' && pendingApprovals > 0 ? (
                <span className="nav-badge" title="Response actions awaiting approval">
                  {pendingApprovals}
                </span>
              ) : null}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          {user ? (
            <div className="user-card">
              <div className="user-card-name">{user.name || user.email}</div>
              <div className="muted tiny">{user.email}</div>
              <div className="user-card-row">
                <span className="chip chip--slate tiny">{user.role}</span>
                {status?.auth_required ? (
                  <button className="link-button tiny" type="button" onClick={logout}>
                    Sign out
                  </button>
                ) : (
                  <span className="muted tiny">local mode</span>
                )}
              </div>
            </div>
          ) : null}
          <div className="sidebar-note">
            <span className="dot dot--teal" aria-hidden="true" />
            Defensive analysis only
            <p className="muted tiny">
              Deterministic rules are the source of truth. AI explanations are optional and never
              take response actions.
            </p>
          </div>
        </div>
      </aside>

      <main className="main">
        <Suspense
          fallback={
            <div className="page">
              <Loading label="Loading view…" />
            </div>
          }
        >
          <Outlet />
        </Suspense>
      </main>
    </div>
  )
}
