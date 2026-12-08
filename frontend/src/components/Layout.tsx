import { NavLink, Outlet } from 'react-router-dom'

const links = [
  { to: '/', label: 'Dashboard', icon: '▦', end: true },
  { to: '/scenario-lab', label: 'Scenario Lab', icon: '◐' },
  { to: '/incidents', label: 'Incidents', icon: '◈' },
  { to: '/events', label: 'Events', icon: '≣' },
  { to: '/rules', label: 'Detection rules', icon: '⌘' },
]

export function Layout() {
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            CS
          </div>
          <div>
            <div className="brand-name">CyberShield AI</div>
            <div className="brand-sub">Security operations</div>
          </div>
        </div>

        <nav className="nav" aria-label="Primary">
          {links.map((link) => (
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
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span className="dot dot--teal" aria-hidden="true" />
          Defensive analysis only
          <p className="muted tiny">
            Deterministic rules are the source of truth. AI explanations are optional and never take
            response actions.
          </p>
        </div>
      </aside>

      <main className="main">
        <Outlet />
      </main>
    </div>
  )
}
