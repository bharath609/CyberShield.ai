import { lazy } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'

import { Layout } from './components/Layout'
import { ErrorNotice, Loading } from './components/State'
import { ToastProvider } from './components/Toast'
import { AuthProvider, useAuth } from './lib/auth'
import { Login } from './pages/Login'

// Route pages are split into their own chunks so sign-in renders immediately
// and heavy views (charts, admin tables) load on demand.
const Dashboard = lazy(() =>
  import('./pages/Dashboard').then((module) => ({ default: module.Dashboard })),
)
const Admin = lazy(() => import('./pages/Admin').then((module) => ({ default: module.Admin })))
const Events = lazy(() => import('./pages/Events').then((module) => ({ default: module.Events })))
const IncidentDetail = lazy(() =>
  import('./pages/IncidentDetail').then((module) => ({ default: module.IncidentDetail })),
)
const Incidents = lazy(() =>
  import('./pages/Incidents').then((module) => ({ default: module.Incidents })),
)
const Rules = lazy(() => import('./pages/Rules').then((module) => ({ default: module.Rules })))
const ScenarioLab = lazy(() =>
  import('./pages/ScenarioLab').then((module) => ({ default: module.ScenarioLab })),
)

function AppRoutes() {
  const { status, user, loading, error, refresh } = useAuth()

  if (loading && !status) {
    return (
      <div className="auth-shell">
        <Loading label="Checking session…" />
      </div>
    )
  }
  if (error && !status) {
    return (
      <div className="auth-shell">
        <ErrorNotice message={error} onRetry={() => void refresh()} />
      </div>
    )
  }
  if (status?.auth_required && !user) {
    return <Login />
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="scenario-lab" element={<ScenarioLab />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:incidentId" element={<IncidentDetail />} />
        <Route path="events" element={<Events />} />
        <Route path="rules" element={<Rules />} />
        <Route path="admin" element={<Admin />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <AppRoutes />
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  )
}
