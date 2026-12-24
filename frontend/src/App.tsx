import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'

import { Layout } from './components/Layout'
import { ErrorNotice, Loading } from './components/State'
import { AuthProvider, useAuth } from './lib/auth'
import { Admin } from './pages/Admin'
import { Dashboard } from './pages/Dashboard'
import { Events } from './pages/Events'
import { IncidentDetail } from './pages/IncidentDetail'
import { Incidents } from './pages/Incidents'
import { Login } from './pages/Login'
import { Rules } from './pages/Rules'
import { ScenarioLab } from './pages/ScenarioLab'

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
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  )
}
