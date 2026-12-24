import { useState, type FormEvent } from 'react'

import { ErrorNotice } from '../components/State'
import { useAuth } from '../lib/auth'

type Mode = 'login' | 'register'

export function Login() {
  const { status, login, register } = useAuth()
  const [mode, setMode] = useState<Mode>('login')
  const [organization, setOrganization] = useState('')
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const minPasswordLength = status?.password_min_length ?? 8

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      if (mode === 'login') {
        await login(email.trim(), password)
      } else {
        await register({
          organization: organization.trim(),
          name: name.trim(),
          email: email.trim(),
          password,
        })
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : String(caught))
    } finally {
      setBusy(false)
    }
  }

  function switchMode(next: Mode) {
    setMode(next)
    setError(null)
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="brand auth-brand">
          <div className="brand-mark" aria-hidden="true">
            CS
          </div>
          <div>
            <div className="brand-name">CyberShield AI</div>
            <div className="brand-sub">Security operations console</div>
          </div>
        </div>

        <div className="auth-heading">
          <h1>{mode === 'login' ? 'Sign in' : 'Create your workspace'}</h1>
          <p className="muted">
            {mode === 'login'
              ? 'Use your organization account to open the console.'
              : 'Create an isolated workspace and an admin account for your team.'}
          </p>
        </div>

        {error ? <ErrorNotice message={error} /> : null}

        <form className="auth-form" onSubmit={submit}>
          {mode === 'register' ? (
            <>
              <label className="field">
                <span>Organization</span>
                <input
                  value={organization}
                  onChange={(event) => setOrganization(event.target.value)}
                  required
                  maxLength={120}
                  placeholder="Acme Security"
                  autoComplete="organization"
                />
              </label>
              <label className="field">
                <span>Your name</span>
                <input
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  maxLength={120}
                  placeholder="Jane Analyst"
                  autoComplete="name"
                />
              </label>
            </>
          ) : null}
          <label className="field">
            <span>Email</span>
            <input
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              required
              maxLength={200}
              placeholder="you@company.com"
              autoComplete="email"
            />
          </label>
          <label className="field">
            <span>Password</span>
            <div className="password-wrap">
              <input
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
                minLength={mode === 'register' ? minPasswordLength : undefined}
                maxLength={200}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              />
              <button
                className="password-toggle"
                type="button"
                onClick={() => setShowPassword((current) => !current)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
            {mode === 'register' ? (
              <span className="field-hint">At least {minPasswordLength} characters.</span>
            ) : null}
          </label>
          <button className="button button--primary button--wide" type="submit" disabled={busy}>
            {busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create workspace'}
          </button>
        </form>

        {status?.signup_enabled ? (
          <p className="muted small auth-switch">
            {mode === 'login' ? (
              <>
                Need a workspace?{' '}
                <button className="link-button" type="button" onClick={() => switchMode('register')}>
                  Create one
                </button>
              </>
            ) : (
              <>
                Already have an account?{' '}
                <button className="link-button" type="button" onClick={() => switchMode('login')}>
                  Sign in
                </button>
              </>
            )}
          </p>
        ) : null}

        <p className="muted tiny auth-foot">
          Defensive analysis only. Detection is deterministic; AI explanations are optional and
          response actions always require approval.
        </p>
      </div>
    </div>
  )
}
