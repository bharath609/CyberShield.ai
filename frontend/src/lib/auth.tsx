import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'

import { api, getToken, setToken } from '../api/client'
import type { AuthStatus, MeResponse, Tenant, User } from '../api/types'

interface AuthContextValue {
  status: AuthStatus | null
  user: User | null
  tenant: Tenant | null
  loading: boolean
  error: string | null
  refresh: () => Promise<void>
  login: (email: string, password: string) => Promise<void>
  register: (payload: {
    organization: string
    email: string
    password: string
    name: string
  }) => Promise<void>
  logout: () => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

function messageOf(caught: unknown): string {
  return caught instanceof Error ? caught.message : String(caught)
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null)
  const [me, setMe] = useState<MeResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const nextStatus = await api.authStatus()
      setStatus(nextStatus)
      if (!nextStatus.auth_required || getToken()) {
        try {
          setMe(await api.me())
        } catch (caught) {
          setMe(null)
          if (nextStatus.auth_required) {
            setToken(null)
          } else {
            setError(messageOf(caught))
          }
        }
      } else {
        setMe(null)
      }
    } catch (caught) {
      setError(messageOf(caught))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    function onUnauthorized() {
      setMe(null)
    }
    window.addEventListener('cybershield:unauthorized', onUnauthorized)
    return () => window.removeEventListener('cybershield:unauthorized', onUnauthorized)
  }, [])

  const login = useCallback(async (email: string, password: string) => {
    const result = await api.login(email, password)
    setToken(result.access_token)
    setMe({ auth_required: true, user: result.user, tenant: result.tenant })
    setStatus((current) =>
      current
        ? { ...current, auth_required: true, local_mode: false }
        : {
            auth_required: true,
            signup_enabled: false,
            local_mode: false,
            app_version: '',
            password_min_length: 8,
          },
    )
    setError(null)
  }, [])

  const register = useCallback(
    async (payload: {
      organization: string
      email: string
      password: string
      name: string
    }) => {
      const result = await api.register(payload)
      setToken(result.access_token)
      setMe({ auth_required: true, user: result.user, tenant: result.tenant })
      setStatus((current) =>
        current
          ? { ...current, auth_required: true, local_mode: false }
          : {
              auth_required: true,
              signup_enabled: true,
              local_mode: false,
              app_version: '',
              password_min_length: 8,
            },
      )
      setError(null)
    },
    [],
  )

  const logout = useCallback(() => {
    setToken(null)
    if (status?.local_mode) {
      void refresh()
    } else {
      setMe(null)
    }
  }, [refresh, status?.local_mode])

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user: me?.user ?? null,
      tenant: me?.tenant ?? null,
      loading,
      error,
      refresh,
      login,
      register,
      logout,
    }),
    [status, me, loading, error, refresh, login, register, logout],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth must be used inside AuthProvider')
  return context
}
