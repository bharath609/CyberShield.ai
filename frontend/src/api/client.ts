import type {
  AIExplainResponse,
  AIStatus,
  ActionTypeInfo,
  ApiKeyCreated,
  ApiKeyRecord,
  AuditEntry,
  AuthStatus,
  ConnectorCreateResponse,
  ConnectorInfo,
  ConnectorSyncResult,
  ConnectorTypeInfo,
  DemoLoadResponse,
  Incident,
  IncidentDetail,
  IncidentStatus,
  IngestResult,
  MeResponse,
  MetricsSummary,
  NotificationChannelInfo,
  NotificationChannelTypeInfo,
  NotificationDelivery,
  Playbook,
  PlaybookActionDefinition,
  ResponseAction,
  RuleInfo,
  ScenarioCommitResponse,
  ScenarioInfo,
  ScenarioResetResponse,
  ScenarioRun,
  SecurityEvent,
  Tenant,
  TokenResponse,
  User,
  UserRole,
  WorkflowStatus,
} from './types'

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '')
const TOKEN_KEY = 'cybershield_access_token'

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export function getToken(): string | null {
  try {
    return window.localStorage.getItem(TOKEN_KEY)
  } catch {
    return null
  }
}

export function setToken(token: string | null) {
  try {
    if (token) window.localStorage.setItem(TOKEN_KEY, token)
    else window.localStorage.removeItem(TOKEN_KEY)
  } catch {
    // Storage may be unavailable (private mode); auth then lasts for this tab only.
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers({ Accept: 'application/json', ...(init?.headers ?? {}) })
  const token = getToken()
  if (token && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`)

  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers,
    })
  } catch {
    throw new ApiError(
      'Cannot reach the backend. Start it with: uvicorn app.main:app --reload --port 8000',
      0,
    )
  }

  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string') detail = body.detail
      else if (body.detail) detail = JSON.stringify(body.detail)
    } catch {
      // Keep the HTTP status text when the body is not JSON.
    }
    if (response.status === 401 && !path.startsWith('/api/v1/auth/')) {
      setToken(null)
      window.dispatchEvent(new Event('cybershield:unauthorized'))
    }
    throw new ApiError(detail, response.status)
  }

  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value))
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

function jsonRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
  return request<T>(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

export const api = {
  metrics(range?: { start?: string; end?: string }) {
    return request<MetricsSummary>(`/api/v1/metrics/summary${query(range ?? {})}`)
  },

  events(params: {
    username?: string
    event_type?: string
    source_ip?: string
    start?: string
    end?: string
    limit?: number
    offset?: number
  }) {
    return request<SecurityEvent[]>(`/api/v1/events${query(params)}`)
  },

  upload(file: File) {
    const form = new FormData()
    form.append('file', file)
    return request<IngestResult>('/api/v1/events/upload', {
      method: 'POST',
      body: form,
    })
  },

  demoLoad() {
    return request<DemoLoadResponse>('/api/v1/demo/load', { method: 'POST' })
  },

  incidents(params: {
    severity?: string
    status?: string
    q?: string
    limit?: number
    offset?: number
  }) {
    return request<Incident[]>(`/api/v1/incidents${query(params)}`)
  },

  workflowStatus() {
    return request<WorkflowStatus>('/api/v1/workflow/status')
  },

  incident(incidentId: string) {
    return request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`)
  },

  updateIncident(incidentId: string, update: { status?: IncidentStatus; note?: string; author?: string }) {
    return request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(update),
    })
  },

  explainIncident(incidentId: string) {
    return request<AIExplainResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/explain`,
      { method: 'POST' },
    )
  },

  exportIncident(incidentId: string) {
    return request<Record<string, unknown>>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/export`,
    )
  },

  notifyIncident(incidentId: string) {
    return request<NotificationDelivery[]>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/notify`,
      { method: 'POST' },
    )
  },

  rules() {
    return request<RuleInfo[]>('/api/v1/rules')
  },

  aiStatus() {
    return request<AIStatus>('/api/v1/ai/status')
  },

  scenarios() {
    return request<ScenarioInfo[]>('/api/v1/scenarios')
  },

  scenarioRun(scenarioId: string) {
    return request<ScenarioRun>(`/api/v1/scenarios/${encodeURIComponent(scenarioId)}/run`)
  },

  commitScenario(scenarioId: string) {
    return request<ScenarioCommitResponse>(
      `/api/v1/scenarios/${encodeURIComponent(scenarioId)}/commit`,
      { method: 'POST' },
    )
  },

  resetScenario(scenarioId: string) {
    return request<ScenarioResetResponse>(
      `/api/v1/scenarios/${encodeURIComponent(scenarioId)}/commit`,
      { method: 'DELETE' },
    )
  },

  /* --- Auth & account ------------------------------------------------ */

  authStatus() {
    return request<AuthStatus>('/api/v1/auth/status')
  },

  login(email: string, password: string) {
    return jsonRequest<TokenResponse>('POST', '/api/v1/auth/login', { email, password })
  },

  register(payload: { organization: string; email: string; password: string; name: string }) {
    return jsonRequest<TokenResponse>('POST', '/api/v1/auth/register', payload)
  },

  me() {
    return request<MeResponse>('/api/v1/auth/me')
  },

  users() {
    return request<User[]>('/api/v1/users')
  },

  createUser(payload: { email: string; password: string; name: string; role: UserRole }) {
    return jsonRequest<User>('POST', '/api/v1/users', payload)
  },

  updateUser(userId: number, payload: { name?: string; role?: UserRole; is_active?: boolean }) {
    return jsonRequest<User>('PATCH', `/api/v1/users/${userId}`, payload)
  },

  auditLog(limit = 100) {
    return request<AuditEntry[]>(`/api/v1/audit-log${query({ limit })}`)
  },

  /* --- API keys ------------------------------------------------------ */

  apiKeys() {
    return request<ApiKeyRecord[]>('/api/v1/api-keys')
  },

  createApiKey(payload: { name: string; role: UserRole }) {
    return jsonRequest<ApiKeyCreated>('POST', '/api/v1/api-keys', payload)
  },

  revokeApiKey(keyId: number) {
    return request<ApiKeyRecord>(`/api/v1/api-keys/${keyId}`, { method: 'DELETE' })
  },

  /* --- Connectors ---------------------------------------------------- */

  connectorTypes() {
    return request<Record<string, ConnectorTypeInfo>>('/api/v1/connectors/types')
  },

  connectors() {
    return request<ConnectorInfo[]>('/api/v1/connectors')
  },

  createConnector(payload: {
    name: string
    source_type: string
    config: Record<string, unknown>
    enabled: boolean
    sync_interval_seconds: number
  }) {
    return jsonRequest<ConnectorCreateResponse>('POST', '/api/v1/connectors', payload)
  },

  updateConnector(
    connectorId: number,
    payload: {
      name?: string
      config?: Record<string, unknown>
      enabled?: boolean
      sync_interval_seconds?: number
    },
  ) {
    return jsonRequest<ConnectorInfo>('PATCH', `/api/v1/connectors/${connectorId}`, payload)
  },

  deleteConnector(connectorId: number) {
    return request<{ deleted: boolean; id: number }>(`/api/v1/connectors/${connectorId}`, {
      method: 'DELETE',
    })
  },

  syncConnector(connectorId: number) {
    return request<ConnectorSyncResult>(`/api/v1/connectors/${connectorId}/sync`, {
      method: 'POST',
    })
  },

  rotateConnectorToken(connectorId: number) {
    return request<ConnectorCreateResponse>(
      `/api/v1/connectors/${connectorId}/rotate-token`,
      { method: 'POST' },
    )
  },

  /* --- Playbooks & response actions ---------------------------------- */

  actionTypes() {
    return request<Record<string, ActionTypeInfo>>('/api/v1/playbooks/action-types')
  },

  playbooks() {
    return request<Playbook[]>('/api/v1/playbooks')
  },

  createPlaybook(payload: {
    name: string
    description: string
    rule_ids: string[]
    min_severity: string
    actions: PlaybookActionDefinition[]
    requires_approval: boolean
    enabled: boolean
  }) {
    return jsonRequest<Playbook>('POST', '/api/v1/playbooks', payload)
  },

  updatePlaybook(
    playbookId: number,
    payload: Partial<{
      name: string
      description: string
      rule_ids: string[]
      min_severity: string
      actions: PlaybookActionDefinition[]
      requires_approval: boolean
      enabled: boolean
    }>,
  ) {
    return jsonRequest<Playbook>('PATCH', `/api/v1/playbooks/${playbookId}`, payload)
  },

  deletePlaybook(playbookId: number) {
    return request<{ deleted: boolean; id: number }>(`/api/v1/playbooks/${playbookId}`, {
      method: 'DELETE',
    })
  },

  responseActions(params: { incident_id?: string; status?: string; limit?: number } = {}) {
    return request<ResponseAction[]>(`/api/v1/response-actions${query(params)}`)
  },

  evaluatePlaybooks(incidentIds?: string[]) {
    return jsonRequest<ResponseAction[]>(
      'POST',
      '/api/v1/response-actions/evaluate',
      incidentIds ? { incident_ids: incidentIds } : {},
    )
  },

  approveResponseAction(actionId: number) {
    return request<ResponseAction>(`/api/v1/response-actions/${actionId}/approve`, {
      method: 'POST',
    })
  },

  rejectResponseAction(actionId: number) {
    return request<ResponseAction>(`/api/v1/response-actions/${actionId}/reject`, {
      method: 'POST',
    })
  },

  /* --- Notification channels ----------------------------------------- */

  channelTypes() {
    return request<Record<string, NotificationChannelTypeInfo>>(
      '/api/v1/notification-channels/types',
    )
  },

  channels() {
    return request<NotificationChannelInfo[]>('/api/v1/notification-channels')
  },

  createChannel(payload: {
    name: string
    channel_type: string
    config: Record<string, unknown>
    enabled: boolean
    min_severity: string
  }) {
    return jsonRequest<NotificationChannelInfo>('POST', '/api/v1/notification-channels', payload)
  },

  updateChannel(
    channelId: number,
    payload: Partial<{
      name: string
      config: Record<string, unknown>
      enabled: boolean
      min_severity: string
    }>,
  ) {
    return jsonRequest<NotificationChannelInfo>(
      'PATCH',
      `/api/v1/notification-channels/${channelId}`,
      payload,
    )
  },

  deleteChannel(channelId: number) {
    return request<{ deleted: boolean; id: number }>(
      `/api/v1/notification-channels/${channelId}`,
      { method: 'DELETE' },
    )
  },

  testChannel(channelId: number) {
    return request<NotificationDelivery>(
      `/api/v1/notification-channels/${channelId}/test`,
      { method: 'POST' },
    )
  },

  deliveries(limit = 100) {
    return request<NotificationDelivery[]>(
      `/api/v1/notification-deliveries${query({ limit })}`,
    )
  },
}

export type { Tenant }
