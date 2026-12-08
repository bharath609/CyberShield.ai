import type {
  AIExplainResponse,
  AIStatus,
  DemoLoadResponse,
  Incident,
  IncidentDetail,
  IncidentStatus,
  IngestResult,
  MetricsSummary,
  RuleInfo,
  ScenarioCommitResponse,
  ScenarioInfo,
  ScenarioResetResponse,
  ScenarioRun,
  SecurityEvent,
} from './types'

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '')

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, {
      headers: { Accept: 'application/json', ...(init?.headers ?? {}) },
      ...init,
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

export const api = {
  metrics(range?: { start?: string; end?: string }) {
    return request<MetricsSummary>(`/api/v1/metrics/summary${query(range ?? {})}`)
  },

  events(params: {
    username?: string
    event_type?: string
    source_ip?: string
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

  incidents(params: { severity?: string; status?: string; limit?: number; offset?: number }) {
    return request<Incident[]>(`/api/v1/incidents${query(params)}`)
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
}
