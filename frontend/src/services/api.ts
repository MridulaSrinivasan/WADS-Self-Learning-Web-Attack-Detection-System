import type {
  Alert,
  AttackChain,
  AuditLog,
  BlockedEntity,
  DashboardSummary,
  DetectionRule,
  EntityRisk,
  Health,
  ModelArtifact,
  ModelMetric,
  Page,
  ResponseAction,
  SessionProfile,
  SystemSetting,
  TrafficRequest,
  TrafficResponse,
  TrainingRun,
} from '../types/api'

const API_BASE = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '')

type Query = Record<string, string | number | boolean | undefined | null>

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

function queryString(query?: Query): string {
  if (!query) return ''
  const params = new URLSearchParams()
  Object.entries(query).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') params.set(key, String(value))
  })
  const text = params.toString()
  return text ? `?${text}` : ''
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem('wads_token')
  const response = await fetch(`${API_BASE}/api/v1${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    },
  })
  if (!response.ok) {
    let message = `Request failed with ${response.status}`
    try {
      const body = await response.json()
      message = typeof body?.detail === 'string' ? body.detail : JSON.stringify(body?.detail ?? body)
    } catch {
      // Keep generic message.
    }
    throw new ApiError(message, response.status)
  }
  return (await response.json()) as T
}

export const api = {
  baseUrl: API_BASE,
  login: (username: string, password: string) =>
    request<{ access_token: string; expires_in_minutes: number }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  summary: () => request<DashboardSummary>('/dashboard/summary'),
  health: () => request<Health>('/health'),
  ready: () => request<Health>('/ready'),
  requests: (query?: Query) => request<Page<TrafficRequest>>(`/traffic/requests${queryString(query)}`),
  responses: (query?: Query) => request<Page<TrafficResponse>>(`/traffic/responses${queryString(query)}`),
  alerts: (query?: Query) => request<Page<Alert>>(`/alerts${queryString(query)}`),
  alertAction: (id: string, action: string, payload: Record<string, unknown>) =>
    request<Alert>(`/alerts/${id}/${action}`, { method: 'POST', body: JSON.stringify(payload) }),
  sessions: (query?: Query) => request<Page<SessionProfile>>(`/sessions${queryString(query)}`),
  entityRisks: (query?: Query) => request<Page<EntityRisk>>(`/entity-risks${queryString(query)}`),
  allowListEntity: (entity: string) => request<EntityRisk>(`/entity-risks/${encodeURIComponent(entity)}/allow-list`, { method: 'POST' }),
  removeAllowListEntity: (entity: string) =>
    request<EntityRisk>(`/entity-risks/${encodeURIComponent(entity)}/remove-allow-list`, { method: 'POST' }),
  chains: (query?: Query) => request<Page<AttackChain>>(`/attack-chains${queryString(query)}`),
  chain: (id: string) => request<AttackChain>(`/attack-chains/${id}`),
  updateChain: (id: string, payload: { status?: string; notes?: string }) =>
    request<AttackChain>(`/attack-chains/${id}`, { method: 'POST', body: JSON.stringify(payload) }),
  blocks: (query?: Query) => request<Page<BlockedEntity>>(`/blocked-entities${queryString(query)}`),
  block: (payload: { entity_fingerprint: string; entity_type?: string; reason: string; minutes?: number }) =>
    request<{ decision: unknown }>('/blocked-entities/block', { method: 'POST', body: JSON.stringify(payload) }),
  unblock: (entity: string) => request<{ decision: unknown }>(`/blocked-entities/${entity}/unblock`, { method: 'POST' }),
  rules: () => request<DetectionRule[]>('/detection-rules'),
  setRule: (ruleId: string, enabled: boolean) =>
    request<DetectionRule>(`/detection-rules/${ruleId}/enabled`, { method: 'POST', body: JSON.stringify({ enabled }) }),
  models: (query?: Query) => request<Page<ModelArtifact>>(`/models${queryString(query)}`),
  modelMetrics: (modelId: string) => request<Page<ModelMetric>>(`/models/${modelId}/metrics`),
  activateModel: (modelId: string) => request<ModelArtifact>(`/models/${modelId}/activate`, { method: 'POST' }),
  rollbackModel: (modelId: string) => request<ModelArtifact>(`/models/${modelId}/rollback`, { method: 'POST' }),
  trainingRuns: (query?: Query) => request<Page<TrainingRun>>(`/training-runs${queryString(query)}`),
  feedback: (payload: Record<string, unknown>) =>
    request<{ id: string }>('/analyst-feedback', { method: 'POST', body: JSON.stringify(payload) }),
  responseActions: (query?: Query) => request<Page<ResponseAction>>(`/response-actions${queryString(query)}`),
  auditLogs: (query?: Query) => request<Page<AuditLog>>(`/audit-logs${queryString(query)}`),
  settings: () => request<Page<SystemSetting>>('/settings'),
  updateSetting: (key: string, value: string) =>
    request<SystemSetting>(`/settings/${encodeURIComponent(key)}`, { method: 'PUT', body: JSON.stringify({ value }) }),
  resetSettings: () => request<{ status: string; count: number }>('/settings/reset-defaults', { method: 'POST' }),
}
