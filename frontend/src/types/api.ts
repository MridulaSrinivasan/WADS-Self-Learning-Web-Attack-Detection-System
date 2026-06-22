export type Page<T> = {
  items: T[]
  total: number
  limit: number
  offset: number
}

export type ApiState<T> = {
  data?: T
  isLoading: boolean
  error?: Error
}

export type DashboardSummary = {
  requests: number
  alerts_open: number
  attack_chains_active: number
  blocked_entities: number
  high_risk_sessions: number
}

export type TrafficRequest = {
  id: string
  session_id: string
  method: string
  path: string
  url: string
  response_status?: number | null
  status_label?: string | number
  record_origin?: 'live' | 'demo_seed'
  decision?: 'allowed' | 'blocked' | 'pending'
  source_ip_fingerprint: string
  user_agent_fingerprint: string
  risk_score: number
  legacy_risk_score?: number
  request_risk_score?: number | null
  session_risk_score?: number
  entity_risk_score?: number
  is_blocked: boolean
  timestamp: string
  metadata?: Record<string, unknown>
}

export type TrafficResponse = {
  id: string
  request_id: string
  status_code: number
  timestamp: string
  metadata?: Record<string, unknown>
}

export type Alert = {
  id: string
  request_id: string
  alert_type: string
  severity: string
  status: string
  risk_score: number
  summary: string
  details?: Record<string, unknown>
  analyst_notes?: string | null
  timestamp: string
}

export type SessionProfile = {
  id: string
  session_id_fingerprint: string
  request_count: number
  error_count: number
  anomaly_score: number
  risk_score: number
  is_blocked: boolean
  first_seen: string
  last_seen: string
}

export type EntityRisk = {
  id: string
  entity_fingerprint: string
  entity_type: string
  risk_score: number
  is_whitelisted: boolean
  is_blacklisted: boolean
  first_seen: string
  last_seen: string
}

export type AttackChainStage = {
  id: string
  stage: string
  stage_number: number
  first_detected: string
  last_detected: string
  evidence_count: number
  confidence: number
  metadata?: Record<string, unknown>
}

export type AttackChain = {
  id: string
  title: string
  source_entity_fingerprint: string
  status: string
  risk_score: number
  confidence: number
  severity: string
  first_seen: string
  last_seen: string
  metadata?: Record<string, unknown>
  stages?: AttackChainStage[]
}

export type BlockedEntity = {
  id: string
  entity_fingerprint: string
  entity_type: string
  reason: string
  blocked_at: string
  expires_at?: string | null
  is_active: boolean
}

export type DetectionRule = {
  rule_id: string
  category: string
  severity: string
  confidence: number
  enabled: boolean
  owasp?: string | null
  mitre?: string | null
}

export type ModelArtifact = {
  id: string
  model_name: string
  version: string
  model_type: string
  status: string
  is_active: boolean
  metadata_path: string
  created_at: string
}

export type ModelMetric = {
  id: string
  model_id: string
  metric_name: string
  metric_value: number
  metric_type: string
  dataset_size: number
  recorded_at: string
}

export type TrainingRun = {
  id: string
  run_name: string
  model_id: string
  dataset_size: number
  training_duration_seconds: number
  status: string
  metrics?: Record<string, unknown>
  created_at: string
}

export type ResponseAction = {
  id: string
  entity_fingerprint: string
  entity_type: string
  action_type: string
  status: string
  reason: string
  details?: Record<string, unknown>
  timestamp: string
}

export type AuditLog = {
  id: string
  action_type: string
  resource_type: string
  resource_id: string
  actor: string
  status: string
  details?: Record<string, unknown>
  timestamp: string
}

export type SystemSetting = {
  id: string
  key: string
  value: string
  description?: string | null
  metadata?: Record<string, unknown>
}

export type Health = {
  status?: string
  ready?: boolean
  database_ready?: boolean
  version?: string
  timestamp: string
}

export type WebSocketEvent = {
  type: string
  timestamp: string
  data: Record<string, unknown>
}
