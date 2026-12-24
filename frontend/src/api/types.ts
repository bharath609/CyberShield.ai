export type Severity = 'high' | 'medium' | 'low'
export type IncidentStatus = 'new' | 'reviewing' | 'resolved'
export type ExplanationMode = 'ai' | 'deterministic' | 'fallback' | 'unavailable'

export interface MitreTechnique {
  id: string
  name: string
}

export interface MitreFields {
  mitre_framework: string
  mitre_tactics: string[]
  mitre_techniques: MitreTechnique[]
}

export interface SecurityEvent {
  id: number
  event_id: string
  timestamp: string
  event_type: string
  username: string
  source_ip: string
  hostname: string
  resource: string | null
  status: string | null
  metadata: Record<string, unknown>
  created_at: string
}

export interface Finding extends MitreFields {
  id: number
  rule_id: string
  rule_name: string
  severity: Severity
  explanation: string
  observed_count: number
  window_start: string
  window_end: string
  account: string | null
  source_ip: string | null
  evidence_event_ids: string[]
  risk_score: number
  created_at: string
}

export interface Incident extends MitreFields {
  incident_id: string
  title: string
  severity: Severity
  status: IncidentStatus
  first_seen: string
  last_seen: string
  account: string | null
  source_ip: string | null
  rule_ids: string[]
  finding_count: number
  risk_score: number
  event_types: string[]
  has_ai_explanation: boolean
  created_at: string
  updated_at: string
}

export interface IncidentNote {
  id: number
  author: string
  note: string
  created_at: string
}

export interface AIExplanation {
  summary: string
  evidence_used: string[]
  possible_explanations: string[]
  uncertainty: string
  recommended_checks: string[]
}

export interface AIExplainResponse {
  mode: ExplanationMode
  explanation: AIExplanation
  warning: string
  provider: string | null
  model: string | null
  reason: string | null
  generated_at: string
  evidence_event_ids: string[]
  evidence_truncated: boolean
}

export interface IncidentDetail extends Incident {
  findings: Finding[]
  evidence_events: SecurityEvent[]
  evidence_total: number
  evidence_truncated: boolean
  notes: IncidentNote[]
  ai_explanation: AIExplainResponse | null
}

export interface BucketCount {
  label: string
  count: number
}

export interface TrendPoint {
  bucket_start: string
  events: number
  incidents: number
}

export interface MetricsSummary {
  range_start: string
  range_end: string
  bucket: string
  total_events: number
  events_in_range: number
  incidents_in_range: number
  open_incidents: number
  high_severity_incidents: number
  severity_distribution: BucketCount[]
  status_distribution: BucketCount[]
  event_type_distribution: BucketCount[]
  top_source_ips: BucketCount[]
  trend: TrendPoint[]
  ai_configured: boolean
  demo_loaded: boolean
  last_ingested_at: string | null
}

export interface RowError {
  row: number
  field: string | null
  message: string
}

export interface IngestResult {
  accepted: number
  rejected: number
  duplicates: number
  total_rows: number
  errors: RowError[]
}

export interface DemoLoadResponse {
  dataset: string
  ingestion: IngestResult
  detection: {
    events_analyzed: number
    findings_created: number
    findings_updated: number
    findings_removed: number
    incidents_created: number
    incidents_updated: number
    incidents_removed: number
    rule_hits: Record<string, number>
  }
}

export interface RuleInfo {
  rule_id: string
  title: string
  event_types: string[]
  investigation_checks: string[]
  framework: string
  tactics: string[]
  techniques: MitreTechnique[]
}

export interface AIStatus {
  configured: boolean
  provider: string
  model: string
  detail: string
  base_url: string | null
  free_tier: string | null
}

export type ScenarioOutcome = 'full' | 'partial' | 'blind'

export interface ScenarioInfo {
  id: string
  name: string
  tagline: string
  narrative: string
  difficulty: string
  anchor: string
  event_count: number
  stage_count: number
  rules_exercised: string[]
  expected_outcome: ScenarioOutcome
}

export interface ScenarioStage {
  key: string
  label: string
  tactic: string
  technique: string
  intent: string
  expected_rules: string[]
  framework: string
  event_count: number
  detected: boolean
  blind_spot: boolean
  detection_rules: string[]
}

export interface ScenarioEvent {
  index: number
  event_id: string
  timestamp: string
  event_type: string
  username: string
  source_ip: string
  hostname: string
  resource: string | null
  status: string | null
  stage: string | null
  stage_label: string | null
  narrative: string | null
  detection_rules: string[]
}

export interface ScenarioDetection extends MitreFields {
  rule_id: string
  rule_name: string
  severity: Severity
  explanation: string
  observed_count: number
  risk_score: number
  window_start: string
  window_end: string
  account: string | null
  source_ip: string | null
  evidence_event_ids: string[]
  stage_keys: string[]
  incident_id: string | null
}

export interface ScenarioIncident {
  incident_id: string
  title: string
  severity: Severity
  account: string | null
  source_ip: string | null
  rule_ids: string[]
  finding_count: number
  risk_score: number
  first_seen: string
  last_seen: string
  in_console: boolean
}

export interface ScenarioRun {
  scenario: ScenarioInfo
  events: ScenarioEvent[]
  detections: ScenarioDetection[]
  incidents: ScenarioIncident[]
  stages: ScenarioStage[]
  detected_stages: number
  total_stages: number
  coverage_pct: number
  blind_spots: string[]
  false_positive_events: number
  false_positive_detections: number
  rule_ids: string[]
  max_severity: Severity | null
  verdict: string
  verdict_detail: string
  first_malicious_at: string | null
  first_detection_at: string | null
  mean_time_to_detect_seconds: number | null
  expected_outcome: ScenarioOutcome
  matches_expectation: boolean
  committed: boolean
  committed_event_count: number
}

export interface ScenarioCommitResponse {
  scenario_id: string
  events_added: number
  events_existing: number
  incident_ids: string[]
}

export interface ScenarioResetResponse {
  scenario_id: string
  events_removed: number
}

/* ------------------------------------------------------------------ */
/* Accounts, tenancy, connectors, playbooks, and alerts               */
/* ------------------------------------------------------------------ */

export interface AuthStatus {
  auth_required: boolean
  signup_enabled: boolean
  local_mode: boolean
  app_version: string
  password_min_length: number
}

export interface WorkflowStatus {
  events_total: number
  demo_loaded: boolean
  incidents_total: number
  incidents_open: number
  incidents_reviewed: number
  pending_approvals: number
  playbooks_total: number
  playbooks_enabled: number
  connectors_total: number
  connectors_enabled: number
  alert_channels_total: number
  alert_channels_enabled: number
  ai_configured: boolean
  last_ingested_at: string | null
}

export type UserRole = 'admin' | 'analyst' | 'viewer'

export interface User {
  id: number
  email: string
  name: string
  role: UserRole
  is_active: boolean
  tenant_id: string
  created_at: string
  last_login_at: string | null
}

export interface Tenant {
  id: string
  name: string
  slug: string
  plan: string
}

export interface MeResponse {
  auth_required: boolean
  user: User
  tenant: Tenant
}

export interface TokenResponse {
  access_token: string
  token_type: string
  user: User
  tenant: Tenant
}

export interface ApiKeyRecord {
  id: number
  name: string
  prefix: string
  role: UserRole
  is_active: boolean
  created_by: string
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
}

export interface ApiKeyCreated {
  api_key: string
  record: ApiKeyRecord
}

export interface ConnectorInfo {
  id: number
  name: string
  source_type: string
  config: Record<string, unknown>
  enabled: boolean
  sync_interval_seconds: number
  token_prefix: string | null
  last_sync_at: string | null
  last_status: string
  last_error: string | null
  last_event_count: number
  created_at: string
  updated_at: string
}

export interface ConnectorTypeInfo {
  label: string
  mode: 'pull' | 'push' | string
  description: string
  config_fields: string[]
  secret_fields: string[]
}

export interface ConnectorCreateResponse {
  connector: ConnectorInfo
  ingest_token?: string
  ingest_url?: string
}

export interface ConnectorSyncResult {
  connector_id: number
  source_type: string
  accepted: number
  rejected: number
  duplicates: number
  total_rows: number
  events_analyzed?: number
  error: string | null
  status: string
}

export interface PlaybookActionDefinition {
  type: string
  params: Record<string, unknown>
}

export interface Playbook {
  id: number
  name: string
  description: string
  rule_ids: string[]
  min_severity: Severity
  actions: PlaybookActionDefinition[]
  requires_approval: boolean
  enabled: boolean
  is_starter: boolean
  created_by: string
  created_at: string
  updated_at: string
}

export interface ActionTypeInfo {
  label: string
  description: string
  high_impact: boolean
}

export type ResponseActionStatus =
  | 'pending_approval'
  | 'approved'
  | 'executed'
  | 'simulated'
  | 'failed'
  | 'rejected'

export interface ResponseAction {
  id: number
  playbook_id: number | null
  playbook_name: string
  incident_id: string
  action_type: string
  target: string | null
  parameters: Record<string, unknown>
  status: ResponseActionStatus
  requested_by: string
  approved_by: string | null
  rejected_by: string | null
  result: Record<string, unknown> | null
  error: string | null
  created_at: string
  approved_at: string | null
  executed_at: string | null
}

export interface NotificationChannelInfo {
  id: number
  name: string
  channel_type: string
  config: Record<string, unknown>
  enabled: boolean
  min_severity: Severity
  created_at: string
  updated_at: string
}

export interface NotificationChannelTypeInfo {
  label: string
  fields: string[]
}

export interface NotificationDelivery {
  id: number
  channel_id: number | null
  channel_name: string
  channel_type: string
  incident_id: string | null
  subject: string
  status: string
  detail: string | null
  created_at: string
}

export interface AuditEntry {
  id: number
  actor: string
  action: string
  target: string | null
  detail: Record<string, unknown> | null
  created_at: string
}
