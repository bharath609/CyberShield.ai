export type Severity = 'high' | 'medium' | 'low'
export type IncidentStatus = 'new' | 'reviewing' | 'resolved'
export type ExplanationMode = 'ai' | 'deterministic' | 'fallback' | 'unavailable'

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

export interface Finding {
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

export interface Incident {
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

export interface ScenarioDetection {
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
