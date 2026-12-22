export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ModuleKey =
  | 'overview'
  | 'access_discovery'
  | 'vulnerability_detection'
  | 'attack_surface'
  | 'dependency_mapping'
  | 'risk_assessment'
  | 'ai_insights'
  | 'users';

export type Role = 'viewer' | 'analyst' | 'admin';

export interface CurrentUser {
  username: string;
  role: Role;
  disabled: boolean;
  must_change_password: boolean;
}

export interface DiscoveredEndpoint {
  path: string;
  method: string;
  auth_type: string;
  authenticated: boolean;
  exposed_internet: boolean;
  rate_limited: boolean;
  sensitive_data: boolean;
  risk_flag: string | null;
  source: string;
}

export interface DiscoveredPermissionGap {
  principal_id: string;
  principal_name: string;
  principal_type: string;
  issue: string;
  severity: Severity;
  permissions: string[];
  resources: string[];
  recommendation: string;
}

export interface AccessDiscoveryResult {
  total_endpoints: number;
  unauthenticated_endpoints: number;
  sensitive_unauthenticated: number;
  total_principals: number;
  overprivileged_principals: number;
  endpoints: DiscoveredEndpoint[];
  permission_gaps: DiscoveredPermissionGap[];
  integrations: string[];
  live_probe_status: string;
}

export interface VulnerabilityFinding {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  cwe: string;
  owasp_ref: string;
  affected_asset: string;
  evidence: string;
  remediation: string;
  early_detection_signal: string;
}

export interface VulnerabilityDetectionResult {
  total_findings: number;
  by_severity: Record<string, number>;
  findings: VulnerabilityFinding[];
}

export interface SurfaceNode {
  id: string;
  label: string;
  node_type: string;
  exposure: 'public' | 'internal' | 'restricted';
  risk_level: Severity;
  details: string;
}

export interface AttackSurfaceResult {
  exposure_score: number;
  public_entry_points: number;
  internal_assets: number;
  shadow_or_admin_endpoints: number;
  open_ports: number[];
  nodes: SurfaceNode[];
}

export interface DependencyNode {
  id: string;
  name: string;
  version: string;
  ecosystem: string;
  vulnerable: boolean;
  advisory: string | null;
  advisory_ids: string[];
  advisory_source: 'osv' | 'embedded' | null;
  fixed_version: string | null;
  severity: Severity;
}

export interface DependencyEdge {
  source: string;
  target: string;
  relation: string;
  blast_radius: 'high' | 'medium' | 'low';
}

export interface DependencyMappingResult {
  total_dependencies: number;
  vulnerable_dependencies: number;
  advisory_source: 'embedded' | 'osv' | 'osv_degraded';
  single_points_of_failure: string[];
  nodes: DependencyNode[];
  edges: DependencyEdge[];
}

export interface PrioritizedRisk {
  rank: number;
  title: string;
  module_source: string;
  severity: Severity;
  likelihood_score: number;
  impact_score: number;
  risk_score: number;
  financial_impact_tier: string;
  recommended_sla: string;
  action: string;
}

export interface RiskAssessmentResult {
  overall_risk_score: number;
  risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  posture_status: string;
  estimated_financial_exposure_level: 'Critical' | 'High' | 'Moderate' | 'Low';
  prioritized_risks: PrioritizedRisk[];
}

export interface RemediationPlaybook {
  priority: number;
  title: string;
  target_area: string;
  why_it_matters_financially: string;
  resilience_pattern: string;
  code_or_config_fix: string;
  detection_rule: string;
}

export interface AIInsightsResult {
  executive_summary: string;
  top_3_quick_wins: string[];
  resilience_recommendations: string[];
  playbooks: RemediationPlaybook[];
  source: 'rules' | 'llm';
  llm_model: string | null;
  llm_status: 'disabled' | 'ok' | 'error_fallback';
}

export interface ScanReport {
  scan_id: string;
  target_id: string;
  target_name: string;
  environment: string;
  created_at: string;
  modules_executed: string[];
  access_discovery: AccessDiscoveryResult | null;
  vulnerability_detection: VulnerabilityDetectionResult | null;
  attack_surface: AttackSurfaceResult | null;
  dependency_mapping: DependencyMappingResult | null;
  risk_assessment: RiskAssessmentResult | null;
  ai_insights: AIInsightsResult | null;
}

export interface DashboardOverview {
  total_targets: number;
  total_scans: number;
  average_risk_score: number;
  total_vulnerabilities: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  unauthenticated_endpoints: number;
  overprivileged_principals: number;
  vulnerable_dependencies: number;
  latest_scans: Array<{
    scan_id: string;
    target_id: string;
    target_name: string;
    environment: string;
    risk_score: number;
    risk_grade: string;
    financial_exposure: string;
    total_findings: number;
    created_at: string;
  }>;
}

export interface CreateTargetPayload {
  name: string;
  description: string;
  base_url?: string;
  environment: 'production' | 'staging' | 'development';
  business_criticality: 'mission_critical' | 'high' | 'medium' | 'low';
  owner_team: string;
  enable_live_passive_probe: boolean;
  endpoints: Array<{
    path: string;
    method: string;
    auth_type: string;
    exposed_internet: boolean;
    rate_limited: boolean;
    sensitive_data: boolean;
  }>;
  principals: Array<{
    principal_id: string;
    principal_type: 'user' | 'service_account' | 'role' | 'api_client' | 'external_integration';
    name: string;
    permissions: string[];
    resources: string[];
    mfa_enabled: boolean;
    last_active_days: number;
    cross_account: boolean;
  }>;
  dependencies: Array<{
    name: string;
    version: string;
    ecosystem: string;
    target_service?: string;
    criticality: string;
  }>;
  infrastructure: {
    https_enforced: boolean;
    tls_version: string;
    cors_allowed_origins: string[];
    cors_allow_credentials: boolean;
    waf_enabled: boolean;
    security_headers: Record<string, string>;
    open_ports: number[];
    public_storage_buckets: string[];
    privileged_containers: boolean;
    secrets_in_env_or_code: string[];
    logging_and_siem_enabled: boolean;
  };
}
