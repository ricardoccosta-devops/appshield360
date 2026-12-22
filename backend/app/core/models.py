from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

REDACTED = "***REDACTED***"
_SECRET_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,99}$")

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Token = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
ShortCode = Annotated[str, StringConstraints(strip_whitespace=True, max_length=32)]
LongText = Annotated[str, StringConstraints(max_length=2000)]
Port = Annotated[int, Field(ge=1, le=65535)]


def redact_secret(entry: str) -> str:
    """Keep only the secret's identifier so its value is never stored, logged or returned."""
    for separator in ("=", ":"):
        name, found, value = entry.partition(separator)
        name = name.strip()
        if found and _SECRET_NAME_RE.match(name) and value.strip().strip("="):
            return f"{name}={REDACTED}"
    return REDACTED


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ModuleName(str, Enum):
    ACCESS_DISCOVERY = "access_discovery"
    VULNERABILITY_DETECTION = "vulnerability_detection"
    ATTACK_SURFACE = "attack_surface"
    DEPENDENCY_MAPPING = "dependency_mapping"
    RISK_ASSESSMENT = "risk_assessment"
    AI_INSIGHTS = "ai_insights"


class EnvironmentType(str, Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class CriticalityLevel(str, Enum):
    MISSION_CRITICAL = "mission_critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EndpointSpec(BaseModel):
    path: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    method: Annotated[str, StringConstraints(pattern=r"^[A-Za-z]{3,7}$")] = "GET"
    auth_type: ShortCode = "none"  # none, jwt, oauth2, api_key, basic, mtls
    exposed_internet: bool = True
    rate_limited: bool = False
    description: LongText = ""
    sensitive_data: bool = False


class AccessPrincipal(BaseModel):
    principal_id: Name
    principal_type: Literal["user", "service_account", "role", "api_client", "external_integration"]
    name: Name
    permissions: list[Token] = Field(default_factory=list, max_length=200)
    resources: list[Token] = Field(default_factory=list, max_length=200)
    mfa_enabled: bool = True
    last_active_days: int = Field(default=0, ge=0, le=36500)
    cross_account: bool = False


class DependencyItem(BaseModel):
    name: Name
    version: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    ecosystem: ShortCode = "pip"  # pip, npm, container, service, database
    target_service: Name | None = None
    criticality: ShortCode = "normal"


class InfrastructureConfig(BaseModel):
    https_enforced: bool = True
    tls_version: ShortCode = "TLS 1.3"
    cors_allowed_origins: list[Token] = Field(default_factory=list, max_length=100)
    cors_allow_credentials: bool = False
    waf_enabled: bool = False
    security_headers: dict[
        Annotated[str, StringConstraints(max_length=100)],
        Annotated[str, StringConstraints(max_length=2000)],
    ] = Field(default_factory=dict, max_length=50)
    open_ports: list[Port] = Field(default_factory=list, max_length=1000)
    public_storage_buckets: list[Token] = Field(default_factory=list, max_length=200)
    privileged_containers: bool = False
    secrets_in_env_or_code: list[str] = Field(default_factory=list, max_length=200)
    logging_and_siem_enabled: bool = True

    @field_validator("secrets_in_env_or_code")
    @classmethod
    def _redact_secrets(cls, entries: list[str]) -> list[str]:
        return [redact_secret(entry) for entry in entries]


class CreateTargetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Name
    description: LongText = ""
    base_url: str | None = None
    environment: EnvironmentType = EnvironmentType.PRODUCTION
    business_criticality: CriticalityLevel = CriticalityLevel.HIGH
    owner_team: Name = "Platform Engineering"
    endpoints: list[EndpointSpec] = Field(default_factory=list, max_length=500)
    principals: list[AccessPrincipal] = Field(default_factory=list, max_length=500)
    dependencies: list[DependencyItem] = Field(default_factory=list, max_length=1000)
    infrastructure: InfrastructureConfig = Field(default_factory=InfrastructureConfig)
    openapi_spec: dict[str, Any] | None = None
    enable_live_passive_probe: bool = False

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        value = value.strip()
        if len(value) > 2048:
            raise ValueError("base_url exceeds 2048 characters")
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be an absolute http(s) URL")
        if parsed.username or parsed.password:
            raise ValueError("base_url must not embed credentials")
        return value


class TargetApplication(CreateTargetRequest):
    id: Annotated[str, StringConstraints(min_length=1, max_length=120)]


# --- Module Outputs ---

class DiscoveredEndpoint(BaseModel):
    path: str
    method: str
    auth_type: str
    authenticated: bool
    exposed_internet: bool
    rate_limited: bool
    sensitive_data: bool
    risk_flag: str | None = None
    source: str = "manifest"  # manifest | openapi | live_probe


class DiscoveredPermissionGap(BaseModel):
    principal_id: str
    principal_name: str
    principal_type: str
    issue: str
    severity: Severity
    permissions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    recommendation: str


class AccessDiscoveryResult(BaseModel):
    total_endpoints: int
    unauthenticated_endpoints: int
    sensitive_unauthenticated: int
    total_principals: int
    overprivileged_principals: int
    endpoints: list[DiscoveredEndpoint] = Field(default_factory=list)
    permission_gaps: list[DiscoveredPermissionGap] = Field(default_factory=list)
    integrations: list[str] = Field(default_factory=list)
    live_probe_status: str = "not_requested"


class VulnerabilityFinding(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    cwe: str
    owasp_ref: str
    affected_asset: str
    evidence: str
    remediation: str
    early_detection_signal: str


class VulnerabilityDetectionResult(BaseModel):
    total_findings: int
    by_severity: dict[str, int] = Field(default_factory=dict)
    findings: list[VulnerabilityFinding] = Field(default_factory=list)


class SurfaceNode(BaseModel):
    id: str
    label: str
    node_type: Literal["internet_ingress", "api_endpoint", "internal_service", "storage", "integration", "port"]
    exposure: Literal["public", "internal", "restricted"]
    risk_level: Severity
    details: str


class AttackSurfaceResult(BaseModel):
    exposure_score: int  # 0-100
    public_entry_points: int
    internal_assets: int
    shadow_or_admin_endpoints: int
    open_ports: list[int] = Field(default_factory=list)
    nodes: list[SurfaceNode] = Field(default_factory=list)


class DependencyNode(BaseModel):
    id: str
    name: str
    version: str
    ecosystem: str
    vulnerable: bool = False
    advisory: str | None = None
    advisory_ids: list[str] = Field(default_factory=list)
    advisory_source: Literal["osv", "embedded"] | None = None
    fixed_version: str | None = None
    severity: Severity = Severity.INFO


class DependencyEdge(BaseModel):
    source: str
    target: str
    relation: str
    blast_radius: Literal["high", "medium", "low"] = "low"


class DependencyMappingResult(BaseModel):
    total_dependencies: int
    vulnerable_dependencies: int
    # embedded = built-in list only; osv = live OSV.dev data; osv_degraded = OSV failed for some packages.
    advisory_source: Literal["embedded", "osv", "osv_degraded"] = "embedded"
    single_points_of_failure: list[str] = Field(default_factory=list)
    nodes: list[DependencyNode] = Field(default_factory=list)
    edges: list[DependencyEdge] = Field(default_factory=list)


class PrioritizedRisk(BaseModel):
    rank: int
    title: str
    module_source: str
    severity: Severity
    likelihood_score: float  # 1-10
    impact_score: float  # 1-10
    risk_score: float  # 0-100
    financial_impact_tier: str
    recommended_sla: str
    action: str


class RiskAssessmentResult(BaseModel):
    overall_risk_score: float  # 0-100
    risk_grade: Literal["A", "B", "C", "D", "F"]
    posture_status: str
    estimated_financial_exposure_level: Literal["Critical", "High", "Moderate", "Low"]
    prioritized_risks: list[PrioritizedRisk] = Field(default_factory=list)


class RemediationPlaybook(BaseModel):
    priority: int
    title: str
    target_area: str
    why_it_matters_financially: str
    resilience_pattern: str
    code_or_config_fix: str
    detection_rule: str


class AIInsightsResult(BaseModel):
    executive_summary: str
    top_3_quick_wins: list[str] = Field(default_factory=list)
    resilience_recommendations: list[str] = Field(default_factory=list)
    playbooks: list[RemediationPlaybook] = Field(default_factory=list)
    # Who wrote the narrative fields above. Playbooks are always produced by the rule engine.
    source: Literal["rules", "llm"] = "rules"
    llm_model: str | None = None
    llm_status: Literal["disabled", "ok", "error_fallback"] = "disabled"


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: Annotated[str, StringConstraints(min_length=1, max_length=120)]
    modules: list[ModuleName] = Field(default_factory=lambda: list(ModuleName), max_length=len(ModuleName))


class ScanReport(BaseModel):
    scan_id: str
    target_id: str
    target_name: str
    environment: EnvironmentType
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    modules_executed: list[ModuleName] = Field(default_factory=list)
    access_discovery: AccessDiscoveryResult | None = None
    vulnerability_detection: VulnerabilityDetectionResult | None = None
    attack_surface: AttackSurfaceResult | None = None
    dependency_mapping: DependencyMappingResult | None = None
    risk_assessment: RiskAssessmentResult | None = None
    ai_insights: AIInsightsResult | None = None
