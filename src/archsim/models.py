"""Canonical Pydantic models for infrastructure, predicted mock actors, and security telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class AssetType(str, Enum):
    # Perimeter & Network
    WAF = "waf"
    CDN = "cdn"
    LOAD_BALANCER = "load_balancer"
    API_GATEWAY = "api_gateway"
    WEB_APP = "web_app"
    FIREWALL = "firewall"
    VPN = "vpn"
    DNS = "dns"

    # Compute & Workloads
    KUBERNETES = "kubernetes"
    VM_SERVER = "vm_server"
    SERVERLESS = "serverless"
    BASTION = "bastion"
    MICROSERVICE = "microservice"

    # Identity & Access
    IDP_SSO = "idp_sso"
    IAM = "iam"
    ACTIVE_DIRECTORY = "active_directory"
    SECRETS_MANAGER = "secrets_manager"

    # Corporate Endpoints & Security Stack
    WORKSTATION = "workstation"
    EDR = "edr"
    SIEM = "siem"
    DLP = "dlp"
    EMAIL_GATEWAY = "email_gateway"

    # Data & Storage
    DATABASE = "database"
    OBJECT_STORAGE = "object_storage"
    DATA_WAREHOUSE = "data_warehouse"
    CACHE = "cache"

    # DevOps & CI/CD
    CICD = "cicd"
    GIT_REPO = "git_repo"
    CONTAINER_REGISTRY = "container_registry"


class NetworkZone(str, Enum):
    INTERNET = "internet"
    DMZ = "dmz"
    CORPORATE = "corporate"
    PRIVATE_APP = "private_app"
    DATA = "data"
    MANAGEMENT = "management"
    CLOUD_CONTROL_PLANE = "cloud_control_plane"


class LogSourceType(str, Enum):
    EDR_PROCESS = "edr_process"
    EDR_NETWORK = "edr_network"
    EDR_FILE = "edr_file"
    EDR_DNS = "edr_dns"
    IDP_AUTH = "idp_auth"
    IAM_AUDIT = "iam_audit"
    SSH_AUTH = "ssh_auth"
    VPN_AUTH = "vpn_auth"
    WAF = "waf"
    HTTP_ACCESS = "http_access"
    FIREWALL = "firewall"
    DNS_QUERY = "dns_query"
    CLOUD_AUDIT = "cloud_audit"
    K8S_AUDIT = "k8s_audit"
    DB_AUDIT = "db_audit"
    STORAGE_ACCESS = "storage_access"
    CICD_AUDIT = "cicd_audit"
    EMAIL_SECURITY = "email_security"


class InfraComponent(BaseModel):
    id: str
    name: str
    type: AssetType
    zone: NetworkZone = NetworkZone.PRIVATE_APP
    vendor: str = "generic"
    exposure: Literal["public", "internal", "restricted"] = "internal"
    criticality: Literal["tier0_crown_jewel", "tier1_critical", "tier2_standard"] | None = None
    vulnerabilities: list[str] = Field(default_factory=list)
    ip_address: str | None = None
    fqdn: str | None = None
    log_sources: list[LogSourceType] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class InfraEdge(BaseModel):
    source: str
    target: str
    protocol: str = "https"
    allowed_ports: list[int] = Field(default_factory=list)
    description: str = ""


class ArchitectureSpec(BaseModel):
    name: str
    description: str = ""
    source_format: str = "topology_yaml"
    components: list[InfraComponent] = Field(default_factory=list)
    edges: list[InfraEdge] = Field(default_factory=list)
    environments: list[str] = Field(default_factory=lambda: ["production"])
    detected_log_sources: list[LogSourceType] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ActorCategory(str, Enum):
    EXTERNAL_CUSTOMER = "external_customer"
    EXTERNAL_ANONYMOUS = "external_anonymous"
    INTERNAL_EMPLOYEE = "internal_employee"
    INTERNAL_DEVELOPER = "internal_developer"
    PRIVILEGED_ADMIN = "privileged_admin"
    SERVICE_ACCOUNT = "service_account"
    CICD_AUTOMATION = "cicd_automation"
    SECURITY_AGENT = "security_agent"
    THIRD_PARTY_PARTNER = "third_party_partner"
    # Threat & anomalous actors
    EXTERNAL_ATTACKER = "external_attacker"
    COMPROMISED_ENDPOINT = "compromised_endpoint"
    INSIDER_THREAT = "insider_threat"
    COMPROMISED_SERVICE = "compromised_service"


class ActorNature(str, Enum):
    HUMAN = "human"
    MACHINE = "machine"
    THREAT = "threat"


class ScalePreset(str, Enum):
    TINY = "tiny"
    STARTUP = "startup"
    SMALL = "small"
    MEDIUM = "medium"
    ENTERPRISE = "enterprise"
    CUSTOM = "custom"


class VolumeProfile(str, Enum):
    COMPACT = "compact"
    REALISTIC = "realistic"
    HIGH_NOISE = "high_noise"


SCALE_PRESET_BASE_TOTALS: dict[ScalePreset, int] = {
    ScalePreset.TINY: 25,
    ScalePreset.STARTUP: 80,
    ScalePreset.SMALL: 250,
    ScalePreset.MEDIUM: 1000,
    ScalePreset.ENTERPRISE: 5000,
    ScalePreset.CUSTOM: 200,
}

MAX_EFFECTIVE_ACTORS = 50_000
MAX_ESTIMATED_EVENTS = 2_500_000


class ScaleConfig(BaseModel):
    preset: ScalePreset = ScalePreset.SMALL
    total_actors: int | None = Field(default=None, ge=1, le=50000)
    scale_multiplier: float = Field(default=1.0, gt=0.0, le=100.0)
    category_overrides: dict[ActorCategory, Annotated[int, Field(ge=0)]] = Field(default_factory=dict)
    threat_ratio: float = Field(default=0.05, ge=0.0, le=0.5)
    attack_scenarios: list[str] = Field(default_factory=list)
    duration_minutes: int = Field(default=60, ge=1, le=10080)
    events_per_actor: float = Field(default=6.0, gt=0.0, le=500.0)
    volume_profile: VolumeProfile = VolumeProfile.COMPACT
    start_time: datetime | None = None
    seed: int = 42

    @field_validator("category_overrides", mode="after")
    @classmethod
    def _validate_category_overrides_nonneg(cls, v: dict[ActorCategory, int]) -> dict[ActorCategory, int]:
        for cat, cnt in v.items():
            if cnt < 0:
                raise ValueError(f"category_overrides[{cat.value}] must be >= 0 (got {cnt})")
        return v

    @model_validator(mode="after")
    def _validate_effective_scale_caps(self) -> ScaleConfig:
        base_total = (
            self.total_actors
            if self.total_actors is not None
            else SCALE_PRESET_BASE_TOTALS.get(self.preset, 250)
        )
        effective_actors = max(1, round(base_total * self.scale_multiplier))
        if effective_actors > MAX_EFFECTIVE_ACTORS:
            raise ValueError(
                f"Effective actor count ({effective_actors}) exceeds maximum allowed ({MAX_EFFECTIVE_ACTORS})."
            )
        est_events = effective_actors * self.events_per_actor
        if est_events > MAX_ESTIMATED_EVENTS:
            raise ValueError(
                f"Estimated baseline event count ({int(est_events)}) exceeds maximum allowed ({MAX_ESTIMATED_EVENTS})."
            )
        return self

    @field_validator("start_time", mode="after")
    @classmethod
    def _normalize_start_time_utc(cls, v: datetime | None) -> datetime | None:
        if v is None:
            return None
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)


class ActorCohortPrediction(BaseModel):
    category: ActorCategory
    nature: ActorNature
    display_name: str
    count: int
    ratio: float
    rationale: str
    triggering_components: list[str] = Field(default_factory=list)
    expected_log_sources: list[LogSourceType] = Field(default_factory=list)
    is_threat: bool = False
    assigned_scenarios: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class EndpointProfile(BaseModel):
    hostname: str
    os_type: Literal["windows", "macos", "linux"]
    os_version: str
    edr_vendor: str
    edr_agent_id: str
    local_ip: str
    mac_address: str


class BehaviorProfile(BaseModel):
    active_hours_utc: tuple[int, int] = (0, 23)
    activity_level: Literal["low", "medium", "high", "burst"] = "medium"
    privilege_level: Literal["anonymous", "standard", "elevated", "admin", "system"] = "standard"
    typical_actions: list[str] = Field(default_factory=list)
    target_components: list[str] = Field(default_factory=list)


class MockActor(BaseModel):
    actor_id: str
    category: ActorCategory
    nature: ActorNature
    username: str
    display_name: str
    email: str | None = None
    department: str | None = None
    role: str
    source_ip: str
    geo_country: str
    user_agent: str | None = None
    endpoint: EndpointProfile | None = None
    behavior: BehaviorProfile
    log_sources: list[LogSourceType] = Field(default_factory=list)
    is_threat: bool = False
    assigned_scenario: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)


class PredictionResult(BaseModel):
    architecture_name: str
    scale_config: ScaleConfig
    total_actors: int
    baseline_actors: int
    threat_actors: int
    cohorts: list[ActorCohortPrediction]
    actors: list[MockActor]
    log_source_coverage: dict[str, int] = Field(default_factory=dict)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    event_id: str
    timestamp: datetime
    log_source: LogSourceType
    vendor: str
    event_type: str
    action: str
    outcome: Literal["success", "failure", "blocked", "alert"]
    severity: Severity
    actor_id: str
    actor_category: ActorCategory
    username: str
    src_ip: str
    dst_ip: str | None = None
    dst_component: str
    hostname: str | None = None
    edr_agent_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str | None = None
    labels: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="after")
    @classmethod
    def _normalize_timestamp_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)


class SimulationSummary(BaseModel):
    architecture_name: str
    total_actors: int
    threat_actors: int
    total_events: int
    malicious_events: int
    benign_events: int
    events_by_log_source: dict[str, int] = Field(default_factory=dict)
    events_by_actor_category: dict[str, int] = Field(default_factory=dict)
    events_by_severity: dict[str, int] = Field(default_factory=dict)
    mitre_technique_counts: dict[str, int] = Field(default_factory=dict)
    malicious_hits_by_component: dict[str, int] = Field(default_factory=dict)
    time_range_start: datetime | None = None
    time_range_end: datetime | None = None


class SimulationResult(BaseModel):
    prediction: PredictionResult
    summary: SimulationSummary
    events: list[SecurityEvent]
