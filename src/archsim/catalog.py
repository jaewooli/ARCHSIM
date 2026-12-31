from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from archsim.models import (
    ActorCategory,
    ActorNature,
    AssetType,
    LogSourceType,
    NetworkZone,
    ScalePreset,
)


@dataclass(frozen=True)
class AssetMetadata:
    default_zone: NetworkZone
    default_exposure: Literal["public", "internal", "restricted"]
    default_vendor: str
    log_sources: tuple[LogSourceType, ...]


@dataclass(frozen=True)
class AssetInternalProfile:
    hosting_model: Literal["dedicated_server", "cluster", "managed_saas", "appliance", "endpoint_fleet"]
    running_services: tuple[str, ...]
    internal_architecture: str
    security_role: str


ASSET_INTERNAL_PROFILES: dict[AssetType, AssetInternalProfile] = {
    AssetType.WAF: AssetInternalProfile(
        "appliance", ("waf-engine", "tls-terminator", "rule-evaluator"),
        "L7 TLS Termination → OWASP/Custom Rule Inspection → Upstream Forwarder",
        "Inspects and filters inbound HTTP/HTTPS traffic before it reaches DMZ/App servers (blocks SQLi/XSS/SSRF).",
    ),
    AssetType.CDN: AssetInternalProfile(
        "managed_saas", ("edge-cache", "anycast-router", "ddos-shield"),
        "Global Edge PoPs → Static/API Cache Layer → Origin Shield",
        "Absorbs volumetric DDoS and terminates public client TLS at the global internet edge.",
    ),
    AssetType.LOAD_BALANCER: AssetInternalProfile(
        "appliance", ("l7-proxy", "health-checker", "tls-offloader"),
        "Public Listener (443) → Target Group Health Checks → Backend Routing Pool",
        "Distributes client requests across healthy backend instances while hiding private app IPs.",
    ),
    AssetType.API_GATEWAY: AssetInternalProfile(
        "managed_saas", ("api-router", "jwt-authorizer", "rate-limiter"),
        "Endpoint Router → AuthN/JWT Validation → Throttling → Service Integration",
        "Centralizes API authentication, schema validation, and rate limiting at the service perimeter.",
    ),
    AssetType.WEB_APP: AssetInternalProfile(
        "dedicated_server", ("nginx", "app-worker", "sshd", "wazuh-agent"),
        "Reverse Proxy (80/443) → Web/App Worker Pool → Session/DB Connection Pool",
        "Primary request-handling server executing user-facing business logic; high-value target for RCE/SSRF/SQLi.",
    ),
    AssetType.FIREWALL: AssetInternalProfile(
        "appliance", ("packet-filter", "nat-engine", "ids-ips-sensor"),
        "L3/L4 Stateful Packet Filter → Zone ACL Policy Table → NAT / Threat Inspection",
        "Enforces inter-zone network segmentation and blocks unauthorized east-west/north-south ports.",
    ),
    AssetType.VPN: AssetInternalProfile(
        "appliance", ("ipsec-ikev2", "ssl-vpn-daemon", "mfa-radius-client"),
        "External Tunnel Listener → IdP/MFA Auth → Virtual IP Pool → Internal Route Injection",
        "Encrypted remote-access gateway granting off-site employees and admins entry into corporate/management zones.",
    ),
    AssetType.DNS: AssetInternalProfile(
        "dedicated_server", ("dns-resolver", "zone-authoritative", "query-logger"),
        "Recursive/Authoritative Resolver → Split-Horizon Zone Records → Query Audit Stream",
        "Resolves internal and external hostnames; critical telemetry source for C2 beaconing and DNS tunneling.",
    ),
    AssetType.KUBERNETES: AssetInternalProfile(
        "cluster", ("kube-apiserver", "kubelet", "containerd", "coredns", "etcd"),
        "Control Plane (API/etcd) → Worker Nodes → Namespaced Pods & NetworkPolicies",
        "Runs containerized microservices; high-impact target for secret enumeration, RBAC abuse, and container escape.",
    ),
    AssetType.VM_SERVER: AssetInternalProfile(
        "dedicated_server", ("systemd", "sshd", "app-daemon", "wazuh-agent"),
        "OS Kernel → Systemd Services & Local Storage → Host Firewall / Agent",
        "General-purpose Linux/Windows virtual or physical server hosting internal workloads or batch jobs.",
    ),
    AssetType.SERVERLESS: AssetInternalProfile(
        "managed_saas", ("function-runtime", "event-trigger", "iam-exec-role"),
        "Event Trigger (API/Queue/Storage) → Ephemeral MicroVM → Scoped IAM Role",
        "Executes event-driven code without persistent OS hosts; security hinges on IAM role least privilege.",
    ),
    AssetType.BASTION: AssetInternalProfile(
        "dedicated_server", ("sshd", "session-recorder", "mfa-pam", "wazuh-agent"),
        "Hardened Jump Host → MFA SSH Gateway → Audited Outbound Admin Channels",
        "Single controlled choke point for privileged SSH/RDP administration into private and data tiers.",
    ),
    AssetType.MICROSERVICE: AssetInternalProfile(
        "cluster", ("grpc-http-svc", "envoy-sidecar", "metrics-exporter"),
        "Internal Service Mesh Listener → Domain Logic Handler → Downstream Data/RPC Clients",
        "Internal business-domain service communicating east-west behind API Gateway or Load Balancer.",
    ),
    AssetType.IDP_SSO: AssetInternalProfile(
        "managed_saas", ("oidc-saml-idp", "mfa-engine", "directory-sync"),
        "Identity Directory → OIDC/SAML Token Issuer → Conditional Access & MFA Policy",
        "Central authentication authority for employees and admins; compromise enables organization-wide takeover.",
    ),
    AssetType.IAM: AssetInternalProfile(
        "managed_saas", ("sts-token-service", "policy-evaluator", "cloud-audit-trail"),
        "Principal/Role Registry → STS Temporary Credentials → Resource Policy Enforcement",
        "Controls cloud API authorization and privilege boundaries; key target for privilege escalation.",
    ),
    AssetType.ACTIVE_DIRECTORY: AssetInternalProfile(
        "dedicated_server", ("lsass-ad-ds", "kerberos-kdc", "ldap-server", "dns-ad"),
        "NTDS.dit Identity Store → Kerberos KDC / LDAP / Group Policy Engine",
        "On-premises Windows domain authority (Tier-0); compromise grants full control over corporate endpoints.",
    ),
    AssetType.SECRETS_MANAGER: AssetInternalProfile(
        "managed_saas", ("vault-core", "kms-crypto-engine", "audit-backend"),
        "Encrypted Secret Storage → Dynamic Lease/Token Engine → HSM/KMS Seal",
        "Stores database passwords, API keys, and signing certificates; Tier-0 crown jewel.",
    ),
    AssetType.WORKSTATION: AssetInternalProfile(
        "endpoint_fleet", ("os-shell", "browser", "office-suite", "edr-sensor", "wazuh-agent"),
        "Employee/Admin OS Endpoints → Department /24 VLANs → Local Productivity Apps + EDR",
        "Physical employee/developer/admin PCs; primary initial-access vector via phishing, malware, and insider threats.",
    ),
    AssetType.EDR: AssetInternalProfile(
        "managed_saas", ("edr-cloud-console", "telemetry-ingestor", "response-orchestrator"),
        "Endpoint Sensor Fleet Telemetry → Behavioral Detection Engine → Host Isolation API",
        "Monitors endpoint process/file/network behavior and executes remote host containment.",
    ),
    AssetType.SIEM: AssetInternalProfile(
        "dedicated_server", ("wazuh-manager", "wazuh-indexer", "wazuh-dashboard", "filebeat"),
        "Agent/Syslog Ingestion (1514/1515/514) → Analysis & Correlation Engine → Search Indexer",
        "Central security monitoring and detection platform (#000) isolated in the management network.",
    ),
    AssetType.DLP: AssetInternalProfile(
        "managed_saas", ("content-classifier", "egress-inspector", "policy-blocker"),
        "PII/Confidential Pattern Scanner → Endpoint/Web/Storage Egress Inspection",
        "Detects and blocks unauthorized exfiltration of regulated or confidential business data.",
    ),
    AssetType.EMAIL_GATEWAY: AssetInternalProfile(
        "managed_saas", ("smtp-relay", "phishing-sandbox", "dkim-dmarc-filter"),
        "Inbound/Outbound SMTP MX → Attachment Sandbox & URL Rewriter → Mailbox Delivery",
        "Filters phishing, spoofed domains, and malicious attachments before they reach employee endpoints.",
    ),
    AssetType.DATABASE: AssetInternalProfile(
        "dedicated_server", ("db-engine", "connection-pool", "wal-backup-daemon"),
        "SQL Query Engine → Transactional Storage & Indexes → Audit Log & Encrypted Backups",
        "Stores core transactional and customer records (Tier-0 Crown Jewel); restricted to app-tier ports only.",
    ),
    AssetType.OBJECT_STORAGE: AssetInternalProfile(
        "managed_saas", ("s3-api-endpoint", "bucket-policy-engine", "kms-encryption"),
        "Bucket Namespace → IAM/Bucket ACL Policy → Server-Side Encrypted Object Store",
        "Stores backups, documents, and data-lake artifacts; frequent target of SSRF/IAM bulk exfiltration.",
    ),
    AssetType.DATA_WAREHOUSE: AssetInternalProfile(
        "managed_saas", ("olap-query-engine", "etl-loader", "columnar-storage"),
        "Analytical Query Compute → Columnar Data Marts → BI/Reporting Access Layer",
        "Aggregates enterprise-wide business and financial data; high-value target for insider bulk dumps.",
    ),
    AssetType.CACHE: AssetInternalProfile(
        "dedicated_server", ("redis-server", "sentinel-ha"),
        "In-Memory Key-Value Store → Session/Token Cache → Replication",
        "Holds active user session tokens and hot application data inside the internal data tier.",
    ),
    AssetType.CICD: AssetInternalProfile(
        "dedicated_server", ("ci-controller", "build-runner", "secret-injector", "artifact-pusher"),
        "Pipeline Orchestrator → Ephemeral Build Runners → Registry/Cluster Deploy Credentials",
        "Builds and deploys production code; compromise enables supply-chain poisoning and production takeover.",
    ),
    AssetType.GIT_REPO: AssetInternalProfile(
        "dedicated_server", ("git-http-ssh", "repo-storage", "webhook-dispatcher"),
        "Source Repositories → Branch Protection & Code Review → CI/CD Webhook Triggers",
        "Hosts proprietary source code and IaC definitions; tampering injects backdoors into downstream builds.",
    ),
    AssetType.CONTAINER_REGISTRY: AssetInternalProfile(
        "managed_saas", ("oci-registry-api", "image-blob-store", "vuln-scanner"),
        "OCI Image Repositories → Layer Blob Storage → Admission/Vulnerability Scanning",
        "Distributes signed container images to Kubernetes/ECS workloads; target of rogue image pushes.",
    ),
}


ASSET_CATALOG: dict[AssetType, AssetMetadata] = {
    AssetType.WAF: AssetMetadata(
        NetworkZone.DMZ, "public", "aws_waf", (LogSourceType.WAF, LogSourceType.HTTP_ACCESS)
    ),
    AssetType.CDN: AssetMetadata(
        NetworkZone.DMZ, "public", "cloudflare", (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
    ),
    AssetType.LOAD_BALANCER: AssetMetadata(
        NetworkZone.DMZ, "public", "aws_alb", (LogSourceType.HTTP_ACCESS,)
    ),
    AssetType.API_GATEWAY: AssetMetadata(
        NetworkZone.DMZ, "public", "aws_apigw", (LogSourceType.HTTP_ACCESS, LogSourceType.IAM_AUDIT)
    ),
    AssetType.WEB_APP: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "nginx", (LogSourceType.HTTP_ACCESS,)
    ),
    AssetType.FIREWALL: AssetMetadata(
        NetworkZone.DMZ, "public", "paloalto", (LogSourceType.FIREWALL,)
    ),
    AssetType.VPN: AssetMetadata(
        NetworkZone.DMZ, "public", "cisco_anyconnect", (LogSourceType.VPN_AUTH, LogSourceType.FIREWALL)
    ),
    AssetType.DNS: AssetMetadata(
        NetworkZone.CORPORATE, "internal", "route53", (LogSourceType.DNS_QUERY,)
    ),
    AssetType.KUBERNETES: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "aws_eks", (LogSourceType.K8S_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.VM_SERVER: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "linux_ec2", (LogSourceType.SSH_AUTH, LogSourceType.EDR_PROCESS)
    ),
    AssetType.SERVERLESS: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "aws_lambda", (LogSourceType.CLOUD_AUDIT, LogSourceType.HTTP_ACCESS)
    ),
    AssetType.BASTION: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "openssh", (LogSourceType.SSH_AUTH, LogSourceType.FIREWALL)
    ),
    AssetType.MICROSERVICE: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "grpc_svc", (LogSourceType.HTTP_ACCESS,)
    ),
    AssetType.IDP_SSO: AssetMetadata(
        NetworkZone.CLOUD_CONTROL_PLANE, "public", "okta", (LogSourceType.IDP_AUTH,)
    ),
    AssetType.IAM: AssetMetadata(
        NetworkZone.CLOUD_CONTROL_PLANE, "restricted", "aws_iam", (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.ACTIVE_DIRECTORY: AssetMetadata(
        NetworkZone.CORPORATE, "internal", "microsoft_ad", (LogSourceType.IDP_AUTH, LogSourceType.IAM_AUDIT)
    ),
    AssetType.SECRETS_MANAGER: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "hashicorp_vault", (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.WORKSTATION: AssetMetadata(
        NetworkZone.CORPORATE,
        "internal",
        "corporate_endpoint",
        (LogSourceType.EDR_PROCESS, LogSourceType.EDR_NETWORK, LogSourceType.EDR_FILE, LogSourceType.EDR_DNS),
    ),
    AssetType.EDR: AssetMetadata(
        NetworkZone.CORPORATE,
        "internal",
        "crowdstrike_falcon",
        (LogSourceType.EDR_PROCESS, LogSourceType.EDR_NETWORK, LogSourceType.EDR_FILE, LogSourceType.EDR_DNS),
    ),
    AssetType.SIEM: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "splunk", (LogSourceType.CLOUD_AUDIT,)
    ),
    AssetType.DLP: AssetMetadata(
        NetworkZone.CORPORATE, "internal", "symantec_dlp", (LogSourceType.EDR_FILE, LogSourceType.HTTP_ACCESS)
    ),
    AssetType.EMAIL_GATEWAY: AssetMetadata(
        NetworkZone.DMZ, "public", "proofpoint", (LogSourceType.EMAIL_SECURITY,)
    ),
    AssetType.DATABASE: AssetMetadata(
        NetworkZone.DATA, "restricted", "postgresql", (LogSourceType.DB_AUDIT,)
    ),
    AssetType.OBJECT_STORAGE: AssetMetadata(
        NetworkZone.DATA, "restricted", "aws_s3", (LogSourceType.STORAGE_ACCESS, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.DATA_WAREHOUSE: AssetMetadata(
        NetworkZone.DATA, "restricted", "snowflake", (LogSourceType.DB_AUDIT, LogSourceType.IDP_AUTH)
    ),
    AssetType.CACHE: AssetMetadata(
        NetworkZone.DATA, "internal", "redis", (LogSourceType.DB_AUDIT,)
    ),
    AssetType.CICD: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "github_actions", (LogSourceType.CICD_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.GIT_REPO: AssetMetadata(
        NetworkZone.MANAGEMENT, "internal", "github_enterprise", (LogSourceType.CICD_AUDIT, LogSourceType.IDP_AUTH)
    ),
    AssetType.CONTAINER_REGISTRY: AssetMetadata(
        NetworkZone.MANAGEMENT, "internal", "aws_ecr", (LogSourceType.CICD_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
}


SCALE_PRESET_TOTALS: dict[ScalePreset, int] = {
    ScalePreset.TINY: 25,
    ScalePreset.STARTUP: 80,
    ScalePreset.SMALL: 250,
    ScalePreset.MEDIUM: 1000,
    ScalePreset.ENTERPRISE: 5000,
    ScalePreset.CUSTOM: 200,
}


@dataclass(frozen=True)
class AttackScenarioSpec:
    id: str
    name: str
    description: str
    actor_category: ActorCategory
    mitre_tactics: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    required_any_assets: tuple[AssetType, ...]
    required_log_sources: tuple[LogSourceType, ...] = field(default_factory=tuple)


ATTACK_SCENARIOS: dict[str, AttackScenarioSpec] = {
    "web_exploit_and_bruteforce": AttackScenarioSpec(
        id="web_exploit_and_bruteforce",
        name="External Web Reconnaissance, Brute Force & Injection",
        description="External threat actor performs automated scanning, credential stuffing against login endpoints, and SQLi/path-traversal probing.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Reconnaissance", "Credential Access", "Initial Access"),
        mitre_techniques=("T1595", "T1110.004", "T1190"),
        required_any_assets=(
            AssetType.WAF,
            AssetType.CDN,
            AssetType.LOAD_BALANCER,
            AssetType.API_GATEWAY,
            AssetType.WEB_APP,
            AssetType.IDP_SSO,
        ),
        required_log_sources=(LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH),
    ),
    "phishing_edr_c2": AttackScenarioSpec(
        id="phishing_edr_c2",
        name="Phishing Execution -> EDR PowerShell -> Credential Dump -> C2 Beacon",
        description="Compromised employee endpoint receives malicious attachment/link, spawns encoded PowerShell via Office, runs discovery & LSASS access, and beacons to C2.",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        mitre_tactics=("Initial Access", "Execution", "Discovery", "Credential Access", "Command and Control"),
        mitre_techniques=("T1566.001", "T1059.001", "T1087", "T1003.001", "T1071.004", "T1071.001"),
        required_any_assets=(
            AssetType.WORKSTATION,
            AssetType.EDR,
            AssetType.EMAIL_GATEWAY,
        ),
        required_log_sources=(
            LogSourceType.EMAIL_SECURITY,
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_DNS,
            LogSourceType.EDR_NETWORK,
        ),
    ),
    "insider_data_exfiltration": AttackScenarioSpec(
        id="insider_data_exfiltration",
        name="Off-Hours Insider Privilege Abuse & Bulk Data Exfiltration",
        description="Authenticated internal user or admin abuses off-hours access to query large database tables or download bulk object storage files and escalate IAM permissions.",
        actor_category=ActorCategory.INSIDER_THREAT,
        mitre_tactics=("Initial Access", "Persistence", "Collection", "Exfiltration"),
        mitre_techniques=("T1078", "T1098", "T1530", "T1048"),
        required_any_assets=(
            AssetType.DATABASE,
            AssetType.OBJECT_STORAGE,
            AssetType.DATA_WAREHOUSE,
            AssetType.IAM,
            AssetType.WORKSTATION,
        ),
        required_log_sources=(
            LogSourceType.DB_AUDIT,
            LogSourceType.STORAGE_ACCESS,
            LogSourceType.IAM_AUDIT,
            LogSourceType.EDR_FILE,
        ),
    ),
    "compromised_workload_k8s_secrets": AttackScenarioSpec(
        id="compromised_workload_k8s_secrets",
        name="Compromised Service Account / CI-CD Token Lateral Movement & Secret Dump",
        description="Hijacked service account or CI/CD runner token lists Kubernetes secrets, accesses Secrets Manager, and attempts anomalous cloud API calls.",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        mitre_tactics=("Credential Access", "Discovery", "Execution"),
        mitre_techniques=("T1552.007", "T1087.004", "T1609"),
        required_any_assets=(
            AssetType.KUBERNETES,
        ),
        required_log_sources=(
            LogSourceType.K8S_AUDIT,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.IAM_AUDIT,
        ),
    ),
    "ransomware_encryption_chain": AttackScenarioSpec(
        id="ransomware_encryption_chain",
        name="Endpoint Ransomware Staging, Shadow Copy Inhibit & Encryption",
        description="Compromised endpoint stages ransomware payload, inhibits recovery/backups, encrypts user files (.locked), optionally deletes S3 objects, and beacons to C2.",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        mitre_tactics=("Execution", "Impact", "Command and Control"),
        mitre_techniques=("T1059.001", "T1490", "T1486", "T1071.001"),
        required_any_assets=(AssetType.EDR, AssetType.WORKSTATION),
        required_log_sources=(
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_FILE,
            LogSourceType.EDR_NETWORK,
            LogSourceType.STORAGE_ACCESS,
        ),
    ),
    "cicd_supply_chain_compromise": AttackScenarioSpec(
        id="cicd_supply_chain_compromise",
        name="CI/CD Pipeline Poisoning, OIDC Role Abuse & Rogue Image Deploy",
        description="Compromised build identity modifies pipeline workflow, assumes deployment IAM role, pushes poisoned container image, and rolls out tampered workload.",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        mitre_tactics=("Initial Access", "Persistence", "Execution"),
        mitre_techniques=("T1195.002", "T1098", "T1610"),
        required_any_assets=(AssetType.CICD, AssetType.GIT_REPO, AssetType.CONTAINER_REGISTRY),
        required_log_sources=(
            LogSourceType.CICD_AUDIT,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.K8S_AUDIT,
            LogSourceType.IAM_AUDIT,
        ),
    ),
    "cloud_imds_ssrf": AttackScenarioSpec(
        id="cloud_imds_ssrf",
        name="Cloud SSRF -> Instance Metadata Token Theft & S3 Enumeration",
        description="External attacker exploits SSRF against public web/API layer to query 169.254.169.254 metadata, validates stolen STS credentials, and accesses object storage.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Credential Access", "Collection"),
        mitre_techniques=("T1190", "T1552.005", "T1530"),
        required_any_assets=(
            AssetType.API_GATEWAY,
            AssetType.WEB_APP,
            AssetType.LOAD_BALANCER,
            AssetType.WAF,
        ),
        required_log_sources=(
            LogSourceType.HTTP_ACCESS,
            LogSourceType.WAF,
            LogSourceType.IAM_AUDIT,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.STORAGE_ACCESS,
        ),
    ),
    "dns_tunneling_exfiltration": AttackScenarioSpec(
        id="dns_tunneling_exfiltration",
        name="DNS Tunneling Chunked Staging & TXT Query Exfiltration",
        description="Compromised endpoint stages encoded archive locally and exfiltrates chunked base32-like labels via high-entropy DNS TXT queries.",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        mitre_tactics=("Collection", "Command and Control", "Exfiltration"),
        mitre_techniques=("T1560", "T1071.004", "T1048.003"),
        required_any_assets=(AssetType.DNS, AssetType.EDR, AssetType.WORKSTATION),
        required_log_sources=(
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_DNS,
            LogSourceType.DNS_QUERY,
        ),
    ),
    "impossible_travel_account_takeover": AttackScenarioSpec(
        id="impossible_travel_account_takeover",
        name="Impossible Travel SSO/VPN Account Takeover & MFA Persistence",
        description="Valid credentials are used from a domestic origin IP followed within minutes by an authentication from an impossibly distant country and anomalous MFA registration.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Defense Evasion", "Persistence"),
        mitre_techniques=("T1078", "T1078.004", "T1098"),
        required_any_assets=(AssetType.IDP_SSO, AssetType.VPN),
        required_log_sources=(
            LogSourceType.IDP_AUTH,
            LogSourceType.VPN_AUTH,
            LogSourceType.IAM_AUDIT,
            LogSourceType.CLOUD_AUDIT,
        ),
    ),
    "container_escape_host_takeover": AttackScenarioSpec(
        id="container_escape_host_takeover",
        name="Privileged Pod Escape via hostPath / nsenter & Host Credential Dump",
        description="Compromised Kubernetes workload deploys a privileged hostPath pod, breaks out to the Linux host namespace via nsenter, and reads /host/etc/shadow.",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        mitre_tactics=("Execution", "Privilege Escalation", "Credential Access"),
        mitre_techniques=("T1610", "T1611", "T1003.008"),
        required_any_assets=(AssetType.KUBERNETES, AssetType.VM_SERVER),
        required_log_sources=(
            LogSourceType.K8S_AUDIT,
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_FILE,
        ),
    ),
    "dynamic_graph_intrusion": AttackScenarioSpec(
        id="dynamic_graph_intrusion",
        name="Dynamic Graph-Aware Multi-Hop Intrusion (SG / NetworkPolicy Ports)",
        description="Dynamically discovers an intrusion path along actual topology edges from public/edge entrypoints to high-value data assets while enforcing Security Group and NetworkPolicy allowed ports.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Discovery", "Lateral Movement", "Collection"),
        mitre_techniques=("T1190", "T1046", "T1021", "T1005"),
        required_any_assets=(
            AssetType.WAF,
            AssetType.FIREWALL,
            AssetType.LOAD_BALANCER,
            AssetType.API_GATEWAY,
            AssetType.WEB_APP,
            AssetType.KUBERNETES,
            AssetType.VM_SERVER,
        ),
        required_log_sources=(
            LogSourceType.WAF,
            LogSourceType.HTTP_ACCESS,
            LogSourceType.FIREWALL,
            LogSourceType.DB_AUDIT,
            LogSourceType.STORAGE_ACCESS,
            LogSourceType.K8S_AUDIT,
        ),
    ),
    "firewall_vpn_exploit_lateral": AttackScenarioSpec(
        id="firewall_vpn_exploit_lateral",
        name="Perimeter Firewall / VPN Appliance Exploit & Internal Lateral Pivot",
        description="External adversary exploits a perimeter VPN/firewall vulnerability (CVE-2024-3400 style), establishes tunnel access, scans internal subnets, and pivots to application servers.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Discovery", "Lateral Movement"),
        mitre_techniques=("T1190", "T1133", "T1046", "T1021"),
        required_any_assets=(AssetType.FIREWALL, AssetType.VPN),
        required_log_sources=(LogSourceType.FIREWALL, LogSourceType.VPN_AUTH),
    ),
    "bastion_ssh_bruteforce_pivot": AttackScenarioSpec(
        id="bastion_ssh_bruteforce_pivot",
        name="Bastion SSH Brute-Force, Privilege Escalation & Internal DB Pivot",
        description="External attacker sprays SSH credentials against a jump host/bastion, elevates privileges via sudo, and pivots toward internal application or database tiers.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Credential Access", "Privilege Escalation", "Lateral Movement"),
        mitre_techniques=("T1110", "T1021.004", "T1548.003", "T1078"),
        required_any_assets=(AssetType.BASTION, AssetType.VM_SERVER),
        required_log_sources=(LogSourceType.SSH_AUTH,),
    ),
    "redis_cache_unauth_rce": AttackScenarioSpec(
        id="redis_cache_unauth_rce",
        name="Unauthenticated Redis / Cache Config Tampering & Session Dump",
        description="Compromised internal service accesses an unauthenticated Redis/cache node, abuses CONFIG SET/SLAVEOF, and dumps session tokens or sensitive cached records.",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        mitre_tactics=("Initial Access", "Execution", "Credential Access", "Collection"),
        mitre_techniques=("T1190", "T1059", "T1552", "T1005"),
        required_any_assets=(AssetType.CACHE, AssetType.DATABASE),
        required_log_sources=(LogSourceType.DB_AUDIT,),
    ),
    "ad_kerberoasting_dcsync": AttackScenarioSpec(
        id="ad_kerberoasting_dcsync",
        name="Active Directory SPN Discovery, Kerberoasting & DCSync Dump",
        description="Compromised endpoint enumerates domain SPNs, requests TGS tickets for offline cracking (Kerberoasting), authenticates with a privileged account, and performs DCSync.",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        mitre_tactics=("Discovery", "Credential Access", "Lateral Movement"),
        mitre_techniques=("T1087.002", "T1558.003", "T1003.006"),
        required_any_assets=(AssetType.ACTIVE_DIRECTORY, AssetType.IDP_SSO),
        required_log_sources=(LogSourceType.IAM_AUDIT,),
    ),
    "ai_rag_prompt_injection_exfil": AttackScenarioSpec(
        id="ai_rag_prompt_injection_exfil",
        name="AI / RAG Prompt Injection -> Vector Store Retrieval & Model Exfiltration",
        description="External attacker crafts indirect prompt injection against an AI/LLM API gateway, tricks the RAG pipeline into leaking restricted documents, and pulls model/data artifacts from object storage.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Collection", "Exfiltration"),
        mitre_techniques=("T1190", "T1213", "T1530"),
        required_any_assets=(AssetType.API_GATEWAY, AssetType.WEB_APP, AssetType.MICROSERVICE),
        required_log_sources=(LogSourceType.HTTP_ACCESS,),
    ),
    "api_bola_idor_mass_harvest": AttackScenarioSpec(
        id="api_bola_idor_mass_harvest",
        name="API Gateway JWT Replay & BOLA / IDOR Mass Record Harvesting",
        description="External attacker replays a stolen bearer token against API endpoints, enumerates sequential object IDs (BOLA/IDOR), and harvests bulk PII records from the database.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Discovery", "Collection"),
        mitre_techniques=("T1078", "T1190", "T1213", "T1530"),
        required_any_assets=(AssetType.API_GATEWAY, AssetType.WEB_APP, AssetType.LOAD_BALANCER),
        required_log_sources=(LogSourceType.HTTP_ACCESS,),
    ),
    "secrets_vault_credential_harvest": AttackScenarioSpec(
        id="secrets_vault_credential_harvest",
        name="Secrets Manager / Vault Bulk Credential Harvest & IAM Role Abuse",
        description="Compromised workload identity enumerates Secrets Manager/Vault paths in bulk, reads database/API credentials, and assumes elevated cloud IAM roles.",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        mitre_tactics=("Credential Access", "Discovery", "Privilege Escalation"),
        mitre_techniques=("T1555", "T1552", "T1078.004"),
        required_any_assets=(AssetType.SECRETS_MANAGER, AssetType.IAM, AssetType.KUBERNETES),
        required_log_sources=(LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT),
    ),
    "webshell_persistence_and_pivot": AttackScenarioSpec(
        id="webshell_persistence_and_pivot",
        name="WAF Evasion, Webshell Drop Persistence & Host Lateral Pivot",
        description="External attacker bypasses edge WAF inspection via chunked upload, drops a webshell on the web tier, executes reconnaissance commands, and pivots inward.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Initial Access", "Persistence", "Execution", "Lateral Movement"),
        mitre_techniques=("T1190", "T1505.003", "T1059.004", "T1021"),
        required_any_assets=(AssetType.WEB_APP, AssetType.WAF, AssetType.VM_SERVER),
        required_log_sources=(LogSourceType.HTTP_ACCESS, LogSourceType.WAF),
    ),
    "cloud_iam_privilege_escalation": AttackScenarioSpec(
        id="cloud_iam_privilege_escalation",
        name="Cloud IAM Policy Enumeration, PassRole Escalation & S3 Impact",
        description="Compromised insider/IAM identity enumerates attached policies, attaches an overly permissive role policy via iam:PassRole/PutRolePolicy, and accesses sensitive storage.",
        actor_category=ActorCategory.INSIDER_THREAT,
        mitre_tactics=("Discovery", "Privilege Escalation", "Collection"),
        mitre_techniques=("T1087.004", "T1098", "T1530"),
        required_any_assets=(AssetType.IAM, AssetType.IDP_SSO, AssetType.OBJECT_STORAGE),
        required_log_sources=(LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT),
    ),
}


ACTOR_DISPLAY_NAMES: dict[ActorCategory, tuple[str, ActorNature]] = {
    ActorCategory.EXTERNAL_CUSTOMER: ("External Authenticated Customer", ActorNature.HUMAN),
    ActorCategory.EXTERNAL_ANONYMOUS: ("External Anonymous Visitor / Crawler", ActorNature.HUMAN),
    ActorCategory.INTERNAL_EMPLOYEE: ("Internal Corporate Employee (EDR Endpoint)", ActorNature.HUMAN),
    ActorCategory.INTERNAL_DEVELOPER: ("Internal Software / DevOps Engineer", ActorNature.HUMAN),
    ActorCategory.PRIVILEGED_ADMIN: ("Privileged Cloud / Infra / DB Admin", ActorNature.HUMAN),
    ActorCategory.SERVICE_ACCOUNT: ("Service Account / Microservice Workload", ActorNature.MACHINE),
    ActorCategory.CICD_AUTOMATION: ("CI/CD Pipeline & Deployment Runner", ActorNature.MACHINE),
    ActorCategory.SECURITY_AGENT: ("Security Scanner / EDR & SIEM Collector", ActorNature.MACHINE),
    ActorCategory.THIRD_PARTY_PARTNER: ("Third-Party B2B API Partner / Vendor", ActorNature.MACHINE),
    ActorCategory.EXTERNAL_ATTACKER: ("External Threat Actor (Web / Auth Attack)", ActorNature.THREAT),
    ActorCategory.COMPROMISED_ENDPOINT: ("Compromised Corporate Endpoint (EDR Malware/C2)", ActorNature.THREAT),
    ActorCategory.INSIDER_THREAT: ("Malicious / Compromised Insider (Exfiltration)", ActorNature.THREAT),
    ActorCategory.COMPROMISED_SERVICE: ("Hijacked Service / Workload Identity", ActorNature.THREAT),
}
