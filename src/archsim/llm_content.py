"""LLM-generated domain context & per-component telemetry plans with strict guardrails and offline fallback."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from archsim.guardrails import ANON_FORBIDDEN_PATH_TOKENS, has_leak_marker
from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import ArchitectureSpec, AssetType, InfraComponent
from archsim.simulator.episodes import EpisodeTemplate, build_fallback_episodes, sanitize_episodes

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_K8S_NS_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BUCKET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$")
_DEPT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,31}$")
_SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_STORAGE_PREFIX_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(?:DROP|TRUNCATE|DELETE|ALTER|GRANT|REVOKE|CREATE|EXEC|EXECUTE|COPY|CALL|MERGE)\b",
    re.IGNORECASE,
)


_CACHE_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9_:-]{1,40}$")
_FILENAME_RE = re.compile(r"^[A-Za-z0-9가-힣._-]{3,80}$")
_IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{2,120}$")
_BASELINE_ACTOR_KEYS: frozenset[str] = frozenset(
    {
        "external_customer",
        "external_anonymous",
        "internal_employee",
        "internal_developer",
        "privileged_admin",
        "service_account",
        "cicd_automation",
        "security_agent",
        "third_party_partner",
    }
)


class DomainContext(BaseModel):
    """Organization, business operations, and industry semantics injected into actors and telemetry."""

    industry: str = "general"
    business_model: str = "general"
    service_summary: str = ""
    business_workflows: list[str] = Field(default_factory=list)
    corporate_domain: str = "corp.example.com"
    customer_email_domain: str = "mail.example.net"
    corp_departments: list[str] = Field(
        default_factory=lambda: ["Operations", "Finance", "Sales", "Admin"]
    )
    eng_departments: list[str] = Field(
        default_factory=lambda: ["PlatformEng", "BackendEng", "DataEng"]
    )
    admin_departments: list[str] = Field(
        default_factory=lambda: ["CloudSRE", "SecOps", "ITInfra"]
    )
    service_names: list[str] = Field(
        default_factory=lambda: [
            "core-api", "auth-svc", "worker-svc", "billing-svc",
            "search-svc", "report-svc",
        ]
    )
    sso_apps: list[str] = Field(
        default_factory=lambda: ["Admin Console", "GitHub Enterprise", "Slack", "Internal Portal"]
    )
    git_repos: list[str] = Field(default_factory=lambda: ["corp/core-platform", "corp/web-portal"])
    email_subjects: list[str] = Field(
        default_factory=lambda: ["Weekly Ops Digest", "Monthly Billing Summary", "System Maintenance Notice"]
    )
    benign_domains: list[str] = Field(
        default_factory=lambda: [
            "sso.corp.example.com", "api.corp.example.com", "slack.com", "github.com",
            "pypi.org", "aws.amazon.com",
        ]
    )
    benign_filenames: list[str] = Field(
        default_factory=lambda: [
            "Q4_Summary.xlsx", "Operations_Guide.pdf", "notes.md", "deploy.yaml", "invoice_042.pdf",
        ]
    )
    benign_win_processes: list[tuple[str, str, str]] = Field(default_factory=list)
    benign_unix_processes: list[tuple[str, str, str]] = Field(default_factory=list)
    cloud_operations: list[tuple[str, str]] = Field(default_factory=list)
    actor_weight_multipliers: dict[str, float] = Field(default_factory=dict)


class ComponentTelemetrySpec(BaseModel):
    """Per-component telemetry payloads (URIs, SQL, buckets, namespaces, cache, DLP, files)."""

    http_public_paths: list[tuple[str, str, int]] = Field(
        default_factory=lambda: [
            ("GET", "/", 200),
            ("GET", "/api/v1/status", 200),
            ("GET", "/robots.txt", 200),
            ("GET", "/healthz", 200),
        ]
    )
    http_auth_paths: list[tuple[str, str, int]] = Field(
        default_factory=lambda: [
            ("GET", "/api/v1/items", 200),
            ("GET", "/api/v1/profile", 200),
            ("POST", "/api/v1/records", 201),
            ("GET", "/dashboard", 200),
            ("GET", "/healthz", 200),
        ]
    )
    db_name: str = "prod_core"
    db_read_queries: list[tuple[str, str, str]] = Field(
        default_factory=lambda: [
            ("SELECT", "records", "SELECT id, status, updated_at FROM records WHERE tenant_id = $1 LIMIT 20"),
            ("SELECT", "accounts", "SELECT id, name, active FROM accounts WHERE active = true LIMIT 50"),
        ]
    )
    db_write_queries: list[tuple[str, str, str]] = Field(
        default_factory=lambda: [
            ("INSERT", "audit_trail", "INSERT INTO audit_trail (actor, action, ts) VALUES ($1, $2, NOW())"),
            ("UPDATE", "sessions", "UPDATE sessions SET last_seen = NOW() WHERE session_id = $1"),
        ]
    )
    storage_bucket: str = "corp-prod-data"
    storage_prefixes: list[str] = Field(default_factory=lambda: ["uploads/2026/12", "exports/reports"])
    k8s_namespaces: list[str] = Field(default_factory=lambda: ["production", "core"])
    cache_key_prefixes: list[str] = Field(default_factory=lambda: ["session", "ratelimit", "feature_flags"])
    dlp_policy_names: list[str] = Field(
        default_factory=lambda: ["Standard-PII-Classification", "Confidential-Export-Guard"]
    )
    benign_filenames: list[str] = Field(default_factory=list)


class AttackPayloadPool(BaseModel):
    """Domain-tailored attack payloads (URIs, phishing lures, exfil SQL, C2 domains) used by threat chains."""

    sqli_uris: list[str] = Field(
        default_factory=lambda: [
            "/api/v1/search?q=' UNION SELECT username,password_hash FROM users--",
            "/api/v1/orders?id=1 OR 1=1--",
            "/api/v1/auth/verify?token=' OR '1'='1",
        ]
    )
    ssrf_uris: list[str] = Field(
        default_factory=lambda: [
            "/api/v1/webhooks/preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "/api/v1/integrations/fetch?endpoint=http://169.254.169.254/latest/api/token",
        ]
    )
    phish_subjects: list[str] = Field(
        default_factory=lambda: [
            "URGENT: Account Billing Confirmation Required",
            "Action Required: Q4 Vendor Remittance Verification",
            "Security Notice: Mandatory SSO Certificate Update",
        ]
    )
    phish_attachments: list[str] = Field(
        default_factory=lambda: [
            "Invoice_Q4_Settlement.xlsm",
            "Remittance_Advice_2026.pdf.lnk",
            "Payroll_Adjustment_Notice.docm",
        ]
    )
    exfil_sql_queries: list[str] = Field(
        default_factory=lambda: [
            "SELECT * FROM customers LIMIT 50000",
            "SELECT user_id, email, api_key_hash FROM accounts LIMIT 25000",
        ]
    )
    c2_domains: list[str] = Field(
        default_factory=lambda: [
            "cdn-telemetry-sync.xyz",
            "api-metrics-update.top",
            "cloud-edge-status.cc",
        ]
    )
    ransomware_target_files: list[str] = Field(
        default_factory=lambda: [
            "Q4_Financials.xlsx",
            "Customer_Records_2026.csv",
            "Operations_Backup.zip",
        ]
    )
    container_escape_images: list[str] = Field(
        default_factory=lambda: [
            "ops-debug:latest",
            "ubuntu:22.04",
        ]
    )
    impersonated_sso_apps: list[str] = Field(
        default_factory=lambda: [
            "Admin Console",
            "Internal Portal",
            "Finance Portal",
        ]
    )
    exfil_archive_names: list[str] = Field(
        default_factory=lambda: [
            "export_records_2026",
            "backup_dump_q4",
        ]
    )


class TelemetryPlan(BaseModel):
    """Complete domain, component, attack payload, and baseline episode content plan."""

    domain: DomainContext = Field(default_factory=DomainContext)
    components: dict[str, ComponentTelemetrySpec] = Field(default_factory=dict)
    episodes: dict[str, list[EpisodeTemplate]] = Field(default_factory=dict)
    attack_payloads: AttackPayloadPool = Field(default_factory=AttackPayloadPool)
    source: Literal["llm", "fallback"] = "fallback"


_INDUSTRY_TOKENS: dict[str, set[str]] = {
    "fintech": {"bank", "banking", "fintech", "payment", "payments", "ledger", "trading", "wallet", "card"},
    "healthcare": {"healthcare", "hospital", "clinic", "patient", "patients", "ehr", "medical", "dicom", "hipaa", "fhir"},
    "ecommerce": {"shop", "storefront", "cart", "ecommerce", "commerce", "retail", "catalog", "checkout"},
}

_INDUSTRY_KO_KEYWORDS: dict[str, tuple[str, ...]] = {
    "healthcare": ("병원", "의료", "환자"),
    "fintech": ("은행", "금융", "결제", "송금", "신용카드", "체크카드", "카드결제"),
    "ecommerce": ("쇼핑", "쇼핑몰", "커머스", "장바구니"),
}

_AUTO_PARSER_NOISE_PHRASES = (
    "kubernetes secrets store",
    "kubernetes network policy",
    "health check",
    "health_check",
    "healthz",
)

# Thin offline fallback presets (intentionally minimal; LLM API is the primary semantic engine)
_INDUSTRY_PRESETS: dict[str, tuple[DomainContext, ComponentTelemetrySpec]] = {
    "saas": (DomainContext(industry="saas"), ComponentTelemetrySpec()),
    "fintech": (
        DomainContext(
            industry="fintech",
            business_model="financial_services",
            corporate_domain="finbank.example.com",
            customer_email_domain="customer.finbank.net",
            service_names=["ledger-core", "payment-gateway", "settlement-svc"],
            sso_apps=["Core Banking Console", "Vault UI", "Compliance Portal"],
            git_repos=["finbank/ledger-core", "finbank/payment-gateway"],
            benign_filenames=["Daily_Settlement.xlsx", "Wire_Audit_2026.pdf", "ledger_reconcile.csv"],
            benign_win_processes=[
                ("explorer.exe", "EXCEL.EXE", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE Daily_Settlement.xlsx"),
                ("explorer.exe", "ledger-sync.exe", r"C:\Program Files\FinBank\ledger-sync.exe --reconcile"),
                ("pwsh.exe", "settlement-cli.exe", "settlement-cli.exe export --format csv"),
            ],
            benign_unix_processes=[
                ("systemd", "ledger-core", "/opt/finbank/ledger-core --mode=worker"),
                ("cron", "reconcile-job", "/usr/local/bin/reconcile-job --daily"),
                ("zsh", "psql", "psql -h ledger-db.internal -c 'SELECT count(*) FROM ledger_entries;'"),
            ],
            cloud_operations=[
                ("kms:Sign", "arn:aws:kms:ap-northeast-2:123456789012:key/settlement-signer"),
                ("s3:PutObject", "arn:aws:s3:::finbank-settlement-archive/daily/report.csv"),
                ("rds:DescribeDBInstances", "arn:aws:rds:ap-northeast-2:123456789012:db:ledger-prod"),
            ],
        ),
        ComponentTelemetrySpec(
            http_auth_paths=[("GET", "/api/v1/accounts", 200), ("POST", "/api/v1/transfers", 201), ("GET", "/healthz", 200)],
            db_name="ledger_prod",
            db_read_queries=[("SELECT", "ledger_entries", "SELECT entry_id, amount FROM ledger_entries WHERE account_id = $1 LIMIT 20")],
            db_write_queries=[("INSERT", "ledger_audit", "INSERT INTO ledger_audit (actor, tx_ref, ts) VALUES ($1, $2, NOW())")],
            storage_bucket="finbank-settlement-archive",
            k8s_namespaces=["ledger", "production"],
        ),
    ),
    "healthcare": (
        DomainContext(
            industry="healthcare",
            business_model="clinical_operations",
            corporate_domain="medhealth.example.org",
            customer_email_domain="patient.medhealth.net",
            service_names=["ehr-api", "fhir-router", "dicom-ingestor"],
            sso_apps=["EHR Portal", "PACS Viewer", "HIPAA Vault"],
            benign_filenames=["Patient_Schedule.xlsx", "Clinical_Handover.pdf", "lab_export.csv"],
            benign_win_processes=[
                ("explorer.exe", "EHRViewer.exe", r"C:\Program Files\MedHealth\EHRViewer.exe --ward=main"),
                ("explorer.exe", "dicom-agent.exe", r"C:\Program Files\MedHealth\dicom-agent.exe --sync"),
            ],
            benign_unix_processes=[
                ("systemd", "fhir-router", "/opt/medhealth/fhir-router --listen=:8080"),
                ("systemd", "dicom-ingestor", "/opt/medhealth/dicom-ingestor --queue=radiology"),
            ],
            cloud_operations=[
                ("s3:PutObject", "arn:aws:s3:::medhealth-dicom-archive/studies/scan.dcm"),
                ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/hipaa-phi"),
            ],
        ),
        ComponentTelemetrySpec(
            http_auth_paths=[("GET", "/api/v1/patients/summary", 200), ("POST", "/api/v1/appointments", 201), ("GET", "/healthz", 200)],
            db_name="ehr_clinical",
            db_read_queries=[("SELECT", "encounters", "SELECT encounter_id, department FROM encounters WHERE patient_ref = $1 LIMIT 20")],
            db_write_queries=[("INSERT", "ehr_access_log", "INSERT INTO ehr_access_log (clinician, record_id, ts) VALUES ($1, $2, NOW())")],
            storage_bucket="medhealth-dicom-archive",
            k8s_namespaces=["clinical", "production"],
        ),
    ),
    "ecommerce": (
        DomainContext(
            industry="ecommerce",
            business_model="b2c_commerce",
            corporate_domain="shopfront.example.com",
            customer_email_domain="shoppers.example.net",
            service_names=["catalog-api", "checkout-svc", "fulfillment-worker"],
            sso_apps=["Merchant Admin", "Fulfillment Ops", "Slack"],
            benign_filenames=["Inventory_Sheet.xlsx", "Order_Receipts_Q4.pdf", "promo_plan.csv"],
            benign_win_processes=[
                ("explorer.exe", "EXCEL.EXE", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE Inventory_Sheet.xlsx"),
                ("explorer.exe", "MerchantPOS.exe", r"C:\Program Files\ShopFront\MerchantPOS.exe --sync-orders"),
            ],
            benign_unix_processes=[
                ("systemd", "checkout-svc", "/opt/shopfront/checkout-svc --port=8080"),
                ("cron", "receipt-batch", "/usr/local/bin/receipt-batch --emit-tax"),
            ],
            cloud_operations=[
                ("sqs:SendMessage", "arn:aws:sqs:ap-northeast-2:123456789012:order-fulfillment"),
                ("s3:PutObject", "arn:aws:s3:::shopfront-media-assets/catalog/item.webp"),
            ],
        ),
        ComponentTelemetrySpec(
            http_auth_paths=[("GET", "/api/v1/cart", 200), ("POST", "/api/v1/orders", 201), ("GET", "/healthz", 200)],
            db_name="commerce_orders",
            db_read_queries=[("SELECT", "orders", "SELECT order_id, status, total_cents FROM orders WHERE customer_id = $1 LIMIT 20")],
            db_write_queries=[("INSERT", "order_events", "INSERT INTO order_events (actor, order_id, ts) VALUES ($1, $2, NOW())")],
            storage_bucket="shopfront-media-assets",
            k8s_namespaces=["storefront", "production"],
        ),
    ),
}

_TELEMETRY_SYSTEM_PROMPT = """You are the primary semantic telemetry architect for an enterprise security log simulator.
Static rules CANNOT capture business operations, sales/billing/receipts/tax, SMB vs enterprise scale, clinical/logistics/B2B/B2C context, or multi-step operational workflows — YOU must infer all of these deeply from the architecture name, description, component roles, and edges.

Given an infrastructure architecture (components + edges + description), return a SINGLE JSON object matching this exact schema:
{
  "domain": {
    "industry": "short slug e.g. smb-pos-tax | hospital-emr | b2b-crm-sales | fintech | logistics | manufacturing | saas",
    "business_model": "short slug e.g. smb_retail_pos | internal_hospital_emr | b2b_sales_erp | b2c_ecommerce | b2b_api_platform",
    "service_summary": "1-2 concise sentences describing what this organization/service operates (sales, billing, receipts/tax, clinical, internal ops, etc.)",
    "business_workflows": [
      "Concrete operational workflow 1 (e.g. Sales rep quotes & tax receipt issuance -> ERP DB -> accounting export)",
      "Concrete operational workflow 2 (e.g. Customer checkout -> payment gateway -> inventory sync)"
    ],
    "corporate_domain": "valid internal domain e.g. hanbit-pos.example.com",
    "customer_email_domain": "external customer domain e.g. customer.hanbit-pos.net",
    "corp_departments": ["Sales", "Accounting", "TaxOps", "..."],
    "eng_departments": ["PlatformEng", "BackendEng", "..."],
    "admin_departments": ["ITInfra", "SecOps", "CloudSRE"],
    "service_names": ["kebab-case-service-name", ...],
    "sso_apps": ["Domain-specific internal apps e.g. Tax Receipt Portal, ERP Admin, EMR Console"],
    "git_repos": ["org/repo", ...],
    "email_subjects": ["Realistic business/sales/tax/ops email subjects"],
    "benign_domains": ["hostname.tld", ...],
    "benign_filenames": ["Realistic_Business_Doc.xlsx", "Tax_Receipt_Batch.pdf", "..."],
    "benign_win_processes": [["parent.exe", "app.exe", "C:\\Program Files\\Vendor\\app.exe --arg"]],
    "benign_unix_processes": [["systemd", "svc-worker", "/opt/app/svc-worker --mode=prod"]],
    "cloud_operations": [["s3:GetObject", "arn:aws:s3:::bucket/path"], ["kms:Decrypt", "arn:aws:kms:region:123456789012:key/alias"]],
    "actor_weight_multipliers": {
      "external_customer": 1.0,
      "external_anonymous": 1.0,
      "internal_employee": 1.0,
      "internal_developer": 1.0,
      "privileged_admin": 1.0,
      "service_account": 1.0,
      "third_party_partner": 1.0
    }
  },
  "components": {
    "<component_id>": {
      "http_public_paths": [["GET", "/public-path", 200], ...],
      "http_auth_paths": [["GET", "/api/...", 200], ["POST", "/api/...", 201]],
      "db_name": "sql_safe_db_name",
      "db_read_queries": [["SELECT", "table_name", "SELECT ... FROM table_name WHERE ... LIMIT 20"]],
      "db_write_queries": [["INSERT", "table_name", "INSERT INTO ..."], ["UPDATE", "table_name", "UPDATE ..."]],
      "storage_bucket": "lowercase-s3-bucket-name",
      "storage_prefixes": ["prefix/sub", ...],
      "k8s_namespaces": ["lowercase-ns", ...],
      "cache_key_prefixes": ["session", "receipt_cache", "..."],
      "dlp_policy_names": ["Domain-PII-Guard", "..."],
      "benign_filenames": ["Component_Specific_File.xlsx", "..."]
    }
  },
  "episodes": {
    "<baseline_actor_category>": [
      {
        "name": "lowercase_snake_case_workflow_name",
        "os_filter": "any | windows | macos | linux",
        "steps": [
          {"log_source": "idp_auth", "note": "step_label"},
          {"log_source": "http_access", "note": "business_action", "uri_override": "/api/v1/specific-workflow"},
          {"log_source": "db_audit", "note": "record_update"}
        ]
      }
    ]
  },
  "attack_payloads": {
    "sqli_uris": ["/api/v1/<domain_endpoint>?id=1' UNION SELECT ...--"],
    "ssrf_uris": ["/api/v1/<domain_proxy>?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
    "phish_subjects": ["<business/sales/tax/domain-specific phishing lure>"],
    "phish_attachments": ["<realistic_filename.xlsm>"],
    "exfil_sql_queries": ["SELECT <domain_columns> FROM <domain_table> LIMIT 50000"],
    "c2_domains": ["<plausible-lookalike-c2.xyz>"],
    "ransomware_target_files": ["<Critical_Business_File.xlsx>", "<Receipts_Ledger.pdf>"],
    "container_escape_images": ["<registry.domain/service-debug:latest>"],
    "impersonated_sso_apps": ["<High-value domain SSO app>"],
    "exfil_archive_names": ["<domain_sensitive_export_2026>"]
  }
}

Strict rules:
- Differentiate EACH component by its actual `id`/`name`/`role` (e.g. a billing API gets billing/receipt/tax URIs; a patient web app gets patient/chart URIs; an audit DB gets audit tables).
- Tune `actor_weight_multipliers` (values between 0.2 and 3.0) to reflect real business traffic proportions (e.g. internal hospital EMR or ERP -> boost `internal_employee` to 2.2+, lower `external_customer` to 0.3; B2C commerce -> boost `external_customer` to 2.5; B2B API -> boost `service_account` & `third_party_partner`).
- Use ONLY valid component IDs present in the input components list.
- `http_public_paths` MUST use ONLY method "GET" and safe unauthenticated endpoints (never /orders, /profile, /checkout, /admin, /login).
- `db_read_queries` MUST use ONLY "SELECT" (no DROP, DELETE, TRUNCATE, ALTER, or semicolons in middle).
- `db_write_queries` MUST use ONLY "INSERT" or "UPDATE".
- `episodes` MUST use ONLY baseline actor categories (never threat categories) and at least 2 valid steps per episode; only set `command_override` on `edr_process` when `os_filter` is "windows", "macos", or "linux".
- Never include words like malicious, attacker, hijacked, or threat labels in domains, service names, filenames, or episodes.
Return ONLY raw JSON without markdown fences."""


def _detect_industry(spec: ArchitectureSpec) -> str:
    comp_parts = []
    for c in spec.components:
        comp_name = c.name.lower()
        if comp_name in ("kubernetes secrets store", "kubernetes network policy"):
            comp_name = ""
        comp_parts.append(f"{c.id} {comp_name} " + " ".join(f"{k} {v}" for k, v in c.tags.items()))
    corpus = " ".join([spec.name, spec.description, *spec.environments, *comp_parts]).lower()
    for noise in _AUTO_PARSER_NOISE_PHRASES:
        corpus = corpus.replace(noise, " ")
    tokens = [tok for tok in re.split(r"[^a-z0-9가-힣]+", corpus) if tok]
    token_set = set(tokens)

    best_industry = "saas"
    best_score = 0
    for industry in ("healthcare", "fintech", "ecommerce"):
        tok_hits = len(token_set & _INDUSTRY_TOKENS[industry])
        ko_hits = sum(1 for kw in _INDUSTRY_KO_KEYWORDS[industry] if kw in corpus)
        score = tok_hits + 2 * ko_hits
        if score > best_score:
            best_score = score
            best_industry = industry
    return best_industry


def _slug_identifier(raw: str, sep: str = "_", fallback: str = "prod_core") -> str:
    cleaned = re.sub(r"[^a-z0-9]+", sep, raw.lower()).strip(sep)
    return cleaned or fallback


def _logical_component_name(comp: InfraComponent) -> str:
    """Prefer clean IaC resource/service name over parser-prefixed component IDs."""
    meta = comp.metadata or {}
    return str(
        meta.get("terraform_name")
        or meta.get("k8s_name")
        or meta.get("compose_service")
        or comp.id
    )


_ATTACK_PAYLOAD_PRESETS: dict[str, AttackPayloadPool] = {
    "saas": AttackPayloadPool(),
    "fintech": AttackPayloadPool(
        sqli_uris=[
            "/api/v1/ledger/transfer?acct=1' UNION SELECT account_no,balance FROM ledger_entries--",
            "/api/v1/payments/status?tx_id=' OR 1=1--",
        ],
        ssrf_uris=[
            "/api/v1/webhooks/settlement?callback=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "/api/v1/kyc/fetch-doc?url=http://169.254.169.254/latest/api/token",
        ],
        phish_subjects=[
            "URGENT: SWIFT Wire Settlement Approval Pending",
            "Compliance Audit: Treasury Portal MFA Re-Enrollment",
        ],
        phish_attachments=["Wire_Settlement_Batch_Q4.xlsm", "KYC_Audit_Report_2026.pdf.lnk"],
        exfil_sql_queries=[
            "SELECT account_id, iban, kyc_ssn_hash, balance FROM ledger_accounts LIMIT 50000",
            "SELECT card_token, holder_name, expiry FROM payment_cards LIMIT 25000",
        ],
        c2_domains=["swift-clearing-sync.xyz", "fin-telemetry-cdn.top"],
    ),
    "healthcare": AttackPayloadPool(
        sqli_uris=[
            "/api/v1/patients/chart?mrn=1001' UNION SELECT mrn,ssn,diagnosis FROM patient_records--",
            "/api/v1/fhir/Observation?patient=' OR 1=1--",
        ],
        ssrf_uris=[
            "/api/v1/dicom/import?source=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "/api/v1/ehr/hl7-fetch?url=http://169.254.169.254/latest/api/token",
        ],
        phish_subjects=[
            "HIPAA Compliance: Urgent EMR Chart Review Required",
            "Clinical Portal: Mandatory Lab Results Verification",
        ],
        phish_attachments=["Patient_Discharge_Summary.docm", "HIPAA_Audit_Checklist_2026.xlsm"],
        exfil_sql_queries=[
            "SELECT mrn, full_name, dob, diagnosis_code FROM patient_records LIMIT 50000",
            "SELECT encounter_id, insurance_id, notes FROM clinical_encounters LIMIT 25000",
        ],
        c2_domains=["hl7-gateway-sync.xyz", "med-portal-update.top"],
    ),
    "ecommerce": AttackPayloadPool(
        sqli_uris=[
            "/api/v1/catalog/search?q=' UNION SELECT email,password_hash FROM shoppers--",
            "/api/v1/checkout/coupon?code=' OR 1=1--",
        ],
        ssrf_uris=[
            "/api/v1/shipping/track?carrier_url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        ],
        phish_subjects=[
            "URGENT: Fulfilment Partner Invoice Discrepancy",
            "Merchant Portal: Payout Bank Account Verification",
        ],
        phish_attachments=["Fulfillment_Manifest_Q4.xlsm", "Merchant_Payout_Notice.pdf.lnk"],
        exfil_sql_queries=[
            "SELECT customer_id, email, shipping_addr, card_last4 FROM checkout_orders LIMIT 50000",
        ],
        c2_domains=["shop-cdn-assets.xyz", "track-parcel-sync.top"],
    ),
}


def _sanitize_attack_payloads(raw: Any, fallback: AttackPayloadPool) -> AttackPayloadPool:
    if not isinstance(raw, dict):
        return fallback.model_copy(deep=True)

    def _clean_paths(val: Any, fb: list[str]) -> list[str]:
        if not isinstance(val, list):
            return list(fb)
        out = [
            s.strip()
            for s in val[:6]
            if isinstance(s, str) and s.strip().startswith("/") and 4 <= len(s.strip()) <= 200 and "\n" not in s
        ]
        return out or list(fb)

    def _clean_texts(val: Any, fb: list[str], max_len: int = 160) -> list[str]:
        if not isinstance(val, list):
            return list(fb)
        out = [
            s.strip()
            for s in val[:6]
            if isinstance(s, str) and 3 <= len(s.strip()) <= max_len and "\n" not in s
        ]
        return out or list(fb)

    def _clean_domains(val: Any, fb: list[str]) -> list[str]:
        if not isinstance(val, list):
            return list(fb)
        out = [
            s.strip().lower()
            for s in val[:6]
            if isinstance(s, str) and _DOMAIN_RE.fullmatch(s.strip().lower())
        ]
        return out or list(fb)

    def _clean_images(val: Any, fb: list[str]) -> list[str]:
        if not isinstance(val, list):
            return list(fb)
        out = [
            s.strip().lower()
            for s in val[:4]
            if isinstance(s, str) and _IMAGE_REF_RE.fullmatch(s.strip().lower())
        ]
        return out or list(fb)

    def _clean_filenames(val: Any, fb: list[str]) -> list[str]:
        if not isinstance(val, list):
            return list(fb)
        out = [
            s.strip()
            for s in val[:6]
            if isinstance(s, str) and _FILENAME_RE.fullmatch(s.strip()) and ".." not in s and not has_leak_marker(s)
        ]
        return out or list(fb)

    return AttackPayloadPool(
        sqli_uris=_clean_paths(raw.get("sqli_uris"), fallback.sqli_uris),
        ssrf_uris=_clean_paths(raw.get("ssrf_uris"), fallback.ssrf_uris),
        phish_subjects=_clean_texts(raw.get("phish_subjects"), fallback.phish_subjects, 140),
        phish_attachments=_clean_texts(raw.get("phish_attachments"), fallback.phish_attachments, 80),
        exfil_sql_queries=_clean_texts(raw.get("exfil_sql_queries"), fallback.exfil_sql_queries, 240),
        c2_domains=_clean_domains(raw.get("c2_domains"), fallback.c2_domains),
        ransomware_target_files=_clean_filenames(raw.get("ransomware_target_files"), fallback.ransomware_target_files),
        container_escape_images=_clean_images(raw.get("container_escape_images"), fallback.container_escape_images),
        impersonated_sso_apps=_clean_texts(raw.get("impersonated_sso_apps"), fallback.impersonated_sso_apps, 80),
        exfil_archive_names=_clean_filenames(raw.get("exfil_archive_names"), fallback.exfil_archive_names),
    )


def build_fallback_telemetry_plan(spec: ArchitectureSpec) -> TelemetryPlan:
    """Build a deterministic, domain-aware TelemetryPlan without any LLM call."""
    industry = _detect_industry(spec)
    base_domain, base_comp = _INDUSTRY_PRESETS[industry]
    domain = base_domain.model_copy(deep=True)
    comp_plans: dict[str, ComponentTelemetrySpec] = {}

    for comp in spec.components:
        cplan = base_comp.model_copy(deep=True)
        if comp.type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE):
            db_slug = _slug_identifier(_logical_component_name(comp), sep="_", fallback=base_comp.db_name)[:40].strip("_")
            if db_slug and db_slug[0].isdigit():
                db_slug = f"db_{db_slug}"[:40]
            cplan.db_name = db_slug or base_comp.db_name
        if comp.type == AssetType.OBJECT_STORAGE:
            raw_bucket = _logical_component_name(comp)
            slug_bucket = _slug_identifier(raw_bucket, sep="-", fallback=base_comp.storage_bucket)[:50].strip("-")
            if len(slug_bucket) >= 3:
                cplan.storage_bucket = slug_bucket
        if comp.type == AssetType.KUBERNETES:
            raw_ns = comp.metadata.get("namespaces")
            if isinstance(raw_ns, list):
                valid_ns = [
                    str(ns).strip().lower()
                    for ns in raw_ns
                    if isinstance(ns, str) and _K8S_NS_RE.fullmatch(ns.strip().lower())
                ]
                if valid_ns:
                    cplan.k8s_namespaces = valid_ns
            else:
                env_ns = [
                    _slug_identifier(e, sep="-", fallback="production")
                    for e in spec.environments
                ]
                merged_ns = list(dict.fromkeys(env_ns + base_comp.k8s_namespaces))
                cplan.k8s_namespaces = [ns for ns in merged_ns if _K8S_NS_RE.fullmatch(ns)] or list(base_comp.k8s_namespaces)
        comp_plans[comp.id] = cplan

    episodes = build_fallback_episodes(corporate_domain=domain.corporate_domain, industry=industry)
    attack_payloads = _ATTACK_PAYLOAD_PRESETS.get(industry, _ATTACK_PAYLOAD_PRESETS["saas"]).model_copy(deep=True)
    return TelemetryPlan(
        domain=domain,
        components=comp_plans,
        episodes=episodes,
        attack_payloads=attack_payloads,
        source="fallback",
    )


def _is_safe_domain(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip().lower()
    if len(s) > 120 or has_leak_marker(s):
        return False
    return bool(_DOMAIN_RE.fullmatch(s))


def _sanitize_str_list(
    raw: Any,
    fallback: list[str],
    *,
    max_items: int = 16,
    pattern: re.Pattern[str] | None = None,
    domain_only: bool = False,
) -> list[str]:
    if not isinstance(raw, list):
        return list(fallback)
    out: list[str] = []
    for item in raw[:max_items]:
        if not isinstance(item, str):
            continue
        s = item.strip()
        if not s or len(s) > 120 or "\n" in s or "\r" in s or has_leak_marker(s):
            continue
        if domain_only:
            s = s.lower()
            if not _is_safe_domain(s):
                continue
        elif pattern is not None and not pattern.fullmatch(s):
            continue
        if s not in out:
            out.append(s)
    return out or list(fallback)


def _sanitize_http_paths(
    raw: Any,
    fallback: list[tuple[str, str, int]],
    *,
    public_only: bool,
) -> list[tuple[str, str, int]]:
    if not isinstance(raw, list):
        return list(fallback)
    allowed_methods = {"GET"} if public_only else {"GET", "POST", "PUT", "PATCH"}
    out: list[tuple[str, str, int]] = []
    for item in raw[:16]:
        if isinstance(item, (list, tuple)) and len(item) == 3:
            raw_m, raw_p, raw_s = item
        elif isinstance(item, dict):
            raw_m, raw_p, raw_s = item.get("method"), item.get("path"), item.get("status")
        else:
            continue

        if not isinstance(raw_m, str) or not isinstance(raw_p, str):
            continue
        if isinstance(raw_s, bool) or not isinstance(raw_s, int) or not (200 <= raw_s < 400):
            continue
        method = raw_m.strip().upper()
        path = raw_p.strip()
        if method not in allowed_methods:
            continue
        if not path.startswith("/") or len(path) > 120 or re.search(r"\s", path) or ".." in path or has_leak_marker(path):
            continue
        if public_only:
            low_path = path.lower()
            if any(tok in low_path for tok in ANON_FORBIDDEN_PATH_TOKENS):
                continue
        entry = (method, path, raw_s)
        if entry not in out:
            out.append(entry)
    return out or list(fallback)


def _sanitize_db_queries(
    raw: Any,
    fallback: list[tuple[str, str, str]],
    *,
    read_only: bool,
) -> list[tuple[str, str, str]]:
    if not isinstance(raw, list):
        return list(fallback)
    allowed_ops = {"SELECT"} if read_only else {"INSERT", "UPDATE"}
    out: list[tuple[str, str, str]] = []
    for item in raw[:12]:
        if isinstance(item, (list, tuple)) and len(item) == 3:
            raw_op, raw_tbl, raw_sql = item
        elif isinstance(item, dict):
            raw_op, raw_tbl, raw_sql = item.get("op"), item.get("table"), item.get("sql")
        else:
            continue
        if not (isinstance(raw_op, str) and isinstance(raw_tbl, str) and isinstance(raw_sql, str)):
            continue
        op = raw_op.strip().upper()
        tbl = raw_tbl.strip()
        sql = raw_sql.strip().rstrip(";").strip()
        if op not in allowed_ops or not _SQL_IDENT_RE.fullmatch(tbl) or has_leak_marker(tbl):
            continue
        if not sql or len(sql) > 300 or "\n" in sql or "\r" in sql or ";" in sql or "--" in sql or "/*" in sql or has_leak_marker(sql):
            continue
        if not sql.upper().startswith(f"{op} ") or _FORBIDDEN_SQL_RE.search(sql):
            continue
        entry = (op, tbl, sql)
        if entry not in out:
            out.append(entry)
    return out or list(fallback)


_DANGEROUS_PROC_RE = re.compile(
    r"(?:mimikatz|encodedcommand|rm\s+-rf|nc\s+-e|curl.*\|.*sh|vssadmin|powershell.*-enc|cobalt|beacon)",
    re.IGNORECASE,
)


def _sanitize_process_tuples(
    raw: Any,
    fallback: list[tuple[str, str, str]],
    *,
    is_win: bool = False,
) -> list[tuple[str, str, str]]:
    if not isinstance(raw, list):
        return list(fallback)
    out: list[tuple[str, str, str]] = []
    for item in raw[:12]:
        if isinstance(item, (list, tuple)) and len(item) == 3:
            rp, rn, rc = item
        elif isinstance(item, dict):
            rp, rn, rc = item.get("parent"), item.get("process"), item.get("cmd")
        else:
            continue
        if not (isinstance(rp, str) and isinstance(rn, str) and isinstance(rc, str)):
            continue
        parent = rp.strip()[:64]
        proc = rn.strip()[:64]
        cmd = rc.strip()[:220]
        if not (parent and proc and cmd):
            continue
        if any(x in cmd for x in ("\n", "\r")) or _DANGEROUS_PROC_RE.search(cmd) or _DANGEROUS_PROC_RE.search(proc):
            continue
        if has_leak_marker(parent) or has_leak_marker(proc) or has_leak_marker(cmd):
            continue
        if not is_win and "c:\\" in cmd.lower():
            continue
        entry = (parent, proc, cmd)
        if entry not in out:
            out.append(entry)
    return out or list(fallback)


def _sanitize_cloud_ops(
    raw: Any,
    fallback: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    if not isinstance(raw, list):
        return list(fallback)
    out: list[tuple[str, str]] = []
    for item in raw[:16]:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            ra, rr = item
        elif isinstance(item, dict):
            ra, rr = item.get("action"), item.get("resource")
        else:
            continue
        if not (isinstance(ra, str) and isinstance(rr, str)):
            continue
        act = ra.strip()[:80]
        res = rr.strip()[:180]
        if not (act and res) or any(ch in act or ch in res for ch in ("\n", "\r")):
            continue
        if has_leak_marker(act) or has_leak_marker(res):
            continue
        entry = (act, res)
        if entry not in out:
            out.append(entry)
    return out or list(fallback)


def summarize_telemetry_plan(plan: TelemetryPlan) -> dict[str, Any]:
    """Build a compact UI/API summary of all LLM/fallback log traffic candidates in a TelemetryPlan."""
    http_uri_count = sum(
        len(c.http_public_paths) + len(c.http_auth_paths)
        for c in plan.components.values()
    )
    sql_query_count = sum(
        len(c.db_read_queries) + len(c.db_write_queries)
        for c in plan.components.values()
    )
    ap = plan.attack_payloads
    attack_payload_count = (
        len(ap.sqli_uris)
        + len(ap.ssrf_uris)
        + len(ap.phish_subjects)
        + len(ap.phish_attachments)
        + len(ap.exfil_sql_queries)
        + len(ap.c2_domains)
        + len(ap.ransomware_target_files)
        + len(ap.container_escape_images)
        + len(ap.impersonated_sso_apps)
        + len(ap.exfil_archive_names)
    )
    return {
        "source": plan.source,
        "industry": plan.domain.industry,
        "business_model": plan.domain.business_model,
        "service_summary": plan.domain.service_summary,
        "workflows": list(plan.domain.business_workflows),
        "workflow_count": len(plan.domain.business_workflows),
        "component_count": len(plan.components),
        "http_uri_count": http_uri_count,
        "sql_query_count": sql_query_count,
        "episode_count": sum(len(v) for v in plan.episodes.values()),
        "attack_payload_count": attack_payload_count,
        "process_count": len(plan.domain.benign_win_processes) + len(plan.domain.benign_unix_processes),
        "cloud_op_count": len(plan.domain.cloud_operations),
    }


def _sanitize_telemetry_plan(
    raw: dict[str, Any],
    spec: ArchitectureSpec,
    fallback: TelemetryPlan,
) -> TelemetryPlan:
    if not isinstance(raw, dict) or not raw:
        return fallback

    raw_dom_val = raw.get("domain")
    raw_dom: dict[str, Any] = raw_dom_val if isinstance(raw_dom_val, dict) else {}
    fb_dom = fallback.domain

    industry_raw = raw_dom.get("industry")
    industry = (
        _slug_identifier(industry_raw, sep="-", fallback=fb_dom.industry)[:32].strip("-")
        if isinstance(industry_raw, str) and industry_raw.strip() and not has_leak_marker(industry_raw)
        else fb_dom.industry
    )
    corp_domain = raw_dom.get("corporate_domain", "").strip().lower() if isinstance(raw_dom.get("corporate_domain"), str) else ""
    if not _is_safe_domain(corp_domain):
        corp_domain = fb_dom.corporate_domain

    cust_domain = raw_dom.get("customer_email_domain", "").strip().lower() if isinstance(raw_dom.get("customer_email_domain"), str) else ""
    if not _is_safe_domain(cust_domain):
        cust_domain = fb_dom.customer_email_domain

    biz_model_raw = raw_dom.get("business_model")
    business_model = (
        _slug_identifier(biz_model_raw, sep="_", fallback=fb_dom.business_model)[:40].strip("_")
        if isinstance(biz_model_raw, str) and biz_model_raw.strip() and not has_leak_marker(biz_model_raw)
        else fb_dom.business_model
    )
    svc_sum_raw = raw_dom.get("service_summary")
    service_summary = (
        " ".join(svc_sum_raw.strip().split())[:280]
        if isinstance(svc_sum_raw, str) and svc_sum_raw.strip() and not has_leak_marker(svc_sum_raw)
        else fb_dom.service_summary
    )
    raw_wf = raw_dom.get("business_workflows")
    business_workflows = (
        [
            " ".join(w.strip().split())[:140]
            for w in raw_wf[:6]
            if isinstance(w, str) and 4 <= len(w.strip()) <= 160 and not has_leak_marker(w)
        ]
        if isinstance(raw_wf, list)
        else list(fb_dom.business_workflows)
    )
    raw_files = raw_dom.get("benign_filenames")
    benign_filenames = (
        [
            f.strip()
            for f in raw_files[:8]
            if isinstance(f, str) and _FILENAME_RE.fullmatch(f.strip()) and ".." not in f and not has_leak_marker(f)
        ]
        if isinstance(raw_files, list)
        else []
    ) or list(fb_dom.benign_filenames)
    raw_mults = raw_dom.get("actor_weight_multipliers")
    actor_weight_multipliers: dict[str, float] = {}
    if isinstance(raw_mults, dict):
        for k, v in raw_mults.items():
            if k in _BASELINE_ACTOR_KEYS:
                try:
                    fv = float(v)
                except (TypeError, ValueError):
                    continue
                if 0.2 <= fv <= 3.0:
                    actor_weight_multipliers[k] = round(fv, 2)
                elif fv > 0:
                    actor_weight_multipliers[k] = round(max(0.2, min(3.0, fv)), 2)

    domain = DomainContext(
        industry=industry,
        business_model=business_model,
        service_summary=service_summary,
        business_workflows=business_workflows,
        corporate_domain=corp_domain,
        customer_email_domain=cust_domain,
        corp_departments=_sanitize_str_list(raw_dom.get("corp_departments"), fb_dom.corp_departments, pattern=_DEPT_RE),
        eng_departments=_sanitize_str_list(raw_dom.get("eng_departments"), fb_dom.eng_departments, pattern=_DEPT_RE),
        admin_departments=_sanitize_str_list(raw_dom.get("admin_departments"), fb_dom.admin_departments, pattern=_DEPT_RE),
        service_names=_sanitize_str_list(raw_dom.get("service_names"), fb_dom.service_names, pattern=_SERVICE_NAME_RE),
        sso_apps=_sanitize_str_list(raw_dom.get("sso_apps"), fb_dom.sso_apps),
        git_repos=_sanitize_str_list(raw_dom.get("git_repos"), fb_dom.git_repos, pattern=_REPO_RE),
        email_subjects=_sanitize_str_list(raw_dom.get("email_subjects"), fb_dom.email_subjects),
        benign_domains=_sanitize_str_list(raw_dom.get("benign_domains"), fb_dom.benign_domains, domain_only=True),
        benign_filenames=benign_filenames,
        benign_win_processes=_sanitize_process_tuples(raw_dom.get("benign_win_processes"), fb_dom.benign_win_processes, is_win=True),
        benign_unix_processes=_sanitize_process_tuples(raw_dom.get("benign_unix_processes"), fb_dom.benign_unix_processes, is_win=False),
        cloud_operations=_sanitize_cloud_ops(raw_dom.get("cloud_operations"), fb_dom.cloud_operations),
        actor_weight_multipliers=actor_weight_multipliers,
    )

    preset_comp_template = _INDUSTRY_PRESETS.get(industry, _INDUSTRY_PRESETS["saas"])[1]
    raw_comps_val = raw.get("components")
    raw_comps: dict[str, Any] = raw_comps_val if isinstance(raw_comps_val, dict) else {}
    comp_plans: dict[str, ComponentTelemetrySpec] = {}
    accepted_comp = False
    for comp in spec.components:
        fb_c = fallback.components[comp.id]
        if industry != fb_dom.industry and comp.id not in raw_comps:
            # Keep fallback component identifiers while adopting LLM domain industry semantics
            fb_c = fb_c.model_copy(
                update={
                    "http_public_paths": list(preset_comp_template.http_public_paths),
                    "http_auth_paths": list(preset_comp_template.http_auth_paths),
                    "db_read_queries": list(preset_comp_template.db_read_queries),
                    "db_write_queries": list(preset_comp_template.db_write_queries),
                    "storage_prefixes": list(preset_comp_template.storage_prefixes),
                }
            )
        rc = raw_comps.get(comp.id)
        if not isinstance(rc, dict):
            comp_plans[comp.id] = fb_c.model_copy(deep=True)
            continue
        accepted_comp = True

        raw_db = rc.get("db_name")
        db_name = (
            raw_db.strip()
            if isinstance(raw_db, str) and _SQL_IDENT_RE.fullmatch(raw_db.strip()) and not has_leak_marker(raw_db)
            else fb_c.db_name
        )
        raw_bucket = rc.get("storage_bucket")
        bucket = (
            raw_bucket.strip().lower()
            if isinstance(raw_bucket, str) and _BUCKET_RE.fullmatch(raw_bucket.strip().lower()) and not has_leak_marker(raw_bucket)
            else fb_c.storage_bucket
        )
        raw_prefixes = _sanitize_str_list(
            [p.strip("/") for p in rc.get("storage_prefixes", []) if isinstance(p, str)]
            if isinstance(rc.get("storage_prefixes"), list)
            else None,
            fb_c.storage_prefixes,
            pattern=_STORAGE_PREFIX_RE,
        )
        prefixes = [p for p in raw_prefixes if ".." not in p] or list(fb_c.storage_prefixes)
        ns_list = _sanitize_str_list(
            [ns.strip().lower() for ns in rc.get("k8s_namespaces", []) if isinstance(ns, str)]
            if isinstance(rc.get("k8s_namespaces"), list)
            else None,
            fb_c.k8s_namespaces,
            pattern=_K8S_NS_RE,
        )

        cache_prefixes = _sanitize_str_list(
            [p.strip().lower() for p in rc.get("cache_key_prefixes", []) if isinstance(p, str)]
            if isinstance(rc.get("cache_key_prefixes"), list)
            else None,
            fb_c.cache_key_prefixes,
            pattern=_CACHE_PREFIX_RE,
        )
        dlp_policies = _sanitize_str_list(rc.get("dlp_policy_names"), fb_c.dlp_policy_names)
        comp_files_raw = rc.get("benign_filenames")
        comp_files = (
            [
                f.strip()
                for f in comp_files_raw[:6]
                if isinstance(f, str) and _FILENAME_RE.fullmatch(f.strip()) and ".." not in f and not has_leak_marker(f)
            ]
            if isinstance(comp_files_raw, list)
            else list(fb_c.benign_filenames)
        )

        comp_plans[comp.id] = ComponentTelemetrySpec(
            http_public_paths=_sanitize_http_paths(rc.get("http_public_paths"), fb_c.http_public_paths, public_only=True),
            http_auth_paths=_sanitize_http_paths(rc.get("http_auth_paths"), fb_c.http_auth_paths, public_only=False),
            db_name=db_name,
            db_read_queries=_sanitize_db_queries(rc.get("db_read_queries"), fb_c.db_read_queries, read_only=True),
            db_write_queries=_sanitize_db_queries(rc.get("db_write_queries"), fb_c.db_write_queries, read_only=False),
            storage_bucket=bucket,
            storage_prefixes=prefixes,
            k8s_namespaces=ns_list,
            cache_key_prefixes=cache_prefixes,
            dlp_policy_names=dlp_policies,
            benign_filenames=comp_files,
        )

    episodes = sanitize_episodes(raw.get("episodes"), fallback.episodes, allowed_log_sources=set(spec.detected_log_sources))
    attack_payloads = _sanitize_attack_payloads(
        raw.get("attack_payloads"),
        _ATTACK_PAYLOAD_PRESETS.get(industry, fallback.attack_payloads),
    )
    accepted_dom = bool(raw_dom) and domain != fb_dom
    accepted_eps = episodes != fallback.episodes
    accepted_atk = attack_payloads != fallback.attack_payloads
    source: Literal["llm", "fallback"] = (
        "llm" if (accepted_dom or accepted_comp or accepted_eps or accepted_atk) else "fallback"
    )
    return TelemetryPlan(
        domain=domain,
        components=comp_plans,
        episodes=episodes,
        attack_payloads=attack_payloads,
        source=source,
    )


def generate_telemetry_plan(
    spec: ArchitectureSpec,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    lang: str = "en",
) -> TelemetryPlan:
    """Generate a DomainContext and per-component TelemetryPlan via 1-shot LLM call or thin offline fallback."""
    fallback = build_fallback_telemetry_plan(spec)
    if not use_llm:
        return fallback

    client = llm_client
    if client is None:
        try:
            cfg = LLMConfig.from_env()
        except LLMError:
            if allow_fallback:
                return fallback
            raise
        if cfg is None:
            if allow_fallback:
                return fallback
            raise LLMError("LLM is disabled or unconfigured (strict_llm=True).")
        client = OpenAICompatibleLLMClient(cfg)

    compact_arch = {
        "name": spec.name,
        "description": spec.description,
        "environments": spec.environments,
        "components": [
            {
                "id": c.id,
                "name": c.name,
                "type": c.type.value,
                "zone": c.zone.value,
                "exposure": c.exposure,
                "vendor": c.vendor,
                "tags": c.tags,
            }
            for c in spec.components[:30]
        ],
        "edges": [
            {"source": e.source, "target": e.target, "protocol": e.protocol}
            for e in spec.edges[:40]
        ],
    }

    lang_hint = (
        "\nWrite `service_summary` and `business_workflows` in natural Korean (keep all technical identifiers, URIs, SQL, domains, and slugs in ASCII)."
        if lang == "ko"
        else (
            "\nWrite `service_summary` and `business_workflows` in natural Japanese (keep all technical identifiers, URIs, SQL, domains, and slugs in ASCII)."
            if lang == "ja"
            else ""
        )
    )

    try:
        raw = client.complete_json(
            _TELEMETRY_SYSTEM_PROMPT + lang_hint,
            json.dumps(compact_arch, ensure_ascii=False),
        )
    except LLMError:
        if allow_fallback:
            return fallback
        raise

    return _sanitize_telemetry_plan(raw, spec, fallback)
