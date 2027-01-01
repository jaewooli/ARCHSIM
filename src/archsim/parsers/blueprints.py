from __future__ import annotations

import re
from typing import Any

from archsim.catalog import ASSET_CATALOG
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    NetworkZone,
)
from archsim.parsers.base import enrich_architecture
from archsim.security.verifier import repair_topology_deterministic

TOPOLOGY_BLUEPRINTS: dict[str, dict[str, Any]] = {
    "aws_eks_saas": {
        "label": "AWS EKS Cloud SaaS",
        "components": [
            ("edge_waf", "AWS WAFv2", AssetType.WAF, NetworkZone.DMZ, "aws_waf", "public", None),
            ("public_alb", "Application Load Balancer", AssetType.LOAD_BALANCER, NetworkZone.DMZ, "aws_alb", "public", None),
            ("corp_vpn", "Remote Access VPN", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("prod_eks", "Production EKS Cluster", AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "aws_eks", "internal", None),
            ("prod_rds", "PostgreSQL RDS", AssetType.DATABASE, NetworkZone.DATA, "aws_rds", "restricted", "tier0_crown_jewel"),
            ("prod_s3", "Sensitive Exports S3", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", "tier0_crown_jewel"),
            ("corp_okta", "Okta Enterprise SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("corp_email", "Proofpoint Email Security", AssetType.EMAIL_GATEWAY, NetworkZone.INTERNET, "proofpoint", "public", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("gh_actions", "GitHub Repo & Actions CI/CD", AssetType.CICD, NetworkZone.CLOUD_CONTROL_PLANE, "github_actions", "restricted", None),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("corporate_workstations", "Corporate Workstations", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("mgmt_bastion", "Production Ops Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("prod_ecr", "AWS ECR Container Registry", AssetType.CONTAINER_REGISTRY, NetworkZone.MANAGEMENT, "aws_ecr", "restricted", None),
            ("vault_secrets", "HashiCorp Vault", AssetType.SECRETS_MANAGER, NetworkZone.MANAGEMENT, "hashicorp_vault", "restricted", "tier0_crown_jewel"),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("edge_waf", "public_alb", "https", "network", [443]),
            ("public_alb", "prod_eks", "https", "network", [443, 8443]),
            ("prod_eks", "prod_rds", "tcp/5432", "network", [5432]),
            ("prod_eks", "prod_s3", "https", "network", [443]),
            ("prod_eks", "vault_secrets", "https", "network", [8200]),
            ("prod_eks", "prod_ecr", "https", "network", [443]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_email", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "prod_eks", "https", "network", [443]),
            ("gh_actions", "prod_ecr", "https", "network", [443]),
            ("gh_actions", "prod_eks", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("prod_eks", "aws_iam", "irsa/oidc", "identity_trust", [443]),
            ("gh_actions", "aws_iam", "oidc", "identity_trust", [443]),
            ("aws_iam", "prod_s3", "iam-policy/https", "identity_trust", [443]),
            ("aws_iam", "vault_secrets", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("prod_eks", "secops_siem", "https", "network", [1514]),
        ],
    },
    "onprem_ad_dmz": {
        "label": "On-Prem AD + DMZ 3-Tier",
        "components": [
            ("perimeter_firewall", "Palo Alto Firewall", AssetType.FIREWALL, NetworkZone.DMZ, "paloalto", "public", None),
            ("edge_waf", "F5 Web Application Firewall", AssetType.WAF, NetworkZone.DMZ, "f5_waf", "public", None),
            ("web_portal", "DMZ Web Server", AssetType.WEB_APP, NetworkZone.DMZ, "nginx", "public", None),
            ("internal_api_gw", "DMZ Reverse Proxy / API Gateway", AssetType.API_GATEWAY, NetworkZone.DMZ, "nginx", "internal", None),
            ("corp_vpn", "Remote Access VPN", AssetType.VPN, NetworkZone.DMZ, "fortigate", "public", None),
            ("was_app", "Internal WAS App Server", AssetType.VM_SERVER, NetworkZone.PRIVATE_APP, "linux", "internal", None),
            ("corporate_workstations", "Corporate Windows PCs", AssetType.WORKSTATION, NetworkZone.CORPORATE, "windows", "internal", None),
            ("corp_email", "Exchange / Proofpoint Email Gateway", AssetType.EMAIL_GATEWAY, NetworkZone.INTERNET, "proofpoint", "public", None),
            ("corp_ad", "Active Directory Domain Controller", AssetType.ACTIVE_DIRECTORY, NetworkZone.CORPORATE, "microsoft_ad", "restricted", "tier0_crown_jewel"),
            ("corp_edr", "Enterprise EDR Server", AssetType.EDR, NetworkZone.CORPORATE, "wazuh", "internal", None),
            ("primary_db", "Core Production Database", AssetType.DATABASE, NetworkZone.DATA, "postgresql", "restricted", "tier0_crown_jewel"),
            ("mgmt_bastion", "Admin Jump Host", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("perimeter_firewall", "edge_waf", "https", "network", [443]),
            ("edge_waf", "web_portal", "https", "network", [443]),
            ("web_portal", "internal_api_gw", "https", "network", [8443]),
            ("internal_api_gw", "was_app", "https", "network", [8443]),
            ("was_app", "primary_db", "tcp/5432", "network", [5432]),
            ("corporate_workstations", "corp_ad", "kerberos/ldap", "identity_trust", [88, 389, 636]),
            ("corporate_workstations", "corp_email", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [1514]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "was_app", "ssh", "network", [22]),
            ("mgmt_bastion", "primary_db", "tcp/5432", "network", [5432]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("corp_ad", "secops_siem", "syslog", "network", [514]),
        ],
    },
    "fintech_segmented": {
        "label": "Fintech Segmented Ledger",
        "components": [
            ("corp_okta", "Okta Enterprise SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("corp_email", "Proofpoint Email Gateway", AssetType.EMAIL_GATEWAY, NetworkZone.INTERNET, "proofpoint", "public", None),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("edge_waf", "AWS WAFv2", AssetType.WAF, NetworkZone.DMZ, "aws_waf", "public", None),
            ("api_gateway", "Payment API Gateway", AssetType.API_GATEWAY, NetworkZone.DMZ, "aws_apigw", "public", None),
            ("corp_vpn", "Zero-Trust VPN Gateway", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("prod_eks", "Payment EKS Cluster", AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "aws_eks", "internal", None),
            ("corporate_workstations", "Employee & Ops Workstations", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("ledger_db", "Core Ledger Database", AssetType.DATABASE, NetworkZone.DATA, "aws_rds", "restricted", "tier0_crown_jewel"),
            ("audit_s3", "Immutable Audit S3 Vault", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", "tier0_crown_jewel"),
            ("vault_secrets", "HashiCorp Vault HSM", AssetType.SECRETS_MANAGER, NetworkZone.DATA, "hashicorp_vault", "restricted", "tier0_crown_jewel"),
            ("corp_dlp", "Enterprise DLP", AssetType.DLP, NetworkZone.DATA, "symantec_dlp", "restricted", None),
            ("mgmt_bastion", "Audited Payment Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "SOC Wazuh SIEM", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("edge_waf", "api_gateway", "https", "network", [443]),
            ("api_gateway", "prod_eks", "https", "network", [443, 8443]),
            ("prod_eks", "ledger_db", "tcp/5432", "network", [5432]),
            ("prod_eks", "audit_s3", "https", "network", [443]),
            ("prod_eks", "vault_secrets", "https", "network", [8200]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_email", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corporate_workstations", "corp_dlp", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "prod_eks", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("prod_eks", "aws_iam", "irsa/oidc", "identity_trust", [443]),
            ("aws_iam", "audit_s3", "iam-policy/https", "identity_trust", [443]),
            ("aws_iam", "vault_secrets", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("corp_dlp", "secops_siem", "syslog", "network", [514]),
        ],
    },
    "cloud_data_platform": {
        "label": "Cloud Data & Analytics Platform",
        "components": [
            ("corp_okta", "Okta Enterprise SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("gh_actions", "GitHub Repo & Actions", AssetType.CICD, NetworkZone.CLOUD_CONTROL_PLANE, "github_actions", "restricted", None),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("api_gateway", "Data Ingestion API Gateway", AssetType.API_GATEWAY, NetworkZone.DMZ, "aws_apigw", "public", None),
            ("corp_vpn", "Analyst VPN Gateway", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("prod_eks", "Data Processing EKS", AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "aws_eks", "internal", None),
            ("etl_serverless", "ETL Lambda Functions", AssetType.SERVERLESS, NetworkZone.PRIVATE_APP, "aws_lambda", "internal", None),
            ("corporate_workstations", "Analyst Workstations", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("data_lake_s3", "Raw Data Lake S3", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", "tier0_crown_jewel"),
            ("analytics_dwh", "Snowflake Data Warehouse", AssetType.DATA_WAREHOUSE, NetworkZone.DATA, "snowflake", "restricted", "tier0_crown_jewel"),
            ("primary_db", "Metadata PostgreSQL DB", AssetType.DATABASE, NetworkZone.DATA, "aws_rds", "restricted", None),
            ("mgmt_bastion", "Data Ops Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("api_gateway", "etl_serverless", "https", "network", [443]),
            ("etl_serverless", "data_lake_s3", "https", "network", [443]),
            ("prod_eks", "data_lake_s3", "https", "network", [443]),
            ("prod_eks", "analytics_dwh", "https", "network", [443]),
            ("prod_eks", "primary_db", "tcp/5432", "network", [5432]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "prod_eks", "https", "network", [443]),
            ("gh_actions", "prod_eks", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("prod_eks", "aws_iam", "irsa/oidc", "identity_trust", [443]),
            ("etl_serverless", "aws_iam", "oidc", "identity_trust", [443]),
            ("gh_actions", "aws_iam", "oidc", "identity_trust", [443]),
            ("aws_iam", "data_lake_s3", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
        ],
    },
    "healthcare_emr_hybrid": {
        "label": "Healthcare EMR Hybrid (IDC + Cloud)",
        "components": [
            ("perimeter_firewall", "Palo Alto Firewall", AssetType.FIREWALL, NetworkZone.DMZ, "paloalto", "public", None),
            ("edge_waf", "F5 Web Application Firewall", AssetType.WAF, NetworkZone.DMZ, "f5_waf", "public", None),
            ("patient_portal", "Patient Web Portal", AssetType.WEB_APP, NetworkZone.DMZ, "nginx", "public", None),
            ("emr_api_gw", "EMR Internal API Gateway", AssetType.API_GATEWAY, NetworkZone.DMZ, "kong", "internal", None),
            ("corp_vpn", "Clinician Remote VPN", AssetType.VPN, NetworkZone.DMZ, "fortigate", "public", None),
            ("emr_app", "Internal EMR App Server", AssetType.VM_SERVER, NetworkZone.PRIVATE_APP, "linux", "internal", None),
            ("corporate_workstations", "Hospital Staff Windows PCs", AssetType.WORKSTATION, NetworkZone.CORPORATE, "windows", "internal", None),
            ("corp_email", "Proofpoint Email Gateway", AssetType.EMAIL_GATEWAY, NetworkZone.INTERNET, "proofpoint", "public", None),
            ("corp_ad", "Active Directory Domain Controller", AssetType.ACTIVE_DIRECTORY, NetworkZone.CORPORATE, "microsoft_ad", "restricted", "tier0_crown_jewel"),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("emr_db", "EMR Patient Database", AssetType.DATABASE, NetworkZone.DATA, "postgresql", "restricted", "tier0_crown_jewel"),
            ("pacs_storage", "PACS Imaging Storage", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", "tier0_crown_jewel"),
            ("mgmt_bastion", "Medical Ops Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("perimeter_firewall", "edge_waf", "https", "network", [443]),
            ("edge_waf", "patient_portal", "https", "network", [443]),
            ("patient_portal", "emr_api_gw", "https", "network", [443]),
            ("emr_api_gw", "emr_app", "https", "network", [8443]),
            ("emr_app", "emr_db", "tcp/5432", "network", [5432]),
            ("emr_app", "pacs_storage", "https", "network", [443]),
            ("corporate_workstations", "corp_ad", "kerberos/ldap", "identity_trust", [88, 389, 636]),
            ("corporate_workstations", "corp_email", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "emr_app", "ssh", "network", [22]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("corp_ad", "secops_siem", "syslog", "network", [514]),
        ],
    },
    "ecommerce_high_traffic": {
        "label": "E-Commerce High-Traffic Platform",
        "components": [
            ("edge_cdn", "Cloudflare Edge CDN", AssetType.CDN, NetworkZone.DMZ, "cloudflare", "public", None),
            ("edge_waf", "Cloudflare WAF", AssetType.WAF, NetworkZone.DMZ, "cloudflare_waf", "public", None),
            ("public_alb", "Application Load Balancer", AssetType.LOAD_BALANCER, NetworkZone.DMZ, "aws_alb", "public", None),
            ("corp_vpn", "Ops Remote VPN", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("prod_eks", "Storefront EKS Cluster", AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "aws_eks", "internal", None),
            ("session_cache", "Redis Session Cache", AssetType.CACHE, NetworkZone.DATA, "redis", "restricted", None),
            ("orders_db", "Orders PostgreSQL RDS", AssetType.DATABASE, NetworkZone.DATA, "aws_rds", "restricted", "tier0_crown_jewel"),
            ("media_s3", "Catalog Media S3", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", None),
            ("corp_okta", "Okta Enterprise SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("gh_actions", "GitHub Actions CI/CD", AssetType.CICD, NetworkZone.CLOUD_CONTROL_PLANE, "github_actions", "restricted", None),
            ("prod_ecr", "AWS ECR Container Registry", AssetType.CONTAINER_REGISTRY, NetworkZone.MANAGEMENT, "aws_ecr", "restricted", None),
            ("corporate_workstations", "Staff & Dev Workstations", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("mgmt_bastion", "Commerce Ops Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("edge_cdn", "edge_waf", "https", "network", [443]),
            ("edge_waf", "public_alb", "https", "network", [443]),
            ("public_alb", "prod_eks", "https", "network", [443, 8443]),
            ("prod_eks", "orders_db", "tcp/5432", "network", [5432]),
            ("prod_eks", "session_cache", "tcp/6379", "network", [6379]),
            ("prod_eks", "media_s3", "https", "network", [443]),
            ("gh_actions", "prod_ecr", "https", "network", [443]),
            ("prod_ecr", "prod_eks", "https", "network", [443]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "prod_eks", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("prod_eks", "aws_iam", "irsa/oidc", "identity_trust", [443]),
            ("gh_actions", "aws_iam", "oidc", "identity_trust", [443]),
            ("aws_iam", "media_s3", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("prod_eks", "secops_siem", "https", "network", [1514]),
        ],
    },
    "ai_rag_platform": {
        "label": "AI / RAG LLM Platform",
        "components": [
            ("edge_waf", "AWS WAFv2", AssetType.WAF, NetworkZone.DMZ, "aws_waf", "public", None),
            ("api_gateway", "LLM Inference API Gateway", AssetType.API_GATEWAY, NetworkZone.DMZ, "kong", "public", None),
            ("corp_vpn", "Ops Remote VPN", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("rag_eks", "RAG & vLLM Inference EKS Cluster", AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "aws_eks", "internal", None),
            ("vector_db", "Vector Knowledge Base (pgvector)", AssetType.DATABASE, NetworkZone.DATA, "pgvector", "restricted", "tier0_crown_jewel"),
            ("model_s3", "Model Weights & Corpus S3", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", "tier0_crown_jewel"),
            ("prompt_cache", "Redis Prompt / Embedding Cache", AssetType.CACHE, NetworkZone.DATA, "redis", "restricted", None),
            ("corp_okta", "Okta Enterprise SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("corporate_workstations", "ML Engineer Workstations", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("mgmt_bastion", "ML Ops Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("edge_waf", "api_gateway", "https", "network", [443]),
            ("api_gateway", "rag_eks", "https", "network", [443, 8443]),
            ("rag_eks", "vector_db", "tcp/5432", "network", [5432]),
            ("rag_eks", "model_s3", "https", "network", [443]),
            ("rag_eks", "prompt_cache", "tcp/6379", "network", [6379]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "rag_eks", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("rag_eks", "aws_iam", "irsa/oidc", "identity_trust", [443]),
            ("aws_iam", "model_s3", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("rag_eks", "secops_siem", "https", "network", [1514]),
        ],
    },
    "zero_trust_corp_hybrid": {
        "label": "Zero-Trust Corporate & Cloud Hybrid",
        "components": [
            ("corp_okta", "Okta Zero-Trust SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("corp_email", "Proofpoint Email Security", AssetType.EMAIL_GATEWAY, NetworkZone.INTERNET, "proofpoint", "public", None),
            ("edge_waf", "Cloudflare WAF", AssetType.WAF, NetworkZone.DMZ, "cloudflare_waf", "public", None),
            ("api_gateway", "Zero-Trust API Gateway", AssetType.API_GATEWAY, NetworkZone.DMZ, "kong", "public", None),
            ("corp_vpn", "Zero-Trust Access Gateway (ZTNA)", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("web_portal", "Internal/External Web Portal", AssetType.WEB_APP, NetworkZone.PRIVATE_APP, "nginx", "internal", None),
            ("core_services", "Core Business Microservices", AssetType.MICROSERVICE, NetworkZone.PRIVATE_APP, "spring_boot", "internal", None),
            ("corporate_workstations", "Corporate Managed Endpoints", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("corp_dlp", "Enterprise DLP", AssetType.DLP, NetworkZone.CORPORATE, "symantec_dlp", "restricted", None),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("primary_db", "PostgreSQL Primary RDS", AssetType.DATABASE, NetworkZone.DATA, "aws_rds", "restricted", "tier0_crown_jewel"),
            ("vault_secrets", "HashiCorp Vault", AssetType.SECRETS_MANAGER, NetworkZone.DATA, "hashicorp_vault", "restricted", "tier0_crown_jewel"),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("edge_waf", "api_gateway", "https", "network", [443]),
            ("api_gateway", "web_portal", "https", "network", [443]),
            ("web_portal", "core_services", "https", "network", [8443]),
            ("core_services", "primary_db", "tcp/5432", "network", [5432]),
            ("core_services", "vault_secrets", "https", "network", [8200]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_email", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corporate_workstations", "corp_dlp", "https", "network", [443]),
            ("corp_vpn", "web_portal", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("core_services", "aws_iam", "oidc", "identity_trust", [443]),
            ("aws_iam", "vault_secrets", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("corp_dlp", "secops_siem", "syslog", "network", [514]),
            ("core_services", "secops_siem", "https", "network", [1514]),
        ],
    },
    "cicd_devsecops_factory": {
        "label": "DevSecOps CI/CD & Supply Chain Factory",
        "components": [
            ("edge_waf", "AWS WAFv2", AssetType.WAF, NetworkZone.DMZ, "aws_waf", "public", None),
            ("public_alb", "Application Load Balancer", AssetType.LOAD_BALANCER, NetworkZone.DMZ, "aws_alb", "public", None),
            ("corp_vpn", "Engineering VPN", AssetType.VPN, NetworkZone.DMZ, "paloalto_globalprotect", "public", None),
            ("prod_eks", "Production EKS Cluster", AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "aws_eks", "internal", None),
            ("web_portal", "Customer Web Frontend", AssetType.WEB_APP, NetworkZone.PRIVATE_APP, "nginx", "internal", None),
            ("primary_db", "Production PostgreSQL RDS", AssetType.DATABASE, NetworkZone.DATA, "aws_rds", "restricted", "tier0_crown_jewel"),
            ("artifacts_s3", "Build Artifacts & Releases S3", AssetType.OBJECT_STORAGE, NetworkZone.DATA, "aws_s3", "restricted", "tier0_crown_jewel"),
            ("vault_secrets", "HashiCorp Vault Signing Keys", AssetType.SECRETS_MANAGER, NetworkZone.MANAGEMENT, "hashicorp_vault", "restricted", "tier0_crown_jewel"),
            ("corp_git", "GitHub Enterprise Repos", AssetType.GIT_REPO, NetworkZone.CLOUD_CONTROL_PLANE, "github_enterprise", "restricted", "tier0_crown_jewel"),
            ("gh_actions", "GitHub Actions CI/CD Runners", AssetType.CICD, NetworkZone.CLOUD_CONTROL_PLANE, "github_actions", "restricted", None),
            ("prod_ecr", "AWS ECR Container Registry", AssetType.CONTAINER_REGISTRY, NetworkZone.MANAGEMENT, "aws_ecr", "restricted", None),
            ("corp_okta", "Okta Enterprise SSO", AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "okta", "public", "tier0_crown_jewel"),
            ("aws_iam", "AWS IAM Control Plane", AssetType.IAM, NetworkZone.CLOUD_CONTROL_PLANE, "aws_iam", "restricted", "tier0_crown_jewel"),
            ("corporate_workstations", "Developer Workstations", AssetType.WORKSTATION, NetworkZone.CORPORATE, "crowdstrike_falcon", "internal", None),
            ("corp_edr", "CrowdStrike Falcon EDR", AssetType.EDR, NetworkZone.CLOUD_CONTROL_PLANE, "crowdstrike_falcon", "internal", None),
            ("mgmt_bastion", "Release Ops Bastion", AssetType.BASTION, NetworkZone.MANAGEMENT, "openssh", "restricted", None),
            ("secops_siem", "Wazuh SIEM Manager", AssetType.SIEM, NetworkZone.MANAGEMENT, "wazuh", "restricted", None),
        ],
        "edges": [
            ("edge_waf", "public_alb", "https", "network", [443]),
            ("public_alb", "web_portal", "https", "network", [443]),
            ("web_portal", "prod_eks", "https", "network", [8443]),
            ("prod_eks", "primary_db", "tcp/5432", "network", [5432]),
            ("prod_eks", "artifacts_s3", "https", "network", [443]),
            ("prod_eks", "vault_secrets", "https", "network", [8200]),
            ("corporate_workstations", "corp_okta", "https", "network", [443]),
            ("corporate_workstations", "corp_git", "https", "network", [443]),
            ("corporate_workstations", "corp_vpn", "https", "network", [443]),
            ("corporate_workstations", "corp_edr", "https", "network", [443]),
            ("corp_git", "gh_actions", "https", "network", [443]),
            ("gh_actions", "prod_ecr", "https", "network", [443]),
            ("gh_actions", "artifacts_s3", "https", "network", [443]),
            ("gh_actions", "vault_secrets", "https", "network", [8200]),
            ("prod_ecr", "prod_eks", "https", "network", [443]),
            ("corp_vpn", "mgmt_bastion", "ssh", "network", [22]),
            ("mgmt_bastion", "prod_eks", "https", "network", [443]),
            ("corp_okta", "aws_iam", "saml/oidc", "identity_trust", [443]),
            ("gh_actions", "aws_iam", "oidc", "identity_trust", [443]),
            ("prod_eks", "aws_iam", "irsa/oidc", "identity_trust", [443]),
            ("aws_iam", "artifacts_s3", "iam-policy/https", "identity_trust", [443]),
            ("corp_edr", "secops_siem", "https", "network", [1514]),
            ("prod_eks", "secops_siem", "https", "network", [1514]),
        ],
    },
}


_PRIORITY_LAB_FLAGS: frozenset[str] = frozenset(
    {"imds_v1", "overprivileged_irsa", "mfa_disabled", "ssh_password_auth", "unencrypted_exports", "public_bucket"}
)


def _vuln_priority(tag: str) -> tuple[int, str]:
    t = str(tag)
    if t.upper().startswith("CVE-"):
        return (0, t)
    if t.lower() in _PRIORITY_LAB_FLAGS:
        return (1, t)
    return (2, t)


def merge_missing_blueprint_anchors(
    spec: ArchitectureSpec,
    blueprint_key: str | None = None,
) -> ArchitectureSpec:
    """Merge missing anchor components & edges from a verified blueprint into an LLM-generated topology."""
    bp_id = (blueprint_key or "").strip().lower()
    bp = TOPOLOGY_BLUEPRINTS.get(bp_id)
    if not bp:
        return spec

    out = spec.model_copy(deep=True)
    existing_ids = {c.id for c in out.components}
    type_to_id: dict[AssetType, str] = {}
    for c in out.components:
        type_to_id.setdefault(c.type, c.id)

    bp_id_to_type: dict[str, AssetType] = {}
    for cid, cname, atype, zone, vendor, exposure, crit in bp["components"]:
        bp_id_to_type[cid] = atype
        if atype not in type_to_id:
            new_id = cid
            idx = 2
            while new_id in existing_ids:
                new_id = f"{cid}_{idx}"
                idx += 1
            existing_ids.add(new_id)
            type_to_id[atype] = new_id
            out.components.append(
                InfraComponent(
                    id=new_id,
                    name=cname,
                    type=atype,
                    zone=zone,
                    vendor=vendor,
                    exposure=exposure,
                    criticality=crit,
                )
            )

    existing_edges = {(e.source, e.target) for e in out.edges}
    for src, dst, proto, etype, ports in bp["edges"]:
        s_type = bp_id_to_type.get(src)
        d_type = bp_id_to_type.get(dst)
        m_src = type_to_id.get(s_type) if s_type is not None else None
        m_dst = type_to_id.get(d_type) if d_type is not None else None
        if m_src and m_dst and m_src != m_dst and (m_src, m_dst) not in existing_edges:
            out.edges.append(
                InfraEdge(
                    source=m_src,
                    target=m_dst,
                    protocol=proto,
                    edge_type=etype,
                    allowed_ports=list(ports),
                )
            )
            existing_edges.add((m_src, m_dst))

    repaired, _ = repair_topology_deterministic(out)
    return enrich_architecture(repaired)


def _cap_vulnerabilities(
    comps: list[InfraComponent],
    *,
    max_total: int,
    max_per_comp: int,
) -> int:
    total = 0
    for c in comps:
        if not c.vulnerabilities:
            continue
        sorted_v = sorted(dict.fromkeys(c.vulnerabilities), key=_vuln_priority)
        keep: list[str] = []
        for v in sorted_v:
            if len(keep) >= max_per_comp or total >= max_total:
                break
            keep.append(v)
            total += 1
        c.vulnerabilities = keep
    return total


def apply_security_posture(
    spec: ArchitectureSpec,
    security_posture: str | None = None,
) -> ArchitectureSpec:
    """Seed or harden vulnerabilities/misconfigs according to target security posture."""
    if not security_posture:
        return spec
    posture = security_posture.strip().lower()
    if posture not in ("hardened", "realistic", "vulnerable_lab"):
        return spec

    out = spec.model_copy(deep=True)
    weak_flags = {"imds_v1", "mfa_disabled", "public_bucket", "ssh_password_auth", "overprivileged_irsa", "unencrypted_exports"}

    if posture == "hardened":
        for comp in out.components:
            comp.vulnerabilities = []
            comp.metadata["security_posture"] = "hardened"
            comp.metadata["encryption_at_rest"] = True
            for wf in weak_flags:
                comp.metadata.pop(wf, None)
            if comp.type == AssetType.BASTION:
                comp.metadata["ssh_password_auth"] = False
            if comp.type in (AssetType.IDP_SSO, AssetType.VPN, AssetType.IAM):
                comp.metadata["mfa_enforced"] = True
                comp.metadata.pop("mfa_enabled", None)
                comp.metadata.pop("mfa_disabled", None)
            if comp.type in (AssetType.KUBERNETES, AssetType.WEB_APP, AssetType.VM_SERVER, AssetType.MICROSERVICE):
                comp.metadata["imds_v2_required"] = True
                comp.metadata.pop("imdsv2_required", None)
                comp.metadata.pop("imds_v1", None)
        return out

    def _sync_vuln_metadata(comp: InfraComponent) -> None:
        vset = {v.lower() for v in comp.vulnerabilities}
        if "imds_v1" in vset:
            comp.metadata["imds_v2_required"] = False
        if "mfa_disabled" in vset:
            comp.metadata["mfa_enforced"] = False
        if "ssh_password_auth" in vset:
            comp.metadata["ssh_password_auth"] = True
        if "unencrypted_exports" in vset or "unencrypted" in vset:
            comp.metadata["encryption_at_rest"] = False

    if posture == "realistic":
        for comp in out.components:
            comp.metadata["security_posture"] = "realistic"
        total = _cap_vulnerabilities(out.components, max_total=3, max_per_comp=1)
        if total == 0:
            for target_type, vuln_tag in (
                (AssetType.KUBERNETES, "overprivileged_irsa"),
                (AssetType.IAM, "overprivileged_irsa"),
                (AssetType.ACTIVE_DIRECTORY, "legacy_service_account"),
                (AssetType.VM_SERVER, "legacy_service_account"),
            ):
                cand = next((c for c in out.components if c.type == target_type), None)
                if cand is not None:
                    cand.vulnerabilities.append(vuln_tag)
                    cand.metadata[vuln_tag] = True
                    break
        for comp in out.components:
            _sync_vuln_metadata(comp)
        return out

    # vulnerable_lab: focused chainable CloudGoat/Ludus training path (capped at 6 total, max 2/node)
    for comp in out.components:
        comp.metadata["security_posture"] = "vulnerable_lab"
    total = _cap_vulnerabilities(out.components, max_total=6, max_per_comp=2)
    seeded_map: dict[AssetType, tuple[str, ...]] = {
        AssetType.KUBERNETES: ("imds_v1", "CVE-2024-21626"),
        AssetType.WEB_APP: ("CVE-2021-44228",),
        AssetType.IAM: ("overprivileged_irsa",),
        AssetType.VPN: ("mfa_disabled",),
        AssetType.IDP_SSO: ("mfa_disabled",),
        AssetType.BASTION: ("ssh_password_auth",),
        AssetType.OBJECT_STORAGE: ("unencrypted_exports",),
        AssetType.DATABASE: ("unencrypted_exports",),
    }
    if total < 4:
        for comp in out.components:
            if total >= 6:
                break
            to_seed = seeded_map.get(comp.type, ())
            for tag in to_seed:
                if total >= 6 or len(comp.vulnerabilities) >= 2:
                    break
                if tag not in comp.vulnerabilities:
                    comp.vulnerabilities.append(tag)
                    total += 1
                if not tag.upper().startswith("CVE-"):
                    comp.metadata[tag] = True
    for comp in out.components:
        _sync_vuln_metadata(comp)
    return out


def _build_spec_from_blueprint(blueprint_key: str, base_name: str | None = None) -> ArchitectureSpec:
    bp = TOPOLOGY_BLUEPRINTS[blueprint_key]
    comps = [
        InfraComponent(
            id=cid,
            name=cname,
            type=atype,
            zone=zone,
            vendor=vendor,
            exposure=exposure,
            criticality=crit,
        )
        for cid, cname, atype, zone, vendor, exposure, crit in bp["components"]
    ]
    edges = [
        InfraEdge(
            source=src,
            target=dst,
            protocol=proto,
            edge_type=etype,
            allowed_ports=list(ports),
        )
        for src, dst, proto, etype, ports in bp["edges"]
    ]
    return ArchitectureSpec(
        name=base_name or bp["label"],
        description=f"Generated from verified blueprint '{blueprint_key}' ({bp['label']})",
        source_format="natural_language_blueprint",
        components=comps,
        edges=edges,
    )


def apply_cloud_and_solutions_overrides(
    spec: ArchitectureSpec,
    *,
    cloud_env: str | None = None,
    solutions: str | None = None,
) -> ArchitectureSpec:
    """Apply cloud vendor alignment and explicit solution/vendor overrides onto a topology spec."""
    out = spec.model_copy(deep=True)
    from archsim.parsers.natural_language import NL_RULES

    existing_types = {c.type for c in out.components}
    existing_ids = {c.id for c in out.components}
    rule_by_type = {r.asset_type: r for r in NL_RULES}

    def _add_asset(atype: AssetType, vendor_override: str | None = None) -> None:
        if atype in existing_types:
            if vendor_override:
                for c in out.components:
                    if c.type == atype:
                        c.vendor = vendor_override
            return
        rule_obj = rule_by_type.get(atype)
        meta = ASSET_CATALOG[atype]
        cid = rule_obj.comp_id if rule_obj else atype.value
        while cid in existing_ids:
            cid = f"{cid}_2"
        existing_ids.add(cid)
        existing_types.add(atype)
        out.components.append(
            InfraComponent(
                id=cid,
                name=rule_obj.default_name if rule_obj else atype.value.replace("_", " ").title(),
                type=atype,
                zone=meta.default_zone,
                vendor=vendor_override or (rule_obj.default_vendor if rule_obj else meta.default_vendor),
                exposure=meta.default_exposure,
            )
        )

    if solutions and solutions.strip():
        sol_low = solutions.lower()
        for rule in NL_RULES:
            matched_vendor: str | None = None
            for h_key, h_val in rule.vendor_hints.items():
                if re.search(rf"(?<![a-z0-9]){re.escape(h_key)}(?![a-z0-9])", sol_low, re.ASCII):
                    matched_vendor = h_val
                    break
            matched_pat = any(re.search(p, sol_low, re.ASCII) for p in rule.patterns)
            if matched_vendor or matched_pat:
                _add_asset(rule.asset_type, vendor_override=matched_vendor)

    if cloud_env and cloud_env != "auto":
        ce = cloud_env.strip().lower()
        cloud_vendor_map: dict[str, dict[AssetType, str]] = {
            "aws": {
                AssetType.WAF: "aws_waf",
                AssetType.CDN: "aws_cloudfront",
                AssetType.LOAD_BALANCER: "aws_alb",
                AssetType.API_GATEWAY: "aws_apigw",
                AssetType.KUBERNETES: "aws_eks",
                AssetType.DATABASE: "aws_rds",
                AssetType.OBJECT_STORAGE: "aws_s3",
                AssetType.IAM: "aws_iam",
                AssetType.SECRETS_MANAGER: "aws_secretsmanager",
                AssetType.CONTAINER_REGISTRY: "aws_ecr",
            },
            "gcp": {
                AssetType.CDN: "gcp_cdn",
                AssetType.KUBERNETES: "gcp_gke",
                AssetType.DATABASE: "gcp_cloudsql",
                AssetType.OBJECT_STORAGE: "gcp_gcs",
                AssetType.IAM: "gcp_iam",
                AssetType.DATA_WAREHOUSE: "gcp_bigquery",
            },
            "azure": {
                AssetType.KUBERNETES: "azure_aks",
                AssetType.DATABASE: "azure_sql",
                AssetType.OBJECT_STORAGE: "azure_blob",
                AssetType.IAM: "azure_rbac",
                AssetType.SECRETS_MANAGER: "azure_keyvault",
                AssetType.IDP_SSO: "microsoft_entra",
            },
            "onprem": {
                AssetType.WAF: "f5_waf",
                AssetType.LOAD_BALANCER: "nginx_lb",
                AssetType.VM_SERVER: "vmware",
                AssetType.DATABASE: "postgresql",
                AssetType.ACTIVE_DIRECTORY: "microsoft_ad",
            },
        }
        vmap = cloud_vendor_map.get(ce, {})
        for comp in out.components:
            if comp.type in vmap and comp.vendor in (
                "generic",
                ASSET_CATALOG[comp.type].default_vendor,
                "aws_waf",
                "aws_alb",
                "aws_eks",
                "aws_s3",
                "aws_rds",
                "postgresql",
            ):
                comp.vendor = vmap[comp.type]

    return enrich_architecture(out)


def apply_topology_generation_options(
    spec: ArchitectureSpec,
    *,
    scale_preset: str | None = None,
    arch_pattern: str | None = None,
    cloud_env: str | None = None,
    detail_level: str | None = None,
    solutions: str | None = None,
    business_context: str | None = None,
    security_posture: str | None = None,
    blueprint: str | None = None,
) -> ArchitectureSpec:
    """Apply structured UI topology generation options deterministically (for Rule mode & post-normalization)."""
    bp_key = (blueprint or arch_pattern or "").strip().lower()
    if bp_key in TOPOLOGY_BLUEPRINTS:
        out = _build_spec_from_blueprint(bp_key, base_name=spec.name if spec.name and spec.name != "Natural Language Architecture" else None)
    else:
        out = spec.model_copy(deep=True)
    from archsim.parsers.natural_language import NL_RULES

    existing_types = {c.type for c in out.components}
    existing_ids = {c.id for c in out.components}
    rule_by_type = {r.asset_type: r for r in NL_RULES}

    def _add_asset(atype: AssetType, vendor_override: str | None = None) -> None:
        if atype in existing_types:
            if vendor_override:
                for c in out.components:
                    if c.type == atype:
                        c.vendor = vendor_override
            return
        rule_obj = rule_by_type.get(atype)
        meta = ASSET_CATALOG[atype]
        cid = rule_obj.comp_id if rule_obj else atype.value
        while cid in existing_ids:
            cid = f"{cid}_2"
        existing_ids.add(cid)
        existing_types.add(atype)
        out.components.append(
            InfraComponent(
                id=cid,
                name=rule_obj.default_name if rule_obj else atype.value.replace("_", " ").title(),
                type=atype,
                zone=meta.default_zone,
                vendor=vendor_override or (rule_obj.default_vendor if rule_obj else meta.default_vendor),
                exposure=meta.default_exposure,
            )
        )

    # 1. Scale / Detail level enrichment
    if detail_level == "detailed" or scale_preset in ("medium", "enterprise"):
        for extra_t in (
            AssetType.WAF,
            AssetType.IDP_SSO,
            AssetType.SECRETS_MANAGER,
            AssetType.EDR,
            AssetType.SIEM,
            AssetType.BASTION,
        ):
            _add_asset(extra_t)
    elif detail_level == "simple" and len(out.components) > 8:
        core_keep = {
            AssetType.WAF,
            AssetType.LOAD_BALANCER,
            AssetType.API_GATEWAY,
            AssetType.WEB_APP,
            AssetType.KUBERNETES,
            AssetType.MICROSERVICE,
            AssetType.DATABASE,
            AssetType.OBJECT_STORAGE,
            AssetType.IDP_SSO,
            AssetType.WORKSTATION,
        }
        kept = [c for c in out.components if c.type in core_keep]
        if len(kept) >= 4:
            kept_ids = {c.id for c in kept}
            out.components = kept
            out.edges = [e for e in out.edges if e.source in kept_ids and e.target in kept_ids]

    # 2. Inject explicitly requested solutions / vendors & cloud vendor alignment
    out = apply_cloud_and_solutions_overrides(out, cloud_env=cloud_env, solutions=solutions)

    # 3. Architecture pattern zone placement
    if arch_pattern == "onprem_3tier":
        for comp in out.components:
            if comp.type == AssetType.WEB_APP and not any(tok in f"{comp.id} {comp.name}".lower() for tok in ("was", "emr", "app", "api", "internal")):
                comp.zone = NetworkZone.DMZ
                comp.exposure = "public"
    elif arch_pattern == "cloud_standard":
        for comp in out.components:
            if comp.type in (AssetType.WAF, AssetType.CDN, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY):
                comp.zone = NetworkZone.DMZ
                comp.exposure = "public"
            elif comp.type in (AssetType.WEB_APP, AssetType.KUBERNETES, AssetType.MICROSERVICE):
                comp.zone = NetworkZone.PRIVATE_APP
                comp.exposure = "internal"

    if business_context and business_context.strip():
        ctx_snip = business_context.strip()[:160]
        if ctx_snip not in (out.description or ""):
            out.description = f"{out.description} | Domain: {ctx_snip}".strip(" |")

    out = apply_security_posture(out, security_posture)
    return enrich_architecture(out)
