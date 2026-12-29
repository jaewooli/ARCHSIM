"""Tests for WBS 3.3-1: LLM DomainContext, Per-Component TelemetryPlan, guardrails, and offline fallback."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_syslog_line
from archsim.llm import LLMError
from archsim.llm_content import build_fallback_telemetry_plan, generate_telemetry_plan
from archsim.models import ActorCategory, LogSourceType, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_text
from archsim.simulator import simulate_telemetry


class _CountingMockLLM:
    def __init__(self, response: dict[str, Any] | None = None, fail: Exception | None = None) -> None:
        self.response = response or {}
        self.fail = fail
        self.calls = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return self.response


def _sample_healthcare_spec():
    return parse_architecture_text(
        "name: SeoulMed EHR Platform\n"
        "environments:\n  - prod-medical\n"
        "components:\n"
        "  - id: edge_waf\n    type: waf\n"
        "  - id: ehr_k8s\n    type: kubernetes\n"
        "  - id: patient_db\n    type: database\n"
        "  - id: cache_redis\n    type: cache\n"
        "  - id: dicom_s3\n    type: object_storage\n"
        "  - id: corp_edr\n    type: edr\n"
        "  - id: okta_sso\n    type: idp_sso\n",
        fmt="topology",
    )


def test_mock_llm_one_shot_telemetry_plan_domain_consistency_and_seed_reproducibility():
    spec = _sample_healthcare_spec()
    mock_payload = {
        "domain": {
            "industry": "healthcare",
            "corporate_domain": "seoulmed.example.com",
            "customer_email_domain": "patients.seoulmed.net",
            "corp_departments": ["ClinicalOps", "Nursing"],
            "eng_departments": ["EHRPlatform"],
            "admin_departments": ["HospitalSRE"],
            "service_names": ["ehr-api", "dicom-router"],
            "sso_apps": ["SeoulMed EHR"],
            "git_repos": ["seoulmed/ehr-core"],
            "email_subjects": ["Ward Shift Handover"],
            "benign_domains": ["fhir.seoulmed.example.com", "hl7.org"],
        },
        "components": {
            "edge_waf": {
                "http_public_paths": [["GET", "/", 200], ["GET", "/api/v1/clinics", 200]],
                "http_auth_paths": [["GET", "/api/v1/patients", 200], ["POST", "/api/v1/appointments", 201]],
            },
            "ehr_k8s": {
                "k8s_namespaces": ["clinical", "fhir"],
            },
            "patient_db": {
                "db_name": "clinical_ehr",
                "db_read_queries": [["SELECT", "patients", "SELECT patient_id, ward FROM patients WHERE active = true LIMIT 20"]],
                "db_write_queries": [["INSERT", "visit_logs", "INSERT INTO visit_logs (actor, ts) VALUES ($1, NOW())"]],
            },
            "dicom_s3": {
                "storage_bucket": "dicom-archive",
                "storage_prefixes": ["studies/mri", "studies/xray"],
            },
        },
    }
    client = _CountingMockLLM(response=mock_payload)
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=80,
        threat_ratio=0.1,
        events_per_actor=8.0,
        start_time=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
        seed=99,
    )

    sim1 = simulate_telemetry(spec, cfg, llm_client=client, use_llm=True)
    assert client.calls == 1
    assert len(sim1.events) >= 200

    # Seed reproducibility across identical LLM plan & seed
    client2 = _CountingMockLLM(response=mock_payload)
    sim2 = simulate_telemetry(spec, cfg, llm_client=client2, use_llm=True)
    assert [e.event_id for e in sim1.events] == [e.event_id for e in sim2.events]

    # Actor identities adopt LLM healthcare domain without threat-label leakage
    internal_emails = [a.email for a in sim1.prediction.actors if a.email and a.category != ActorCategory.EXTERNAL_CUSTOMER]
    assert len(internal_emails) > 0
    assert all(email.endswith("@seoulmed.example.com") for email in internal_emails)
    svc_users = [a.username for a in sim1.prediction.actors if a.category in (ActorCategory.SERVICE_ACCOUNT, ActorCategory.COMPROMISED_SERVICE)]
    assert any("ehr-api" in u or "dicom-router" in u for u in svc_users)

    # DB_AUDIT hits clinical_ehr / patients, STORAGE_ACCESS hits dicom-archive, K8S_AUDIT hits clinical/fhir
    db_events = [e for e in sim1.events if e.log_source == LogSourceType.DB_AUDIT and not e.labels.get("is_malicious") and e.dst_component == "patient_db"]
    assert len(db_events) > 0
    assert all(
        e.details["database"] == "clinical_ehr"
        and ("patients" in e.details["sql_statement"] or "visit_logs" in e.details["sql_statement"])
        for e in db_events
    )

    storage_events = [e for e in sim1.events if e.log_source == LogSourceType.STORAGE_ACCESS and not e.labels.get("is_malicious")]
    assert len(storage_events) > 0
    assert all(e.details["bucket"] == "dicom-archive" for e in storage_events)

    k8s_events = [e for e in sim1.events if e.log_source == LogSourceType.K8S_AUDIT and not e.labels.get("is_malicious")]
    assert len(k8s_events) > 0
    assert all(e.details["namespace"] in ("clinical", "fhir") for e in k8s_events)

    # Redis CACHE invariant still holds under LLM TelemetryPlan
    cache_events = [e for e in sim1.events if e.log_source == LogSourceType.DB_AUDIT and e.dst_component == "cache_redis"]
    assert len(cache_events) > 0
    assert all(e.details.get("cache_engine") == "redis" and "sql_statement" not in e.details for e in cache_events)

    # Downstream Syslog/OCSF contracts remain intact
    assert "sql_statement=" in to_syslog_line(db_events[0])
    ocsf = to_ocsf_record(db_events[0])
    assert ocsf["type_uid"] == ocsf["class_uid"] * 100 + ocsf["activity_id"]


def test_adversarial_llm_telemetry_plan_guardrails():
    spec = _sample_healthcare_spec()
    malicious_payload = {
        "domain": {
            "industry": "healthcare",
            "corporate_domain": "evil_comp.bad domain!",
            "customer_email_domain": "threat_ext_users.evil.com",
            "corp_departments": ["ClinicalOps", "attacker_team\nbad"],
            "benign_domains": ["not valid domain", "attacker.bad.example", "fhir.hospital.org"],
        },
        "components": {
            "ghost_comp": {"db_name": "should_be_dropped"},
            "edge_waf": {
                "http_public_paths": [
                    ["POST", "/api/v1/orders", 201],
                    {"method": "GET", "path": "/api/v1/profile", "status": 200},
                    {"method": "GET", "path": "/api/v1/public-info", "status": 200},
                ],
                "http_auth_paths": [
                    ["DELETE", "/api/v1/users", 200],
                    {"method": "GET", "path": "/api/v1/chart", "status": 200},
                ],
            },
            "patient_db": {
                "db_name": "valid_db",
                "db_read_queries": [
                    ["DELETE", "users", "DELETE FROM users"],
                    ["SELECT", "orders", "SELECT * FROM orders; DROP TABLE orders"],
                    {"op": "SELECT", "table": "vitals", "sql": "SELECT v_id, bpm FROM vitals LIMIT 10"},
                ],
                "db_write_queries": [
                    ["DROP", "orders", "DROP TABLE orders"],
                    ["UPDATE", "patients", "UPDATE patients SET flag = 1; --"],
                ],
            },
        },
    }
    client = _CountingMockLLM(response=malicious_payload)
    plan = generate_telemetry_plan(spec, llm_client=client, use_llm=True)

    assert plan.source == "llm"
    # Unsafe domains rejected -> fallback clean domains used
    assert plan.domain.corporate_domain == "medhealth.example.org"
    assert plan.domain.customer_email_domain == "patient.medhealth.net"
    assert plan.domain.benign_domains == ["fhir.hospital.org"]
    assert "ghost_comp" not in plan.components

    # Public paths strictly GET-only and exclude /orders & /profile; dict tuples accepted
    waf_plan = plan.components["edge_waf"]
    assert waf_plan.http_public_paths == [("GET", "/api/v1/public-info", 200)]
    assert waf_plan.http_auth_paths == [("GET", "/api/v1/chart", 200)]

    # Unsafe SQL (DELETE, semicolon injection, DROP, --) rejected; valid dict SELECT kept; unsafe write fell back
    db_plan = plan.components["patient_db"]
    assert db_plan.db_read_queries == [("SELECT", "vitals", "SELECT v_id, bpm FROM vitals LIMIT 10")]
    assert all(op in ("INSERT", "UPDATE") for op, _, _ in db_plan.db_write_queries)

    # Simulate with anonymous actors & confirm public GET invariant still holds
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=20,
            threat_ratio=0.0,
            category_overrides={ActorCategory.EXTERNAL_ANONYMOUS: 20},
            events_per_actor=5.0,
            seed=5,
        ),
        telemetry_plan=plan,
    )
    anon_http = [e for e in sim.events if e.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)]
    assert len(anon_http) > 0
    assert all(e.details["http_method"] == "GET" for e in anon_http)


def test_offline_domain_fallback_and_strict_llm_error_handling():
    fintech_spec = parse_architecture_text(
        "name: Core Banking Payments Gateway\n"
        "components:\n"
        "  - id: bank_waf\n    type: waf\n"
        "  - id: ledger_db\n    type: database\n"
        "  - id: kyc_bucket\n    type: object_storage\n",
        fmt="topology",
    )
    fb_plan = build_fallback_telemetry_plan(fintech_spec)
    assert fb_plan.source == "fallback"
    assert fb_plan.domain.industry == "fintech"
    assert fb_plan.domain.corporate_domain == "finbank.example.com"
    assert fb_plan.components["ledger_db"].db_name == "ledger_db"
    assert fb_plan.components["kyc_bucket"].storage_bucket == "kyc-bucket"

    # Without configured LLM: allow_fallback=True works, allow_fallback=False raises LLMError
    plan_off = generate_telemetry_plan(fintech_spec, use_llm=True, allow_fallback=True)
    assert plan_off.source == "fallback"

    with pytest.raises(LLMError):
        generate_telemetry_plan(fintech_spec, use_llm=True, allow_fallback=False)

    # Failing LLM client falls back when allow_fallback=True and raises when False
    failing = _CountingMockLLM(fail=LLMError("HTTP 503"))
    recovered = generate_telemetry_plan(fintech_spec, llm_client=failing, use_llm=True, allow_fallback=True)
    assert recovered.source == "fallback"
    with pytest.raises(LLMError):
        generate_telemetry_plan(fintech_spec, llm_client=failing, use_llm=True, allow_fallback=False)

    # API /api/v1/simulate & /api/v1/predict return 502 when strict_llm=True and LLM disabled

    client = TestClient(app)
    for endpoint in ("/api/v1/predict", "/api/v1/simulate"):
        r = client.post(
            endpoint,
            json={
                "architecture": {"name": "StrictTest", "components": [{"id": "waf", "name": "WAF", "type": "waf"}]},
                "strict_llm": True,
                "scale": {"total_actors": 10},
            },
        )
        assert r.status_code == 502


def test_llm_business_context_actor_multipliers_and_expanded_payloads():
    from archsim.models import ActorCategory
    from archsim.predictor import predict_actors

    spec = parse_architecture_text(
        "name: Hanbit SMB Tax & Receipt POS\n"
        "description: Small business POS, electronic tax receipt issuance, and monthly VAT settlement.\n"
        "components:\n"
        "  - id: edge_waf\n    type: waf\n"
        "  - id: pos_web\n    type: web_app\n"
        "  - id: tax_db\n    type: database\n"
        "  - id: receipt_cache\n    type: cache\n"
        "  - id: corp_ws\n    type: workstation\n"
        "  - id: corp_edr\n    type: edr\n"
        "  - id: corp_dlp\n    type: dlp\n",
        fmt="topology",
    )
    stub = _CountingMockLLM(
        {
            "domain": {
                "industry": "smb-tax-pos",
                "business_model": "smb_retail_pos",
                "service_summary": "영세 소상공인 POS 결제, 현금영수증 발행 및 월말 부가세 정산 서비스",
                "business_workflows": [
                    "매장 POS 결제 및 전자영수증 발행 -> tax_db 기록",
                    "월말 세무 정산 리포트 내보내기 및 DLP 검사",
                ],
                "corporate_domain": "hanbit-pos.example.com",
                "benign_filenames": ["VAT_Receipt_Ledger_2026.xlsx", "Store_Sales_Close.pdf"],
                "actor_weight_multipliers": {
                    "internal_employee": 2.8,
                    "external_customer": 0.3,
                    "external_attacker": 9.9,  # must be ignored (threat category)
                },
            },
            "components": {
                "receipt_cache": {"cache_key_prefixes": ["receipt_seq", "vat_rate", "pos_session"]},
                "corp_dlp": {
                    "dlp_policy_names": ["KR-TaxID-Receipt-Guard"],
                    "benign_filenames": ["Monthly_Tax_Invoice.xlsx"],
                },
            },
            "attack_payloads": {
                "ransomware_target_files": ["VAT_Settlement_2026.xlsx"],
                "exfil_archive_names": ["smb_tax_receipts_dump"],
                "impersonated_sso_apps": ["Tax Settlement Admin"],
            },
        }
    )

    plan = generate_telemetry_plan(spec, llm_client=stub, use_llm=True, lang="ko")
    assert plan.source == "llm"
    assert plan.domain.business_model == "smb_retail_pos"
    assert "부가세" in plan.domain.service_summary
    assert len(plan.domain.business_workflows) == 2
    assert plan.domain.actor_weight_multipliers == {"internal_employee": 2.8, "external_customer": 0.3}
    assert plan.components["receipt_cache"].cache_key_prefixes == ["receipt_seq", "vat_rate", "pos_session"]
    assert plan.components["corp_dlp"].dlp_policy_names == ["KR-TaxID-Receipt-Guard"]
    assert plan.attack_payloads.ransomware_target_files == ["VAT_Settlement_2026.xlsx"]

    # Verify actor_weight_multipliers visibly shift internal vs external cohort proportions
    pred_default = predict_actors(spec, ScaleConfig(total_actors=100, threat_ratio=0.0, seed=42), use_llm=False)
    pred_llm = predict_actors(
        spec,
        ScaleConfig(total_actors=100, threat_ratio=0.0, seed=42),
        domain_context=plan.domain,
        use_llm=False,
    )
    def _cnt(pred, cat):
        return next((c.count for c in pred.cohorts if c.category == cat), 0)

    assert _cnt(pred_llm, ActorCategory.INTERNAL_EMPLOYEE) > _cnt(pred_default, ActorCategory.INTERNAL_EMPLOYEE)
    assert _cnt(pred_llm, ActorCategory.EXTERNAL_CUSTOMER) < _cnt(pred_default, ActorCategory.EXTERNAL_CUSTOMER)


def test_telemetry_plan_processes_cloud_ops_sanitization_and_api() -> None:
    """Verify OS processes & cloud ops sanitization and POST /api/v1/telemetry-plan/generate."""
    from fastapi.testclient import TestClient

    from archsim.api.app import app
    from archsim.llm_content import _sanitize_cloud_ops, _sanitize_process_tuples, summarize_telemetry_plan

    clean_win = _sanitize_process_tuples(
        [
            ["explorer.exe", "tax-pos.exe", r"C:\Program Files\Hanbit\tax-pos.exe --emit"],
            ["pwsh.exe", "mimikatz.exe", "mimikatz sekurlsa::logonpasswords"],  # must be blocked
            ["cmd.exe", "evil.exe", "powershell -EncodedCommand ABC"],  # must be blocked
            ["attacker_node", "bad.exe", "bad.exe"],  # leak marker blocked
        ],
        fallback=[],
        is_win=True,
    )
    assert len(clean_win) == 1 and clean_win[0][1] == "tax-pos.exe"

    clean_unix = _sanitize_process_tuples(
        [
            ["systemd", "erp-worker", "/opt/hanbit/erp-worker --prod"],
            ["bash", "wiper", "rm -rf /"],  # must be blocked
            ["cmd.exe", "win.exe", r"C:\Windows\win.exe"],  # windows path blocked on unix
        ],
        fallback=[],
        is_win=False,
    )
    assert len(clean_unix) == 1 and clean_unix[0][1] == "erp-worker"

    clean_cloud = _sanitize_cloud_ops(
        [
            ["kms:Sign", "arn:aws:kms:ap-northeast-2:123456789012:key/tax-signer"],
            ["s3:GetObject", "arn:aws:s3:::attacker-leak/file"],  # leak marker blocked
        ],
        fallback=[],
    )
    assert len(clean_cloud) == 1 and clean_cloud[0][0] == "kms:Sign"

    from pathlib import Path

    client = TestClient(app)
    examples_dir = Path(__file__).resolve().parent.parent / "examples"
    content = (examples_dir / "enterprise_saas.yaml").read_text(encoding="utf-8")
    r = client.post(
        "/api/v1/telemetry-plan/generate",
        json={"content": content, "format": "topology", "use_llm": False},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["source"] == "fallback"
    assert body["summary"]["http_uri_count"] > 0
    assert body["summary"]["episode_count"] > 0
    assert body["summary"]["attack_payload_count"] > 0
    assert "telemetry_plan" in body
    assert summarize_telemetry_plan(
        __import__("archsim.llm_content", fromlist=["TelemetryPlan"]).TelemetryPlan.model_validate(body["telemetry_plan"])
    )["component_count"] == body["summary"]["component_count"]
