from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.api.routes.refine import _compute_topology_diff, _serialize_architecture_yaml
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    NetworkZone,
)
from archsim.parsers import parse_architecture_text


def _load_enterprise() -> ArchitectureSpec:
    return parse_architecture_text(
        Path("examples/enterprise_saas.yaml").read_text(encoding="utf-8"),
        fmt="topology",
        use_llm=False,
    )


def test_round1_refine_preserves_edge_type_and_description() -> None:
    spec = ArchitectureSpec(
        name="TrustPreserve",
        components=[
            InfraComponent(id="eks", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="iam", name="IAM", type=AssetType.IAM, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="restricted"),
        ],
        edges=[
            InfraEdge(
                source="eks",
                target="iam",
                protocol="irsa/oidc",
                edge_type="identity_trust",
                allowed_ports=[443],
                description="IRSA federation",
            )
        ],
    )
    yml = _serialize_architecture_yaml(spec)
    assert "edge_type: identity_trust" in yml
    assert "description: IRSA federation" in yml

    changed = spec.model_copy(deep=True)
    changed.edges[0].edge_type = "network"
    diff = _compute_topology_diff(spec, changed)
    assert diff["added_edges"]
    assert diff["removed_edges"]


def test_round1_scenario_refine_and_autoadapt_run_movement_and_coverage() -> None:
    spec = _load_enterprise()
    sc_yaml = (
        "scenarios:\n"
        "  - id: refine_parity_sc\n"
        "    name: Refine Parity\n"
        "    actor_category: external_attacker\n"
        "    steps:\n"
        "      - target_component: edge_waf\n"
        "        log_source: waf\n"
        "        mitre_tactic: Initial Access\n"
        "        mitre_technique: T1190\n"
        "        event_type: sqli_hit\n"
        "        action: block\n"
        "        outcome: blocked\n"
        "        severity: high\n"
        "        delay_seconds: 0\n"
        "      - target_component: nonexistent_node\n"
        "        source_component: deleted_src\n"
        "        log_source: storage_access\n"
        "        mitre_tactic: Exfiltration\n"
        "        mitre_technique: T1530\n"
        "        event_type: s3_exfil\n"
        "        action: GetObject\n"
        "        outcome: alert\n"
        "        severity: critical\n"
        "        delay_seconds: 30\n"
    )
    client = TestClient(app)
    r_ref = client.post(
        "/api/v1/scenarios/refine",
        json={
            "yaml_content": sc_yaml,
            "instruction": "Make it stealthy",
            "architecture": spec.model_dump(mode="json"),
            "use_llm": False,
        },
    )
    assert r_ref.status_code == 200
    d_ref = r_ref.json()
    assert "verification" in d_ref
    assert "detection_coverage" in d_ref
    assert d_ref["scenarios"][0]["steps"][0]["movement_vector"]

    r_compat = client.post(
        "/api/v1/scenarios/compatibility",
        json={
            "yaml_content": sc_yaml,
            "architecture": spec.model_dump(mode="json"),
        },
    )
    assert r_compat.status_code == 200
    d_compat = r_compat.json()
    assert d_compat["auto_remapped_yaml"]
    assert "deleted_src" not in d_compat["auto_remapped_yaml"]


def test_round2_exact_target_pinning_and_lateral_src_ip_chaining() -> None:
    import random
    from datetime import datetime, timezone

    from archsim.models import (
        ActorCategory,
        ActorNature,
        BehaviorProfile,
        LogSourceType,
        MockActor,
        Severity,
    )
    from archsim.parsers.base import enrich_architecture
    from archsim.simulator.dsl import CustomAttackScenario, CustomScenarioStep
    from archsim.simulator.threats import generate_threat_chain

    spec = enrich_architecture(
        ArchitectureSpec(
            name="MultiDBTarget",
            components=[
                InfraComponent(id="eks", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
                InfraComponent(id="primary_db", name="Primary DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="read_replica_db", name="Replica DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
            ],
            edges=[
                InfraEdge(source="eks", target="primary_db", protocol="tcp/5432", allowed_ports=[5432]),
                InfraEdge(source="eks", target="read_replica_db", protocol="tcp/5432", allowed_ports=[5432]),
            ],
        )
    )
    sc = CustomAttackScenario(
        id="exact_replica_sc",
        name="Exact Replica Dump",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                source_component="external",
                target_component="eks",
                movement_type="initial_access",
                movement_vector="HTTPS/443 RCE",
                log_source=LogSourceType.K8S_AUDIT,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="pod_rce",
                action="exec",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=0,
            ),
            CustomScenarioStep(
                source_component="eks",
                target_component="read_replica_db",
                movement_type="objective_impact",
                movement_vector="TCP/5432 pg_dump",
                log_source=LogSourceType.DB_AUDIT,
                mitre_tactic="Exfiltration",
                mitre_technique="T1005",
                event_type="replica_dump",
                action="select",
                outcome="alert",
                severity=Severity.CRITICAL,
                delay_seconds=30,
            ),
        ],
    )
    actor = MockActor(
        actor_id="act-r2",
        username="anon",
        category=ActorCategory.EXTERNAL_ATTACKER,
        nature=ActorNature.THREAT,
        display_name="Ext",
        role="ext",
        behavior=BehaviorProfile(),
        source_ip="198.51.100.99",
        geo_country="XX",
        assigned_scenario="exact_replica_sc",
    )
    evs = generate_threat_chain(
        random.Random(7),
        spec,
        actor,
        datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc),
        custom_scenarios={"exact_replica_sc": sc},
    )
    assert len(evs) == 2
    assert evs[0].dst_component == "eks"
    assert evs[0].src_ip == "198.51.100.99"
    assert evs[1].dst_component == "read_replica_db"
    assert evs[1].src_ip == evs[0].dst_ip
    assert evs[1].labels["scenario_name"] == "Exact Replica Dump"
    assert evs[1].labels["movement_vector"] == "TCP/5432 pg_dump"


def test_round3_iam_to_data_trust_blueprint_and_aliases() -> None:
    from archsim.parsers.natural_language import TOPOLOGY_BLUEPRINTS
    from archsim.parsers.topology import _coerce_asset_type
    from archsim.security.verifier import repair_topology_deterministic

    assert _coerce_asset_type("entra_id") == AssetType.IDP_SSO
    assert _coerce_asset_type("wazuh") == AssetType.SIEM
    assert _coerce_asset_type("kms") == AssetType.SECRETS_MANAGER
    assert _coerce_asset_type("cloudfront") == AssetType.CDN

    onprem_comps = {c[0] for c in TOPOLOGY_BLUEPRINTS["onprem_ad_dmz"]["components"]}
    assert "corp_email" in onprem_comps

    spec = ArchitectureSpec(
        name="IAMDataPlane",
        components=[
            InfraComponent(id="eks", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="iam", name="IAM", type=AssetType.IAM, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="restricted"),
            InfraComponent(id="s3", name="S3", type=AssetType.OBJECT_STORAGE, zone=NetworkZone.DATA, exposure="restricted"),
            InfraComponent(id="vault", name="Vault", type=AssetType.SECRETS_MANAGER, zone=NetworkZone.DATA, exposure="restricted"),
        ],
        edges=[],
    )
    repaired, _ = repair_topology_deterministic(spec)
    assert any(e.source == "iam" and e.target == "s3" and e.edge_type == "identity_trust" for e in repaired.edges)
    assert any(e.source == "iam" and e.target == "vault" and e.edge_type == "identity_trust" for e in repaired.edges)

    ent = _load_enterprise()
    assert any(e.source == "aws_iam" and e.target == "prod_s3" and e.edge_type == "identity_trust" for e in ent.edges)


def test_round4_rubric_warning_penalty_and_title_guard() -> None:
    from archsim.models import ActorCategory, LogSourceType, Severity
    from archsim.security.scoring import score_scenario_candidate
    from archsim.security.verifier import VerificationIssue, VerificationReport
    from archsim.simulator.dsl import (
        CustomAttackScenario,
        CustomScenarioStep,
        _sanitize_llm_scenario_payload,
        build_fallback_custom_scenario,
    )

    spec = _load_enterprise()
    sc = CustomAttackScenario(
        id="warn_penalty_sc",
        name="Warn Penalty",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                source_component="external",
                target_component="edge_waf",
                movement_type="initial_access",
                movement_vector="HTTPS/443",
                log_source=LogSourceType.WAF,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="waf_hit",
                action="block",
                outcome="blocked",
                severity=Severity.HIGH,
                delay_seconds=0,
                details={"client_ip": "{client_ip}", "uri_path": "/api", "session_id": "{session_id}"},
            )
        ],
    )
    clean_rep = VerificationReport(passed=True, checks_total=6, checks_passed=6)
    warn_rep = VerificationReport(
        passed=True,
        checks_total=6,
        checks_passed=6,
        warnings=[
            VerificationIssue(code="S-INV-TELEM", severity="warning", target="s#1", message="telem"),
            VerificationIssue(code="S-INV-PORT", severity="warning", target="s#1", message="port"),
        ],
    )
    clean_score = score_scenario_candidate(sc, spec, clean_rep)
    warn_score = score_scenario_candidate(sc, spec, warn_rep)
    assert warn_score.rubric_score < clean_score.rubric_score

    fb = build_fallback_custom_scenario("Web check", spec)
    raw = {
        "id": "fake_ransomware_ad",
        "name": "Active Directory Ransomware Attack",
        "actor_category": "external_attacker",
        "steps": [st.model_dump(mode="json") for st in sc.steps],
    }
    sanitized = _sanitize_llm_scenario_payload(
        raw,
        fb,
        allowed_log_sources=set(spec.detected_log_sources),
        valid_component_ids={c.id for c in spec.components},
    )
    assert "ransomware" not in sanitized.name.lower()
    assert "active directory" not in sanitized.name.lower()


def test_round5_custom_scenario_guaranteed_slot_and_session_id() -> None:
    from archsim.models import ActorCategory, LogSourceType, ScaleConfig, Severity
    from archsim.predictor.rules import predict_cohorts
    from archsim.simulator import simulate_telemetry
    from archsim.simulator.dsl import CustomAttackScenario, CustomScenarioStep

    spec = _load_enterprise()
    custom_sc = CustomAttackScenario(
        id="round5_priority_sc",
        name="Round 5 Priority AI Scenario",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                source_component="external",
                target_component="edge_waf",
                movement_type="initial_access",
                movement_vector="HTTPS/443 exploit",
                log_source=LogSourceType.WAF,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="priority_waf_hit",
                action="alert",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=0,
            ),
            CustomScenarioStep(
                source_component="edge_waf",
                target_component="public_alb",
                movement_type="horizontal_lateral",
                movement_vector="HTTPS/443 forward",
                log_source=LogSourceType.HTTP_ACCESS,
                mitre_tactic="Execution",
                mitre_technique="T1059",
                event_type="priority_alb_exec",
                action="post",
                outcome="alert",
                severity=Severity.CRITICAL,
                delay_seconds=20,
            ),
        ],
    )
    scale = ScaleConfig(preset="tiny", total_actors=25, threat_ratio=0.04, seed=42)
    cohorts = predict_cohorts(spec, scale, custom_scenarios={custom_sc.id: custom_sc})
    threat_cohorts = [c for c in cohorts if c.is_threat]
    assert any(custom_sc.id in c.assigned_scenarios for c in threat_cohorts)

    sim = simulate_telemetry(spec, scale, custom_scenarios={custom_sc.id: custom_sc})
    custom_evs = [e for e in sim.events if e.labels.get("is_custom_scenario")]
    assert custom_evs
    assert all(e.details.get("session_id") for e in custom_evs)
    assert all(e.labels.get("scenario_name") == "Round 5 Priority AI Scenario" for e in custom_evs)
