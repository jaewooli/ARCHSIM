from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from archsim.models import ScalePreset

MissionDifficulty = Literal["beginner", "intermediate", "advanced"]


class MissionStage(BaseModel):
    scenario_id: str
    delay_seconds: float = Field(default=0.0, ge=0.0)
    time_scale: float = Field(default=2.0, gt=0.0)


class MissionPack(BaseModel):
    mission_id: str
    difficulty: MissionDifficulty
    industry: str
    scale_preset: ScalePreset = ScalePreset.TINY
    target_mttr_seconds: float = Field(default=180.0, gt=0.0)
    title: dict[str, str]
    briefing: dict[str, str]
    ticket_symptoms: dict[str, list[str]]
    objectives: dict[str, list[str]]
    recommended_defenses: list[str] = Field(default_factory=list)
    stages: list[MissionStage]
    topology_yaml: str


_AWS_IMDS_YAML = """name: CloudSaaS AWS Production
environments: [production]
components:
  - id: edge_waf
    type: waf
    vendor: aws_waf
    zone: dmz
    exposure: public
    criticality: tier2_standard
  - id: public_alb
    type: load_balancer
    vendor: aws_alb
    zone: dmz
    exposure: public
    criticality: tier2_standard
  - id: web_portal
    type: web_app
    vendor: nginx
    zone: private_app
    exposure: internal
    criticality: tier1_critical
    vulnerabilities: [CVE-2023-46805]
    metadata:
      imds_v1: true
  - id: eks_prod
    type: kubernetes
    vendor: aws_eks
    zone: private_app
    exposure: internal
    criticality: tier1_critical
  - id: prod_iam
    type: iam
    vendor: aws_iam
    zone: cloud_control_plane
    exposure: internal
    criticality: tier0_crown_jewel
  - id: prod_secrets
    type: secrets_manager
    vendor: aws_secrets_manager
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: customer_s3
    type: object_storage
    vendor: aws_s3
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: secops_siem
    type: siem
    vendor: wazuh
    zone: management
    exposure: internal
    criticality: tier1_critical
edges:
  - source: edge_waf
    target: public_alb
    protocol: https
    allowed_ports: [443]
  - source: public_alb
    target: web_portal
    protocol: http
    allowed_ports: [80, 443]
  - source: web_portal
    target: eks_prod
    protocol: https
    allowed_ports: [443, 6443]
  - source: eks_prod
    target: prod_secrets
    protocol: https
    allowed_ports: [443]
  - source: eks_prod
    target: customer_s3
    protocol: https
    allowed_ports: [443]
  - source: eks_prod
    target: prod_iam
    protocol: https
    allowed_ports: [443]
"""

_HOSPITAL_RANSOMWARE_YAML = """name: Regional Hospital Clinical Network
environments: [production]
components:
  - id: mail_gw
    type: email_gateway
    vendor: proofpoint
    zone: dmz
    exposure: public
    criticality: tier2_standard
  - id: corp_fw
    type: firewall
    vendor: palo_alto
    zone: dmz
    exposure: public
    criticality: tier1_critical
  - id: corp_edr
    type: edr
    vendor: crowdstrike
    zone: corporate
    exposure: internal
    criticality: tier1_critical
  - id: staff_wkstn
    type: workstation
    vendor: windows
    zone: corporate
    exposure: internal
    criticality: tier2_standard
    metadata:
      os_type: windows
      edr_enabled: true
  - id: hospital_ad
    type: active_directory
    vendor: microsoft_ad
    zone: corporate
    exposure: internal
    criticality: tier0_crown_jewel
    metadata:
      os_type: windows
  - id: ehr_app
    type: web_app
    vendor: nginx
    zone: private_app
    exposure: internal
    criticality: tier1_critical
  - id: ehr_db
    type: database
    vendor: postgresql
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: backup_store
    type: object_storage
    vendor: aws_s3
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: soc_siem
    type: siem
    vendor: wazuh
    zone: management
    exposure: internal
    criticality: tier1_critical
edges:
  - source: mail_gw
    target: staff_wkstn
    protocol: smtp
    allowed_ports: [25, 587]
  - source: staff_wkstn
    target: corp_edr
    protocol: https
    allowed_ports: [443]
  - source: staff_wkstn
    target: hospital_ad
    protocol: ldap
    allowed_ports: [389, 636]
  - source: staff_wkstn
    target: ehr_app
    protocol: https
    allowed_ports: [443]
  - source: ehr_app
    target: ehr_db
    protocol: tcp
    allowed_ports: [5432]
  - source: ehr_db
    target: backup_store
    protocol: https
    allowed_ports: [443]
"""

_FINTECH_INSIDER_YAML = """name: FinTech Core Banking Platform
environments: [production]
components:
  - id: corp_okta
    type: idp_sso
    vendor: okta
    zone: cloud_control_plane
    exposure: public
    criticality: tier1_critical
    metadata:
      mfa_enforced: false
  - id: corp_iam
    type: iam
    vendor: aws_iam
    zone: cloud_control_plane
    exposure: internal
    criticality: tier1_critical
  - id: corp_edr
    type: edr
    vendor: crowdstrike
    zone: corporate
    exposure: internal
    criticality: tier1_critical
  - id: corp_dlp
    type: dlp
    vendor: zscaler
    zone: corporate
    exposure: internal
    criticality: tier1_critical
  - id: analyst_wkstn
    type: workstation
    vendor: windows
    zone: corporate
    exposure: internal
    criticality: tier2_standard
    metadata:
      os_type: windows
  - id: ledger_db
    type: database
    vendor: postgresql
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: settlement_s3
    type: object_storage
    vendor: aws_s3
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: corp_dns
    type: firewall
    vendor: palo_alto
    zone: dmz
    exposure: public
    criticality: tier1_critical
  - id: soc_siem
    type: siem
    vendor: wazuh
    zone: management
    exposure: internal
    criticality: tier1_critical
edges:
  - source: analyst_wkstn
    target: corp_okta
    protocol: https
    allowed_ports: [443]
  - source: corp_okta
    target: corp_iam
    protocol: https
    allowed_ports: [443]
  - source: analyst_wkstn
    target: ledger_db
    protocol: tcp
    allowed_ports: [5432]
  - source: analyst_wkstn
    target: settlement_s3
    protocol: https
    allowed_ports: [443]
  - source: analyst_wkstn
    target: corp_dlp
    protocol: https
    allowed_ports: [443]
  - source: analyst_wkstn
    target: corp_dns
    protocol: udp
    allowed_ports: [53]
"""

_CICD_SUPPLY_CHAIN_YAML = """name: DevOps CI/CD & Kubernetes Cluster
environments: [production]
components:
  - id: edge_alb
    type: load_balancer
    vendor: aws_alb
    zone: dmz
    exposure: public
    criticality: tier2_standard
  - id: git_repo
    type: git_repo
    vendor: github
    zone: cloud_control_plane
    exposure: internal
    criticality: tier1_critical
  - id: ci_runner
    type: cicd
    vendor: jenkins
    zone: management
    exposure: internal
    criticality: tier1_critical
    vulnerabilities: [CVE-2024-23897]
  - id: img_registry
    type: container_registry
    vendor: aws_ecr
    zone: management
    exposure: internal
    criticality: tier1_critical
  - id: k8s_prod
    type: kubernetes
    vendor: aws_eks
    zone: private_app
    exposure: internal
    criticality: tier0_crown_jewel
    metadata:
      privileged: true
  - id: prod_secrets
    type: secrets_manager
    vendor: hashicorp_vault
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: soc_siem
    type: siem
    vendor: wazuh
    zone: management
    exposure: internal
    criticality: tier1_critical
edges:
  - source: edge_alb
    target: k8s_prod
    protocol: https
    allowed_ports: [443]
  - source: git_repo
    target: ci_runner
    protocol: https
    allowed_ports: [443]
  - source: ci_runner
    target: img_registry
    protocol: https
    allowed_ports: [443]
  - source: img_registry
    target: k8s_prod
    protocol: https
    allowed_ports: [443]
  - source: k8s_prod
    target: prod_secrets
    protocol: https
    allowed_ports: [8200, 443]
"""

_FULL_APT_YAML = """name: Enterprise Multi-Vector SOC Range
environments: [production]
components:
  - id: edge_waf
    type: waf
    vendor: cloudflare
    zone: dmz
    exposure: public
    criticality: tier2_standard
  - id: edge_fw
    type: firewall
    vendor: palo_alto
    zone: dmz
    exposure: public
    criticality: tier1_critical
  - id: web_api
    type: web_app
    vendor: nginx
    zone: private_app
    exposure: internal
    criticality: tier1_critical
  - id: corp_okta
    type: idp_sso
    vendor: okta
    zone: cloud_control_plane
    exposure: public
    criticality: tier1_critical
    metadata:
      mfa_enforced: false
  - id: corp_iam
    type: iam
    vendor: aws_iam
    zone: cloud_control_plane
    exposure: internal
    criticality: tier0_crown_jewel
  - id: corp_wkstn
    type: workstation
    vendor: windows
    zone: corporate
    exposure: internal
    criticality: tier2_standard
    metadata:
      os_type: windows
  - id: core_db
    type: database
    vendor: postgresql
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: data_lake
    type: object_storage
    vendor: aws_s3
    zone: data
    exposure: internal
    criticality: tier0_crown_jewel
  - id: soc_siem
    type: siem
    vendor: wazuh
    zone: management
    exposure: internal
    criticality: tier1_critical
edges:
  - source: edge_waf
    target: web_api
    protocol: https
    allowed_ports: [443]
  - source: edge_fw
    target: web_api
    protocol: https
    allowed_ports: [443]
  - source: web_api
    target: core_db
    protocol: tcp
    allowed_ports: [5432]
  - source: corp_wkstn
    target: corp_okta
    protocol: https
    allowed_ports: [443]
  - source: corp_okta
    target: corp_iam
    protocol: https
    allowed_ports: [443]
  - source: corp_wkstn
    target: core_db
    protocol: tcp
    allowed_ports: [5432]
  - source: corp_wkstn
    target: data_lake
    protocol: https
    allowed_ports: [443]
"""

MISSIONS: dict[str, MissionPack] = {
    "aws_imds_ssrf_breach": MissionPack(
        mission_id="aws_imds_ssrf_breach",
        difficulty="beginner",
        industry="Cloud SaaS",
        scale_preset=ScalePreset.TINY,
        target_mttr_seconds=180.0,
        title={
            "en": "AWS IMDS SSRF & Secret Breach",
            "ko": "AWS IMDS SSRF 및 시크릿 탈취 대응",
            "ja": "AWS IMDS SSRF・シークレット侵害対応",
        },
        briefing={
            "en": "SOC Ticket #INC-2041: Unusual outbound metadata requests and IAM token reads detected from the production web tier.",
            "ko": "SOC 티켓 #INC-2041: 운영 웹 계층에서 비정상 메타데이터 접근과 IAM 토큰 조회 징후가 보고되었습니다.",
            "ja": "SOCチケット #INC-2041: 本番Web層から不審なメタデータアクセスとIAMトークン参照が報告されています。",
        },
        ticket_symptoms={
            "en": ["Repeated HTTP errors hitting web_portal", "Suspicious IAM/Secrets enumeration on eks_prod"],
            "ko": ["web_portal로 유입되는 반복 HTTP 이상 요청", "eks_prod에서 의심스러운 IAM/Secrets 조회"],
            "ja": ["web_portalへの反復的なHTTP異常リクエスト", "eks_prodでの不審なIAM/Secrets列挙"],
        },
        objectives={
            "en": ["Identify and block the external attacker IP", "Isolate compromised web/workload host before S3 exfiltration", "Protect Tier-0 assets (prod_iam, prod_secrets, customer_s3)"],
            "ko": ["외부 공격자 IP 식별 및 차단(block_ip)", "S3 유출 전 침해 호스트 격리(isolate_host)", "Tier-0 핵심 자산(prod_iam, prod_secrets, customer_s3) 보호"],
            "ja": ["外部攻撃者IPを特定してブロック", "S3流出前に侵害ホストを隔離", "Tier-0資産を保護"],
        },
        recommended_defenses=["block_ip", "isolate_host"],
        stages=[
            MissionStage(scenario_id="cloud_imds_ssrf", delay_seconds=2.0, time_scale=2.0),
            MissionStage(scenario_id="compromised_workload_k8s_secrets", delay_seconds=28.0, time_scale=2.0),
        ],
        topology_yaml=_AWS_IMDS_YAML,
    ),
    "hospital_ransomware_outbreak": MissionPack(
        mission_id="hospital_ransomware_outbreak",
        difficulty="intermediate",
        industry="Healthcare",
        scale_preset=ScalePreset.TINY,
        target_mttr_seconds=150.0,
        title={
            "en": "Hospital Ransomware Outbreak Containment",
            "ko": "병원 랜섬웨어 확산 저지 실습",
            "ja": "病院ランサムウェア拡散阻止演習",
        },
        briefing={
            "en": "SOC Ticket #INC-3088: Clinical staff reported a suspicious invoice attachment followed by slow EHR workstation responses.",
            "ko": "SOC 티켓 #INC-3088: 의료진 단말에서 의심 송장 첨부파일 실행 신고 후 EHR 단말 성능 저하가 발생했습니다.",
            "ja": "SOCチケット #INC-3088: 医療スタッフ端末で不審な請求書添付の実行報告後、応答遅延が発生しました。",
        },
        ticket_symptoms={
            "en": ["Unusual PowerShell/cmd execution spawned by Office", "Outbound beacon queries to unknown external domains"],
            "ko": ["Office에서 생성된 의심스러운 PowerShell/cmd 실행", "미확인 외부 도메인으로의 C2 비컨 질의"],
            "ja": ["Officeから起動された不審なPowerShell/cmd", "未知ドメインへのC2ビーコン通信"],
        },
        objectives={
            "en": ["Isolate the infected Windows endpoint quickly", "Block C2 IP and lock compromised staff account", "Prevent impact on hospital_ad, ehr_db, and backup_store"],
            "ko": ["감염된 Windows 단말 신속 격리(isolate_host)", "C2 IP 차단 및 탈취 계정 잠금(block_ip, lock_user)", "hospital_ad, ehr_db, backup_store 보호"],
            "ja": ["感染Windows端末を迅速隔離", "C2 IPブロックおよびアカウントロック", "EHR DBとバックアップを保護"],
        },
        recommended_defenses=["isolate_host", "block_ip", "lock_user"],
        stages=[
            MissionStage(scenario_id="phishing_edr_c2", delay_seconds=2.0, time_scale=2.0),
            MissionStage(scenario_id="ransomware_encryption_chain", delay_seconds=30.0, time_scale=2.0),
        ],
        topology_yaml=_HOSPITAL_RANSOMWARE_YAML,
    ),
    "fintech_insider_exfil": MissionPack(
        mission_id="fintech_insider_exfil",
        difficulty="intermediate",
        industry="FinTech",
        scale_preset=ScalePreset.TINY,
        target_mttr_seconds=180.0,
        title={
            "en": "FinTech Insider Data Exfiltration",
            "ko": "핀테크 내부자 대량 데이터 유출 대응",
            "ja": "FinTech内部不正データ流出対応",
        },
        briefing={
            "en": "SOC Ticket #INC-4112: Off-hours privileged authentication and abnormal ledger query spikes flagged by compliance monitoring.",
            "ko": "SOC 티켓 #INC-4112: 업무 외 시간 특권 로그인과 원장 DB 대량 조회 급증이 컴플라이언스 감시에 포착되었습니다.",
            "ja": "SOCチケット #INC-4112: 営業時間外の特権ログインと台帳DB大量クエリが検知されました。",
        },
        ticket_symptoms={
            "en": ["Off-hours SSO/IAM privilege escalation", "Bulk DB reads followed by encoded DNS lookups"],
            "ko": ["업무 외 SSO/IAM 권한 상승 시도", "대량 DB 조회 이후 인코딩된 DNS 질의 증가"],
            "ja": ["営業時間外のSSO/IAM権限昇格", "大量DB参照後の不審DNSクエリ"],
        },
        objectives={
            "en": ["Lock the abusive insider account immediately", "Isolate the exfiltrating workstation if DNS tunneling begins", "Keep false-positive blocks to zero"],
            "ko": ["오남용 내부자 계정 즉시 잠금(lock_user)", "DNS 터널링 징후 시 단말 격리(isolate_host)", "정상 사용자 오차단(FP) 0건 유지"],
            "ja": ["不正アカウントを即時ロック", "DNSトンネリング兆候時に端末隔離", "誤ブロック(FP)ゼロ維持"],
        },
        recommended_defenses=["lock_user", "isolate_host"],
        stages=[
            MissionStage(scenario_id="insider_data_exfiltration", delay_seconds=2.0, time_scale=2.0),
            MissionStage(scenario_id="dns_tunneling_exfiltration", delay_seconds=32.0, time_scale=2.0),
        ],
        topology_yaml=_FINTECH_INSIDER_YAML,
    ),
    "cicd_supply_chain_takeover": MissionPack(
        mission_id="cicd_supply_chain_takeover",
        difficulty="advanced",
        industry="DevOps / SaaS",
        scale_preset=ScalePreset.TINY,
        target_mttr_seconds=160.0,
        title={
            "en": "CI/CD Supply-Chain & Container Escape",
            "ko": "CI/CD 공급망 침해 및 컨테이너 탈출 대응",
            "ja": "CI/CDサプライチェーン侵害・コンテナ脱出対応",
        },
        briefing={
            "en": "SOC Ticket #INC-5209: Unexpected Jenkins build triggered a new privileged image rollout in production Kubernetes.",
            "ko": "SOC 티켓 #INC-5209: 비정상 Jenkins 빌드 직후 운영 Kubernetes 클러스터에 특권 컨테이너 배포가 발생했습니다.",
            "ja": "SOCチケット #INC-5209: 異常なJenkinsビルド直後に本番K8sへ特権コンテナが展開されました。",
        },
        ticket_symptoms={
            "en": ["Unapproved container push from ci_runner", "Auditd/K8s privileged exec activity on k8s_prod"],
            "ko": ["ci_runner에서의 미승인 이미지 푸시", "k8s_prod에서의 특권 실행(auditd/K8s) 급증"],
            "ja": ["ci_runnerからの未承認イメージプッシュ", "k8s_prodでの特権実行急増"],
        },
        objectives={
            "en": ["Isolate compromised runner or cluster workload", "Lock abused service identity", "Safeguard k8s_prod and prod_secrets"],
            "ko": ["침해 러너/워크로드 격리(isolate_host)", "탈취 서비스 계정 잠금(lock_user)", "k8s_prod, prod_secrets 보호"],
            "ja": ["侵害ランナー/ワークロードを隔離", "悪用サービスIDをロック", "重要シークレットを保護"],
        },
        recommended_defenses=["isolate_host", "lock_user", "block_ip"],
        stages=[
            MissionStage(scenario_id="cicd_supply_chain_compromise", delay_seconds=2.0, time_scale=2.0),
            MissionStage(scenario_id="container_escape_host_takeover", delay_seconds=30.0, time_scale=2.0),
        ],
        topology_yaml=_CICD_SUPPLY_CHAIN_YAML,
    ),
    "full_spectrum_apt_defense": MissionPack(
        mission_id="full_spectrum_apt_defense",
        difficulty="advanced",
        industry="Enterprise",
        scale_preset=ScalePreset.TINY,
        target_mttr_seconds=210.0,
        title={
            "en": "Full-Spectrum APT Multi-Vector Defense",
            "ko": "전방위 APT 다중 벡터 방어 종합 훈련",
            "ja": "全方位APTマルチベクトル防御演習",
        },
        briefing={
            "en": "SOC Ticket #INC-9001: Helpdesk escalated concurrent web WAF alerts, impossible-travel logins, and data-lake export spikes.",
            "ko": "SOC 티켓 #INC-9001: 웹 WAF 경보, 불가능한 이동 로그인, 데이터레이크 대량 반출이 동시에 발생했습니다.",
            "ja": "SOCチケット #INC-9001: WAFアラート、不可能な移動ログイン、データレイク大量持出が同時発生しています。",
        },
        ticket_symptoms={
            "en": ["Suricata web exploit alerts at DMZ perimeter", "Impossible-travel SSO authentication anomalies", "Mass database/S3 access bursts"],
            "ko": ["DMZ 경계 Suricata 웹 공격 경보", "불가능한 이동 SSO 인증 이상", "DB/S3 대량 접근 폭증"],
            "ja": ["DMZ境界Suricata攻撃アラート", "不可能な移動SSO認証異常", "DB/S3大量アクセス急増"],
        },
        objectives={
            "en": ["Contain all 3 concurrent attack waves", "Combine IP block, account lock, and host isolation accurately", "Protect corp_iam, core_db, and data_lake"],
            "ko": ["3단계 동시 공격 웨이브 모두 차단", "IP 차단·계정 잠금·호스트 격리를 정확히 조합", "corp_iam, core_db, data_lake 보호"],
            "ja": ["3段階攻撃をすべて封じ込め", "IP遮断・ロック・隔離を的確に併用", "Tier-0資産を保護"],
        },
        recommended_defenses=["block_ip", "lock_user", "isolate_host"],
        stages=[
            MissionStage(scenario_id="web_exploit_and_bruteforce", delay_seconds=2.0, time_scale=2.0),
            MissionStage(scenario_id="impossible_travel_account_takeover", delay_seconds=25.0, time_scale=2.0),
            MissionStage(scenario_id="insider_data_exfiltration", delay_seconds=50.0, time_scale=2.0),
        ],
        topology_yaml=_FULL_APT_YAML,
    ),
}


def _pick_lang(mapping: dict[str, Any], lang: str) -> Any:
    code = (lang or "en").lower()[:2]
    return mapping.get(code) or mapping.get("en") or next(iter(mapping.values()))


def get_mission(mission_id: str) -> MissionPack:
    if mission_id not in MISSIONS:
        avail = ", ".join(sorted(MISSIONS.keys()))
        raise ValueError(f"Unknown mission_id '{mission_id}'. Available: {avail}")
    return MISSIONS[mission_id]


def list_missions(lang: str = "en") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in MISSIONS.values():
        out.append(
            {
                "mission_id": m.mission_id,
                "difficulty": m.difficulty,
                "industry": m.industry,
                "scale_preset": m.scale_preset.value,
                "target_mttr_seconds": m.target_mttr_seconds,
                "stage_count": len(m.stages),
                "recommended_defenses": list(m.recommended_defenses),
                "title": _pick_lang(m.title, lang),
                "briefing": _pick_lang(m.briefing, lang),
                "ticket_symptoms": list(_pick_lang(m.ticket_symptoms, lang)),
                "objectives": list(_pick_lang(m.objectives, lang)),
            }
        )
    return out


def serialize_mission_briefing(mission: MissionPack, lang: str = "en") -> dict[str, Any]:
    return {
        "mission_id": mission.mission_id,
        "difficulty": mission.difficulty,
        "industry": mission.industry,
        "target_mttr_seconds": mission.target_mttr_seconds,
        "stage_count": len(mission.stages),
        "recommended_defenses": list(mission.recommended_defenses),
        "title": _pick_lang(mission.title, lang),
        "briefing": _pick_lang(mission.briefing, lang),
        "ticket_symptoms": list(_pick_lang(mission.ticket_symptoms, lang)),
        "objectives": list(_pick_lang(mission.objectives, lang)),
    }


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


_AAR_I18N: dict[str, dict[str, str]] = {
    "en": {
        "title_prefix": "ArchSim After-Action Report (AAR)",
        "generated": "Generated",
        "architecture": "Architecture",
        "grade_score": "Grade / Score",
        "containment_rate": "Containment Rate",
        "early_blocked": "Steps Blocked Early",
        "avg_mttr": "Average MTTR",
        "target": "target",
        "crown_jewels": "Crown Jewels Protected",
        "fp_actions": "False-Positive Actions",
        "ioc_heading": "IoC Mitigation Summary",
        "attacker_ips": "Attacker IPs",
        "compromised_users": "Compromised Users",
        "target_hosts": "Target Hosts",
        "mitigated": "mitigated",
        "isolated": "isolated",
        "feedback_heading": "Feedback",
        "timeline_heading": "Timeline",
        "str_all_contained": "All injected attack campaigns were contained.",
        "imp_uncontained": "{n} attack campaign(s) remained uncontained.",
        "str_mttr_ok": "Average MTTR ({mttr}s) met the target ({target:.0f}s).",
        "imp_mttr_slow": "Average MTTR ({mttr}s) exceeded target ({target:.0f}s).",
        "imp_no_mitigation": "No attack campaigns were mitigated; apply block_ip, isolate_host, or lock_user.",
        "imp_cj_exposed": "Tier-0 Crown Jewels exposed: {ids}.",
        "str_cj_ok": "All {n} Tier-0 Crown Jewel assets remained protected.",
        "imp_fp": "{n} mitigation action(s) targeted non-malicious entities (false positive).",
        "str_no_fp": "Zero false-positive mitigation actions recorded.",
    },
    "ko": {
        "title_prefix": "ArchSim 사후 분석 리포트 (AAR)",
        "generated": "생성 시각",
        "architecture": "아키텍처",
        "grade_score": "등급 / 점수",
        "containment_rate": "공격 차단율",
        "early_blocked": "초기 단계 차단율",
        "avg_mttr": "평균 MTTR",
        "target": "목표",
        "crown_jewels": "핵심 자산(Crown Jewel) 보호",
        "fp_actions": "오탐 조치",
        "ioc_heading": "IoC 대응 요약",
        "attacker_ips": "공격자 IP",
        "compromised_users": "침해 계정",
        "target_hosts": "대상 호스트",
        "mitigated": "차단됨",
        "isolated": "격리됨",
        "feedback_heading": "평가 피드백",
        "timeline_heading": "타임라인",
        "str_all_contained": "주입된 모든 공격 캠페인을 성공적으로 차단했습니다.",
        "imp_uncontained": "{n}개의 공격 캠페인이 차단되지 않았습니다.",
        "str_mttr_ok": "평균 MTTR({mttr}초)이 목표 시간({target:.0f}초) 이내입니다.",
        "imp_mttr_slow": "평균 MTTR({mttr}초)이 목표 시간({target:.0f}초)을 초과했습니다.",
        "imp_no_mitigation": "차단된 공격 캠페인이 없습니다. block_ip, isolate_host 또는 lock_user 조치를 적용하세요.",
        "imp_cj_exposed": "Tier-0 핵심 자산 침해 노출: {ids}.",
        "str_cj_ok": "Tier-0 핵심 자산 {n}개가 모두 보호되었습니다.",
        "imp_fp": "정상 대상에 대한 오탐 조치 {n}건이 기록되었습니다.",
        "str_no_fp": "오탐 조치 없이 정확하게 대응했습니다.",
    },
    "ja": {
        "title_prefix": "ArchSim 事後分析レポート (AAR)",
        "generated": "生成日時",
        "architecture": "アーキテクチャ",
        "grade_score": "評価 / スコア",
        "containment_rate": "封じ込め率",
        "early_blocked": "初期段階ブロック率",
        "avg_mttr": "平均 MTTR",
        "target": "目標",
        "crown_jewels": "重要資産(Crown Jewel)保護",
        "fp_actions": "誤検知対応",
        "ioc_heading": "IoC 対応サマリー",
        "attacker_ips": "攻撃元 IP",
        "compromised_users": "侵害アカウント",
        "target_hosts": "対象ホスト",
        "mitigated": "対応済",
        "isolated": "隔離済",
        "feedback_heading": "フィードバック",
        "timeline_heading": "タイムライン",
        "str_all_contained": "注入されたすべての攻撃キャンペーンを封じ込めました。",
        "imp_uncontained": "{n} 件の攻撃キャンペーンが未封じ込めです。",
        "str_mttr_ok": "平均 MTTR({mttr}秒)が目標時間({target:.0f}秒)以内でした。",
        "imp_mttr_slow": "平均 MTTR({mttr}秒)が目標時間({target:.0f}秒)を超過しました。",
        "imp_no_mitigation": "封じ込められた攻撃がありません。block_ip / isolate_host / lock_user を適用してください。",
        "imp_cj_exposed": "Tier-0 重要資産が侵害に露出: {ids}。",
        "str_cj_ok": "Tier-0 重要資産 {n} 件すべてが保護されました。",
        "imp_fp": "正常対象への誤対応が {n} 件記録されました。",
        "str_no_fp": "誤対応ゼロで正確に封じ込めました。",
    },
}


def compute_after_action_report(
    *,
    architecture_name: str,
    mission: MissionPack | None,
    started_at: str | None,
    injections: list[dict[str, Any]],
    action_history: list[dict[str, Any]],
    crown_jewel_ids: list[str],
    lang: str = "en",
) -> dict[str, Any]:
    total_inj = len(injections)
    contained_inj = sum(1 for r in injections if r.get("status") == "contained_by_soar")
    containment_pct = round((contained_inj / total_inj) * 100.0, 1) if total_inj > 0 else 0.0

    total_steps = sum(int(r.get("total_steps") or 0) for r in injections)
    blocked_steps = sum(int(r.get("blocked_steps") or 0) for r in injections)
    early_intercept_pct = round((blocked_steps / max(1, total_steps)) * 100.0, 1) if total_steps > 0 else 0.0

    all_ips = sorted({ip for r in injections for ip in r.get("attacker_ips", [])})
    all_users = sorted({u for r in injections for u in r.get("compromised_users", [])})
    all_sanitized_users = sorted({u for r in injections for u in r.get("sanitized_users", [])})
    all_targets = sorted({t for r in injections for t in r.get("target_components", [])})
    all_target_hosts = sorted({h for r in injections for h in r.get("target_hosts", [])})

    mitigated_ips = {a["target"] for a in action_history if a.get("action_type") == "block_ip"} & set(all_ips)
    mitigated_users = {a["target"] for a in action_history if a.get("action_type") == "lock_user"} & (set(all_users) | set(all_sanitized_users))
    host_candidates = set(all_targets) | set(all_target_hosts)
    mitigated_hosts = {a["target"] for a in action_history if a.get("action_type") == "isolate_host"} & host_candidates

    fp_actions: list[dict[str, Any]] = []
    ip_set, user_set, target_set = set(all_ips), set(all_users) | set(all_sanitized_users), host_candidates
    seen_actions: set[tuple[str, str]] = set()
    for act in action_history:
        at = str(act.get("action_type") or "")
        tgt = str(act.get("target") or "")
        dedup_key = (at, tgt)
        if dedup_key in seen_actions:
            continue
        seen_actions.add(dedup_key)
        matched = (
            (at == "block_ip" and tgt in ip_set)
            or (at == "lock_user" and tgt in user_set)
            or (at == "isolate_host" and (tgt in target_set or any(tgt.startswith(f"{c}-") for c in all_targets)))
            or bool(act.get("matched_injection_ids"))
        )
        if not matched:
            fp_actions.append(
                {
                    "action_type": at,
                    "target": tgt,
                    "applied_at": act.get("applied_at"),
                    "reason": act.get("reason", ""),
                }
            )

    mttr_samples: list[float] = []
    for r in injections:
        inj_dt = _parse_iso(r.get("injected_at"))
        con_dt = _parse_iso(r.get("contained_at"))
        if inj_dt is not None and con_dt is not None and con_dt >= inj_dt:
            mttr_samples.append((con_dt - inj_dt).total_seconds())
            continue
        if inj_dt is not None and r.get("status") == "contained_by_soar":
            r_ips = set(r.get("attacker_ips", []))
            r_users = set(r.get("compromised_users", [])) | set(r.get("sanitized_users", []))
            r_tgts = set(r.get("target_components", [])) | set(r.get("target_hosts", []))
            for act in action_history:
                act_dt = _parse_iso(act.get("applied_at"))
                if act_dt is None or act_dt < inj_dt:
                    continue
                if (
                    (act.get("action_type") == "block_ip" and act.get("target") in r_ips)
                    or (act.get("action_type") == "lock_user" and act.get("target") in r_users)
                    or (act.get("action_type") == "isolate_host" and act.get("target") in r_tgts)
                ):
                    mttr_samples.append((act_dt - inj_dt).total_seconds())
                    break

    mttr_seconds = round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else None
    target_mttr = mission.target_mttr_seconds if mission is not None else 180.0

    cj_set = set(crown_jewel_ids)
    cj_compromised: list[str] = []
    for r in injections:
        delivered = r.get("delivered_targets")
        if delivered is not None and len(delivered) > 0:
            touched = delivered
        elif delivered is not None and r.get("status") == "running":
            touched = []
        elif r.get("status") == "contained_by_soar":
            touched = []
        else:
            touched = r.get("target_components", [])
        for t in touched:
            if t in cj_set and t not in cj_compromised:
                cj_compromised.append(t)
    cj_compromised.sort()
    cj_protected = sorted(cj_set - set(cj_compromised))

    containment_score = (contained_inj / total_inj) * 40.0 if total_inj > 0 else 0.0
    intercept_score = (blocked_steps / max(1, total_steps)) * 20.0 if total_steps > 0 else 0.0
    if mttr_seconds is None:
        mttr_score = 0.0
    elif mttr_seconds <= target_mttr:
        mttr_score = 20.0
    else:
        mttr_score = max(0.0, 20.0 * (1.0 - min(1.0, (mttr_seconds - target_mttr) / max(60.0, target_mttr * 2.0))))
    cj_score = (len(cj_protected) / max(1, len(cj_set))) * 15.0 if cj_set else 15.0
    precision_score = max(0.0, 5.0 - 2.5 * len(fp_actions))
    score = round(min(100.0, containment_score + intercept_score + mttr_score + cj_score + precision_score), 1)

    if score >= 95:
        grade = "S"
    elif score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    timeline: list[dict[str, Any]] = []
    for r in injections:
        timeline.append(
            {
                "ts": r.get("injected_at") or "",
                "kind": "attack_injected",
                "summary": f"{r.get('scenario_id')} ({r.get('injection_id')}) status={r.get('status')}",
            }
        )
        if r.get("contained_at"):
            timeline.append(
                {
                    "ts": r["contained_at"],
                    "kind": "attack_contained",
                    "summary": f"{r.get('injection_id')} contained by {r.get('blocked_by_action')}",
                }
            )
    for act in action_history:
        timeline.append(
            {
                "ts": act.get("applied_at") or "",
                "kind": "defender_action",
                "summary": f"{act.get('action_type')} -> {act.get('target')} ({act.get('reason', '')})",
            }
        )
    timeline.sort(key=lambda item: item["ts"])

    loc = lang if lang in _AAR_I18N else "en"
    tr = _AAR_I18N[loc]

    strengths: list[str] = []
    improvements: list[str] = []
    if total_inj > 0 and contained_inj == total_inj:
        strengths.append(tr["str_all_contained"])
    elif total_inj > 0:
        improvements.append(tr["imp_uncontained"].format(n=total_inj - contained_inj))
    if mttr_seconds is not None and mttr_seconds <= target_mttr:
        strengths.append(tr["str_mttr_ok"].format(mttr=mttr_seconds, target=target_mttr))
    elif mttr_seconds is not None:
        improvements.append(tr["imp_mttr_slow"].format(mttr=mttr_seconds, target=target_mttr))
    else:
        improvements.append(tr["imp_no_mitigation"])
    if cj_compromised:
        improvements.append(tr["imp_cj_exposed"].format(ids=", ".join(cj_compromised)))
    elif cj_set:
        strengths.append(tr["str_cj_ok"].format(n=len(cj_set)))
    if fp_actions:
        improvements.append(tr["imp_fp"].format(n=len(fp_actions)))
    elif action_history:
        strengths.append(tr["str_no_fp"])

    mission_title = _pick_lang(mission.title, lang) if mission is not None else architecture_name
    generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    mttr_val = f"{mttr_seconds}s" if mttr_seconds is not None else "N/A"
    md_lines = [
        f"# {tr['title_prefix']} — {mission_title}",
        "",
        f"- **{tr['generated']}**: `{generated_at}`",
        f"- **{tr['architecture']}**: `{architecture_name}`",
        f"- **{tr['grade_score']}**: **`{grade}` ({score} / 100)**",
        f"- **{tr['containment_rate']}**: `{containment_pct}%` ({contained_inj}/{total_inj})",
        f"- **{tr['early_blocked']}**: `{early_intercept_pct}%` ({blocked_steps}/{total_steps})",
        f"- **{tr['avg_mttr']}**: `{mttr_val}` ({tr['target']} `{target_mttr:.0f}s`)",
        f"- **{tr['crown_jewels']}**: `{len(cj_protected)}/{len(cj_set)}`",
        f"- **{tr['fp_actions']}**: `{len(fp_actions)}`",
        "",
        f"## {tr['ioc_heading']}",
        f"- **{tr['attacker_ips']}**: {len(mitigated_ips)}/{len(all_ips)} {tr['mitigated']}",
        f"- **{tr['compromised_users']}**: {len(mitigated_users)}/{len(all_users)} {tr['mitigated']}",
        f"- **{tr['target_hosts']}**: {len(mitigated_hosts)}/{len(all_targets)} {tr['isolated']}",
        "",
        f"## {tr['feedback_heading']}",
    ]
    for s in strengths:
        md_lines.append(f"- ✅ {s}")
    for imp in improvements:
        md_lines.append(f"- ⚠️ {imp}")
    if timeline:
        md_lines.extend(["", f"## {tr['timeline_heading']}", ""])
        for ev in timeline[:40]:
            md_lines.append(f"- `{ev['ts']}` **[{ev['kind']}]** {ev['summary']}")

    return {
        "generated_at": generated_at,
        "started_at": started_at,
        "architecture_name": architecture_name,
        "mission_id": mission.mission_id if mission is not None else None,
        "mission_title": mission_title,
        "grade": grade,
        "score": score,
        "score_breakdown": {
            "containment": round(containment_score, 1),
            "early_interception": round(intercept_score, 1),
            "mttr": round(mttr_score, 1),
            "crown_jewel_protection": round(cj_score, 1),
            "precision": round(precision_score, 1),
        },
        "total_injections": total_inj,
        "contained_injections": contained_inj,
        "containment_rate_pct": containment_pct,
        "total_attack_steps": total_steps,
        "early_blocked_steps": blocked_steps,
        "early_interception_pct": early_intercept_pct,
        "mttr_seconds": mttr_seconds,
        "target_mttr_seconds": target_mttr,
        "crown_jewels_total": len(cj_set),
        "crown_jewels_protected": cj_protected,
        "crown_jewels_compromised": cj_compromised,
        "ioc_coverage": {
            "attacker_ips_total": all_ips,
            "attacker_ips_mitigated": sorted(mitigated_ips),
            "attacker_ips_missed": sorted(set(all_ips) - mitigated_ips),
            "users_total": all_users,
            "users_mitigated": sorted(mitigated_users),
            "users_missed": sorted(set(all_users) - mitigated_users),
            "hosts_total": all_targets,
            "hosts_isolated": sorted(mitigated_hosts),
        },
        "false_positive_actions": fp_actions,
        "timeline": timeline,
        "strengths": strengths,
        "improvements": improvements,
        "markdown": "\n".join(md_lines),
    }
