# ARCHSIM 프로젝트 개요 및 사용 가이드 (`v1.3.0`)

> **한 줄 요약**: 물리 서버나 VM 수십 대 없이도, **임의의 인프라 구성(YAML · Terraform · Kubernetes · Docker Compose · 자연어)** 에서 실제 Wazuh 4.9.2 가상 에이전트와 표준 텔레메트리를 실시간 생성해 **SOC 1차 방어 실습 · Detection Engineering(룰 튜닝/검증) · 토폴로지 기반 공격 경로 훈련**을 수행하는 플랫폼입니다.

> **현실적 범위와 한계**: ArchSim은 실제 OS 커널/메모리 덤프를 띄우는 풀-스택 DFIR 랩을 대체하지 않습니다. 대신 **저비용 SIEM 탐지 룰 검증·오탐 튜닝·대결형 트리아지 훈련**에 특화되어 있으며, `archsim benchmark`로 ArchSim 자체 룰(`100500–100518`) 없이 **외부 표준 룰(Wazuh 내장 + SigmaHQ)** 호환성을 정량 측정합니다.

---

## 실측 외부 룰셋 벤치마크 (`archsim benchmark`)

`examples/enterprise_saas.yaml` (`scale=small`, `seed=42`, `strip_labels=True`) 기준, ArchSim 자체 룰과 내부 `labels`/`severity`/`outcome` 필드를 전혀 참조하지 않고 **익스포트된 와이어 로그만**으로 외부 표준 룰 12종(Wazuh 내장 + SigmaHQ 동등)을 파이썬 오프라인 에뮬레이션으로 평가한 결과:

- **생성량 / 처리량**: `6,468건` (`악성 135`, `정상 6,333`) · **`27,278.9 EPS`** (`237.1 ms`)
- **외부 표준 룰 커버리지**: **`12 / 12` (`100.0%`)** (Wazuh 내장 8종 + SigmaHQ 4종)
- **악성 탐지율 / 정상 오탐률(FPR)**: **`37.0%`** (`50/135`) / **`5.42%`** (`343/6,333`)
- 재현 명령: `.venv/bin/archsim benchmark examples/enterprise_saas.yaml --scale small --format markdown`

---

## 1. 프로젝트 목적과 역할 경계

### 왜 만들었는가?
- **방어 실습의 비용 한계 해결**: Wazuh, Splunk, OpenSearch 같은 보안 솔루션에서 실질적인 탐지·분석·대응(SOC/Blue-Team) 실습을 하려면 수십 대의 서버·PC·네트워크 장비와 정상/악성 트래픽이 필요합니다.
- **인프라 맞춤형 현실적 로그 생성**: 단순 확률 기반 더미 로그가 아니라, 실제 토폴로지·서비스 맥락·보안 장비 배치·취약점(`CVE`, `imds_v1`, `mfa_disabled` 등)에 맞는 **인과관계 있는 텔레메트리**를 생성합니다.
- **LLM 중심 유연성 + 오프라인 폴백**: OpenAI 호환 LLM(Gemini, OpenAI, DeepSeek, Ollama 등)을 통해 도메인별 로그 계획(`TelemetryPlan`), 토폴로지/시나리오 생성·수정, CTI 분석, Judge 평가를 수행하되, API 키가 없어도 **결정론적 규칙 엔진**으로 100% 동작합니다.

### 역할 경계
| 주체 | 담당 역할 |
| :--- | :--- |
| **ArchSim** | 가상 인프라 해석·검증, 위협 모델링, 공격/정상 시나리오 및 로그 생성(배치·실시간), 가상 Wazuh 에이전트 플릿 운영, 외부 차단 조치(`Active Response`) 반영 |
| **외부 SIEM / SOC** (Wazuh · Splunk · OpenSearch 등) | 로그 수집·인덱싱, 탐지 룰 매칭, 경보 분석, 트리아지, 격리/차단 명령 실행 |

---

## 2. 핵심 기능 한눈에 보기

### 2-1. 인프라 토폴로지 파싱 & 생성
- **5종 입력 파서**: YAML/JSON 토폴로지, Terraform (HCL / `.tf.json` / Plan·State JSON), Kubernetes 매니페스트, Docker Compose, 한국어/영어 자연어
- **9종 검증 블루프린트** (`T-INV-1..7` 및 `unmediated_crossings_count == 0` 통과):

| 블루프린트 ID | 설명 | 핵심 신뢰 경계 및 구성 |
| :--- | :--- | :--- |
| `aws_eks_saas` | AWS EKS Cloud SaaS | WAF → ALB → EKS → RDS/S3 + Okta/IAM/CI-CD |
| `onprem_ad_dmz` | On-Prem AD + DMZ 3-Tier | Firewall → WAF → Web → Internal API GW → WAS → DB + AD |
| `fintech_segmented` | Fintech Segmented Ledger | WAF → API GW → EKS → Ledger DB/Vault/DLP + Okta/IAM |
| `cloud_data_platform` | Cloud Data & Analytics | Edge → Ingestion/EKS → Data Warehouse/S3 + IAM/SIEM |
| `healthcare_emr_hybrid` | Healthcare EMR Hybrid | WAF → EMR API GW → EMR App → DB + AD/VPN/Email/EDR |
| `ecommerce_high_traffic` | E-Commerce High-Traffic | CDN → WAF → ALB → EKS → Redis/RDS/S3 + ECR/GitHub Actions |
| `ai_rag_platform` | AI / RAG LLM Platform | WAF → LLM API GW → RAG/vLLM EKS → Vector DB/Model S3/Cache |
| `zero_trust_corp_hybrid` | Zero-Trust Corporate & Cloud Hybrid | Okta/Email/EDR → ZTNA VPN/WAF/API GW → Web/Services → DB/Vault/DLP + IAM |
| `cicd_devsecops_factory` | DevSecOps CI/CD & Supply Chain Factory | GitHub Enterprise → Actions → ECR/Vault → EKS ← WAF/ALB + RDS/S3/IAM |

- **보안 태세(`security_posture`) 및 메타데이터 자동 동기화**:
  - `hardened`: 모든 취약점 제거, `encryption_at_rest=True`, `mfa_enforced=True`, `imds_v2_required=True`, Bastion `ssh_password_auth=False`
  - `realistic`: 현실적인 소수(1~3개) 오설정만 배치
  - `vulnerable_lab`: 실습용 연쇄 취약점(최대 6개, 노드당 2개) 배치 및 대응 메타데이터(`imds_v2_required=False`, `mfa_enforced=False`, `ssh_password_auth=True`, `encryption_at_rest=False`) 자동 동기화
- **형식 검증 및 자동 복구 (`verifier.py`)**:
  - 중복 엣지 병합(`allowed_ports` 통합), 비공개 존(`private_app`/`corporate`/`management`)의 잘못된 `public` 노출 자동 정규화, 금지 엣지 제거, 부정 표현(`"WAF와 VPN 없이"`) 반영
- **AI 부분 수정 (`Refine`)**: 자연어 지시(예: `"Redis 캐시 추가하고 DB 포트를 5432로 제한"`)로 기존 토폴로지를 최소 변경 + Diff/Undo 지원

### 2-2. 위협 모델링 & CTI 분석
- **형식 위협 모델링 (`threat_model.py`)**: DFD 신뢰 경계(Trust Boundary), STRIDE(`6/6`), NIST SP 800-207 Zero-Trust 점수, Blast Radius, Schneier AND/OR **Attack-Defense Tree** (`optimal_cut_set` 및 What-If 차단 시뮬레이션)
- **표준 프레임워크 & 내보내기**: MITRE D3FEND 대응책 매핑, Diamond Model, 7단계 Kill Chain, **STIX 2.1 Attack Flow v2** JSON
- **CTI 권고문 분석기 (`POST /api/v1/cti/analyze`)**: CVE, MITRE TTP, 벤더/제품명을 추출해 현재 토폴로지 자산과 매핑하고 시나리오 프롬프트를 자동 생성

### 2-3. 공격 시나리오 생성 & 평가
- **20종 내장 MITRE ATT&CK 시나리오** + **커스텀 YAML DSL** + **자연어 컴파일**
- **8종 사전 검증 APT 위협 그룹 프로파일** (9개 블루프린트 × 8개 그룹 × `kill_chain`/`atomic` = **144개 조합 검증 통과**):

| 위협 그룹 ID | 에뮬레이션 공격 흐름 | 기본 액터 유형 |
| :--- | :--- | :--- |
| `scattered_spider` | SSO MFA 피로 → 클라우드 IAM → S3 대량 유출 | `external_attacker` |
| `teamtnt` | Web/K8s RCE → IRSA 토큰 탈취 → CloudTrail 중단 | `compromised_service` |
| `lockbit` | VPN/피싱 → EDR PowerShell → AD/DB 랜섬웨어 | `compromised_endpoint` |
| `lazarus` | 개발자 피싱 → CI/CD 변조 → 레지스트리 오염 → K8s 배포 | `compromised_service` |
| `volt_typhoon` | VPN/FW 익스플로잇 → LotL 자격 탈취 → AD/Bastion 피벗 → 은밀 스테이징 | `external_attacker` |
| `midnight_blizzard` | SSO 패스워드 스프레이 → OAuth 토큰 악용 → IAM/메일 수집·유출 | `external_attacker` |
| `fin7` | 스피어피싱 → PowerShell 드로퍼 → 코어 티어 피벗 → DB 유출 | `compromised_endpoint` |
| `lapsus` | 내부자/협력사 SSO → Git/CI/CD → Secrets Vault → 대량 유출 | `insider_threat` |

- **Best-of-N 품질 평가 & 자동 정제**: `balanced`/`deep` 모드로 다중 후보를 생성하고 `30% 결정론적 Rubric + 70% Purple-Team LLM Judge` 점수로 최상위 시나리오 선정 및 Critique 기반 1회 자동 수정
- **Fact-Chaining & 취약점 연동**: `requires_facts`/`produces_facts` 인과 연결, `burst_count` 브루트포스/스프레이 버스트, 자산 취약점(`CVE-*`, `imds_v1`, `public_bucket`, `ssh_password_auth`, `mfa_disabled`) 자동 반영 및 `details.exploited_vuln` 태깅, `stealth`/`noisy` 속도·노이즈 제어

### 2-4. 텔레메트리 시뮬레이션 · 15종 포맷 · 탐지 룰 생성
- **현실성 엔진**: **29종 자산 유형**, **13종 액터 코호트**(부서별 `/24` VLAN 워크스테이션 포함), 다단계 베이스라인 에피소드, 오탐 유발 회색지대 정상 노이즈, `trace_id`/`X-Forwarded-For` 구간 관통 상관 로그, 시간대별(Diurnal) 곡선, 적응형 공격자 우회, `--strip-labels` 정답지 격리
- **15종 내보내기 포맷**: `json`, `ndjson`, `ocsf`(v1.1), `syslog`(RFC 5424), `cef`, `cloudtrail`, `okta`, `crowdstrike`, `wazuh`, `windows_event`, `nginx`, `firewall`(PAN-OS), `suricata`(EVE JSON), `zeek`, `native`
- **탐지 룰 자동 생성 (`archsim rules`)**: 토폴로지·시나리오 맞춤형 **Wazuh Custom Rules XML** (수집기 경로 `/var/log/collector/` 및 `burst_count >= 3` 연관 규칙 포함) 및 **Sigma YAML** + 단계별 탐지 커버리지 진단

### 2-5. 실시간 SIEM 실습 (`Live SIEM Lab` & Wazuh 4.9.2)
- **가상 에이전트 플릿 (`1515/tcp` 등록 · `1514/tcp` AES-256-CBC)**: 별도 컨테이너/VM 없이 OS 서버와 개별 PC를 Wazuh `Endpoints` 탭에 **`Active` 에이전트**로 등록하고, WAF/ALB/S3/Okta/IAM 등 에이전트리스·관리형 PaaS 자산은 **`archsim-log-collector`** 1대로 분리 전달 (`siem` `#000` 제외)
- **심층 에이전트 모듈 (기본 ON)**: `Syscollector` DBSync 7종 테이블(OS/하드웨어/네트워크/포트/OS별 패키지+CVE/프로세스), `SCA`(CIS 벤치마크 점수 및 자산 오설정 반영), `FIM`(`8:syscheck:` 실시간 변조 이벤트), `vuln_scan.json` CVE 베이스라인(룰 `100518`)
- **Blind Purple-Team Drill & AAR**: 시간차 공격 주입, 정답지 격리, 종료 후 점수화 AAR(After Action Report) 및 이력 저장
- **양방향 대결형 Active Response & SLA 페널티**: Wazuh Manager의 네이티브 `#!-execd` 명령 및 Webhook으로 `block_ip`, `isolate_host`, `lock_user`를 실시간 반영합니다. 정상 웹/앱 호스트를 잘못 격리하면 실제 HTTP **`503` 장애**와 **`sla_availability_pct` 하락(AAR 최대 `-15점` 감점)**이 발생하며, `adaptive_evasion=True` 시 `block_ip`는 IP 로테이션, `lock_user`는 클라우드/IAM/K8s/데이터 단계의 **탈취 토큰 지속성(`svc-token-*`)**으로 우회를 시도합니다.
- **AWS CloudTrail 호환 와이어**: AWS 클라우드/IAM/S3 JSON 전송 시 `"integration": "aws"` + `"aws"` CloudTrail 객체를 함께 포함해 Wazuh 기본 AWS 룰(`80200+`)과 ArchSim 룰이 동시 매칭됩니다.
- **디스크·에이전트 관리**: `DISABLE_VULN_DETECTION=1` 기본 보호(약 55GB CVE 피드 스파이크 방지), 대시보드/CLI에서 안전한 로그 삭제 및 `#001` 에이전트 초기화 지원

### 2-6. Shift-Left CI/CD 보안 게이트 (`archsim audit`)
- IaC/토폴로지 불변식, 노출, CVE, 오설정, SG 포트, BFS 공격 경로를 점검해 GitHub PR **Markdown** 코멘트 및 **SARIF v2.1.0** 리포트 생성 (`--fail-on high` 시 종료 코드 `2` 반환)

---

## 3. 단계별 사용 방법

### 3-1. 설치 및 실행

#### 로컬 Python 환경 (`.venv`)
```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 웹 대시보드(SOC Studio) + REST API 실행 (http://127.0.0.1:8000/)
.venv/bin/archsim serve --port 8000 --open
```
> **Windows PowerShell**에서는 `.venv/bin/archsim` 대신 `.\.venv\Scripts\archsim.exe`를 사용합니다.

#### Docker Compose
```bash
docker compose up --build -d
```

### 3-2. 웹 대시보드(`SOC Studio`) 권장 사용 흐름
1. **Topology & Scope**
   - 예제 불러오기, 파일 업로드(`.yaml`/`.tf`/`.json`), 또는 **AI 토폴로지 생성**(9종 블루프린트, 규모, 보안 태세, 클라우드, 솔루션 지정)
   - 필요 시 자연어 **Refine**으로 세부 수정하고, 그래프 뷰에서 존(Zone)/부서/VLAN/취약점 확인
2. **Scenario Studio & Simulation**
   - **8종 APT 위협 그룹**, **CTI 권고문 분석**, **Attack Tree 분기 선택**, 또는 자연어 프롬프트로 Best-of-N 시나리오 생성 (`kill_chain` / `atomic`)
   - **Run Scenario** 실행 → 코호트 예측, 이벤트/MITRE 매트릭스, 15종 포맷 미리보기 및 내보내기
3. **Live SIEM Lab (Wazuh 4.9.2 실습)**
   - 먼저 Wazuh 스택 기동:
     ```bash
     bash labs/wazuh/start-wazuh-lab.sh examples/enterprise_saas.yaml
     ```
   - `Wazuh Virtual Agent Fleet` 선택 → `Test 1515/1514 Connection` → `Start Live Stream`
   - 실시간 공격 주입(`Inject`), **Blind Drill**, 호스트 격리/IP 차단, **Wazuh Reset (#001) & Log Storage Cleanup** 활용
   - *(상세 절차와 WSL2/Windows 포트 가이드는 [WAZUH_LAB_GUIDE.md](WAZUH_LAB_GUIDE.md) 참고)*
4. **Audit & Detection Rules**
   - **Security Audit** 탭에서 취약점/공격 경로 확인 및 PR 게이트 리포트 출력
   - 생성된 **Wazuh XML / Sigma YAML** 룰을 다운로드해 `parent_rule_id=100500`으로 기존 `archsim_rules.xml`과 공존 설치

### 3-3. 자주 쓰는 CLI 명령어

| 명령어 | 용도 | 예시 |
| :--- | :--- | :--- |
| `parse` | 인프라 입력 파싱 및 정규화 | `.venv/bin/archsim parse examples/aws_infra.tf --no-llm` |
| `predict` | 13종 액터 코호트 및 규모 예측 | `.venv/bin/archsim predict examples/enterprise_saas.yaml --scale medium` |
| `generate` | 배치 로그 데이터셋 생성 | `.venv/bin/archsim generate examples/enterprise_saas.yaml --format ocsf --out ./out --no-llm` |
| `replay` | Syslog / Splunk HEC / OpenSearch 전송 | `.venv/bin/archsim replay examples/enterprise_saas.yaml --sink syslog-udp --target 127.0.0.1:514` |
| `live` | 실시간 스트리밍 및 Wazuh 가상 에이전트 | `.venv/bin/archsim live examples/enterprise_saas.yaml --sink wazuh-agent --target 127.0.0.1:1514` |
| `audit` | Shift-Left CI/CD 보안 감사 | `.venv/bin/archsim audit examples/aws_infra.tf --format markdown --fail-on high --no-llm` |
| `benchmark` | 외부 표준 룰 에뮬레이션 또는 실제 **Sigma YAML** (`--sigma-rules`) 벤치마크 | `.venv/bin/archsim benchmark examples/enterprise_saas.yaml --scale small --format markdown` |
| `verify-wazuh` | Wazuh Indexer 실제 알람(또는 오프라인 픽스처) 회수·탐지율/지연시간 채점 & 전후 Diff | `.venv/bin/archsim verify-wazuh --injections-file answer_key.json --alerts-file alerts.jsonl` |
| `wazuh-logtest` | 실제 Wazuh Manager `:55000 PUT /logtest`로 디코더·룰 매칭 검증 | `.venv/bin/archsim wazuh-logtest --host 127.0.0.1 --source examples/enterprise_saas.yaml` |
| `wazuh-deploy-rule` | XML 문법 검증 후 Wazuh Manager `:55000`에 커스텀 룰 배포·재시작 | `.venv/bin/archsim wazuh-deploy-rule z_archsim_lab_rules.xml --host 127.0.0.1` |
| `rules` | Wazuh XML / Sigma YAML 탐지 룰 생성 | `.venv/bin/archsim rules examples/enterprise_saas.yaml --format both --parent-rule-id 100500 --out ./rules_out --no-llm` |
| `catalog` | 규모 프리셋 및 내장 시나리오 조회 | `.venv/bin/archsim catalog` |
| `serve` | 웹 대시보드 & REST API 서버 실행 | `.venv/bin/archsim serve --host 127.0.0.1 --port 8000` |

### 3-4. LLM 연동 및 보안 설정

```bash
# OpenAI 호환 엔드포인트 (Gemini, OpenAI, DeepSeek, Ollama 등)
export ARCHSIM_LLM_API_KEY="your-api-key"
export ARCHSIM_LLM_BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai"
export ARCHSIM_LLM_MODEL="gemini-2.5-flash"

# 또는 표준 환경 변수 사용
export OPENAI_API_KEY="sk-..."
export GEMINI_API_KEY="AIza..."

# 오프라인 규칙 모드 강제
export ARCHSIM_LLM_DISABLED=1

# 외부 네트워크 바인딩 시 선택적 API 인증 및 레이트 리밋
export ARCHSIM_API_TOKEN="strong-random-token"
export ARCHSIM_RATE_LIMIT_RPM="120"
```

*(대시보드 우측 하단 설정 버튼에서도 런타임 LLM 공급자·모델·API 키를 안전하게 저장/전환할 수 있습니다. 저장 경로: `~/.archsim/llm_config.json`, 권한 `0600`.)*

---

## 4. 관련 문서

- [README.md](../README.md) — 영문 프로젝트 메인 소개, 아키텍처, API 전체 표
- [ARCHITECTURE.md](ARCHITECTURE.md) — `src/archsim/` 패키지 구조 및 유지보수 가이드
- [WAZUH_LAB_GUIDE.md](WAZUH_LAB_GUIDE.md) — Wazuh 4.9.2 실습 환경 구축, 심층 모듈, 룰 공존, Active Response 가이드
- [RELEASE_NOTES.md](RELEASE_NOTES.md) — 버전별 변경 이력 (`v1.3.0`)
