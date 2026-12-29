# ArchSim V2 Core Roadmap (전체 14개 과제 — 전원 완료)

> **기준 시점**: `v1.2.0` (정예 9개 과제 + Wazuh 4.9.2 Virtual Agent Fleet 심층 모듈 + 네이티브 OS/IDS 포맷 + 방어 미션/다국어 AAR·히스토리 + Live Topology 오버레이 + Shift-Left CI/CD Security Gate 완료)  
> **최종 비전**: 물리 서버 10~20대를 직접 띄우지 않고도, **ArchSim이 가상 인프라 전체를 실시간으로 연기해 로그를 흘려보내고, 사용자가 Wazuh 등 실제 보안 솔루션에서 탐지·분석·대응(방어 실습)을 수행할 수 있게 하는 것**.  
> **역할 경계**: **ArchSim = 가상 인프라 기반 실시간/배치 보안 로그 생성기 + 외부 대응 조치 반영** / **외부 SIEM·SOC(Wazuh·Splunk·Elastic) = 탐지·분석·대응 실행**.

외부 SIEM/SOC의 영역(탐지 룰 작성, 사후 격리·대응, SIEM 알림 역조회 등)과 인위적 노이즈(로깅 누락·시계 오차)는 제외하고, **로그 생성 품질과 실시간 연속 생성(Live Streaming)의 핵심 9개 과제**를 모두 구현했습니다.

---

## A. 텔레메트리가 "진짜 현실 로그"가 되기 위한 핵심 (4/4 완료)

### 1. 구간 관통 동시 연쇄 로그 (Cross-Hop Correlation) — ✅ 완료
- `WAF → ALB → Web App → DB` 등 다단 경로 관통 시 동일 시간창 내 `trace_id` / `x-request-id` / `X-Forwarded-For`로 상관 로그를 동시 기록 (`src/archsim/simulator/`).

### 2. 실전 벤더 네이티브 원형 확장 (Wazuh · Windows/Sysmon · Nginx · Firewall) — ✅ 완료
- `wazuh` (`alerts.json`/`archives.json`), `windows_event` (Security `4624/4625/4688/4720/4728` & Sysmon `1/3/11/22`), `nginx` Combined, `firewall` (Palo Alto PAN-OS CSV), `wazuh_raw` 와이어 포맷 구현 (`src/archsim/exporters/siem_native.py`).

### 3. 시간대 곡선(Diurnal) + 오탐 유발 정상 행위 & 회색지대 (Gray-Area) — ✅ 완료
- 업무시간 피크/야간 저조/정각 배치 스파이크 곡선 및 취약점 스캐너, 새벽 백업, Shadow IT, 정상 해외 출장, Low-and-Slow 내부자 회색지대 트래픽 반영 (`src/archsim/simulator/gray_area.py`).

### 4. 세션 지문(`session_id`/`JA3`) & 사건 인과 파급 (World State) — ✅ 완료
- 세션 단위 `session_id`/`tls_ja3` 일관 부여 및 랜섬웨어 암호화 직후 HTTP `500/503` 연쇄 장애, 계정 잠금 직후 로그인 실패, CI/CD 배포 직후 Pod 재시작 등 상태 전이 인과 반영 (`src/archsim/simulator/`).

---

## B. 인프라·공격 정합성의 핵심 (3/3 완료)

### 5. 그래프 탐색 기반 동적 공격 경로 + 보안그룹/NetworkPolicy 포트 반영 — ✅ 완료
- 토폴로지 `edges` 그래프와 Terraform SG · K8s `NetworkPolicy`의 `allowed_ports`를 BFS로 탐색해 인프라 고유의 침투 경로를 동적 조립 (`src/archsim/simulator/threats/graph_path.py`).

### 6. 자산 취약점·설정 오류(Misconfiguration) 인과 & 자산 중요도 (Crown Jewels) — ✅ 완료
- `imds_v1`, `mfa_enforced: false`, CVE 등 자산별 취약 설정과 공격 성공을 인과 연결하고 `tier0_crown_jewel` 침해 Impact를 구분 표현.

### 7. 액터 간 연쇄 침해(Pivot) + 적응형 공격자 + 다중 커스텀 시나리오 동시 실행 — ✅ 완료
- 다중 YAML 커스텀 시나리오(`yaml.safe_load_all`, `custom_scenarios_yaml_list`), 방어 차단 시 우회·재시도하는 적응형 공격자(`apply_adaptive_evasion`), 2단계 피벗(`CrossActorPivotTracker`, `iter_cross_actor_pivot_events`) 구현.

---

## C. 실사용 핵심 UX (2/2 완료)

### 8. AI 부분 수정(Refine) + 호환성 안내 + 내보내기 전 포맷 미리보기 — ✅ 완료
- `src/archsim/api/refine_routes.py`: `POST /api/v1/topology/refine`, `POST /api/v1/scenarios/refine`, `POST /api/v1/scenarios/compatibility` (노출/도달성 기반 Auto-Adapt), `POST /api/v1/export/preview` (1~5건 실제 포맷 샘플 미리보기) 및 웹 대시보드 UI 연동.

### 9. 실시간 연속 로그 생성 엔진 & Wazuh Active Response 연동 훅 — ✅ 완료
- `src/archsim/simulator/live_engine.py`, `src/archsim/api/live_routes.py`, `archsim live` CLI, 대시보드 **Live SIEM Lab** (`js/live_lab.js`): 현재 시각(`now`) 기준 실시간 스트리밍, 공격 실시간 주입(`inject`), 정답지(Ground-Truth) 내보내기, Active Response 조치 반영(`block_ip`, `isolate_host`, `lock_user`) 구현.

---

## D. 보너스 확장 (완료)

### 10. Wazuh 4.x Native Virtual Agent Fleet (`1515/1514`) & 커스텀 룰팩 — ✅ 완료
- `src/archsim/wazuh_agent.py`: 별도 에이전트 컨테이너 없이 `1515/tcp` TLS 등록 + `1514/tcp|udp` AES-256-CBC 암호화 스트리밍으로 Wazuh `Endpoints` 탭에 `Active` 에이전트 직접 등록.
- `POST /api/v1/live/wazuh/test` 연결 진단, 네이티브 `#!-execd` Active Response 자동 차단, `labs/wazuh/archsim-active-response.sh`, `labs/wazuh/archsim_rules.xml` (`100500`–`100517`), `docs/WAZUH_LAB_GUIDE.md` 제공.

### 11. Shift-Left CI/CD Security Gate (`archsim audit`) — ✅ 완료
- `src/archsim/audit.py`, `archsim audit` CLI, `POST /api/v1/audit`, `labs/cicd/archsim-security-gate.yml`: 아키텍처 불변식·노출·CVE·설정 오류·SG 포트·BFS 공격 경로를 분석해 GitHub PR **Markdown** 및 **SARIF v2.1.0** 리포트 생성 및 `--fail-on` CI 게이트 종료 코드(`0`/`2`) 지원.

---

## E. 심층 고도화 확장 (완료)

### 12. Wazuh Agent 심층 모듈 완전 모방 (`syscollector` · `syscheck/FIM` · `SCA`) — ✅ 완료
- `src/archsim/wazuh_modules.py` 구현 및 `src/archsim/wazuh_agent.py` · `live_engine.py` · `live_routes.py` · `cli.py` · Dashboard UI 연동 완료 (기본 ON, `--no-agent-modules` / UI 체크박스 토글 지원):
  - **`syscollector`** (`d:syscollector:` DBSync 7종 테이블): `osinfo`, `hwinfo`, `network_iface`, `network_address`, `ports`(토폴로지 edge `allowed_ports` 반영), `packages`(자산 `vulnerabilities` CVE→취약 패키지 매핑 포함), `processes` 동기화.
  - **`syscheck` (FIM)** (`8:syscheck:`): 연결 시 `scan_start`/`scan_end` 및 `edr_file`·랜섬웨어·웹쉘·시스템 파일 변조 이벤트에 대한 실시간 `added`/`modified`/`deleted` FIM 이벤트(MD5/SHA1/SHA256 해시·`old_attributes`·`changed_attributes`) 전송.
  - **`SCA` (Security Configuration Assessment)** (`p:sca:`): OS별 CIS 벤치마크 정책(`cis_ubuntu22-04`, `cis_win11_enterprise`, `cis_apple_macOS_14`) 기반으로 자산 설정 오류(`imds_v1`, `mfa_enforced: false`, `ssh_password_auth`, `privileged`, `unencrypted`, `edr_enabled`, 취약점 유무)를 반영한 `check` 및 `summary` 점수 보고.
- 아울러 `labs/wazuh/archsim_rules.xml` (`100500`) 및 `src/archsim/rules_gen.py`의 `<location>`을 `/var/log/collector/` 수집기 전달 경로까지 매칭하도록 수정.

### 13. 네이티브 OS 이벤트 포맷 & 가상 네트워크 IDS (`Suricata EVE` / `Zeek JSON`) — ✅ 완료
- `src/archsim/exporters/ids_native.py` 추가 및 `src/archsim/exporters/__init__.py` · `wazuh_agent.py` · `live_routes.py` · `cli.py` · Dashboard UI 연동 완료 (기본 ON, `--no-native-formats` / `--no-ids-sensor` 및 UI 체크박스 토글 지원):
  - **Windows `EventChannel`** (`f:EventChannel:` XML-in-JSON 와이어 포맷): Wazuh 공식 빌트인 룰(`60000`–`62099`, `92000`+) 네이티브 매칭 지원.
  - **Linux `auditd` · `sudo` · `pam_unix`**: `/var/log/audit/audit.log` (`80792`), `/var/log/auth.log` (`5402`/`5403`, `5503`) 공식 룰 매칭.
  - **가상 IDS 센서**: `Suricata EVE JSON` (`/var/log/suricata/eve.json`, `86601`–`86604`) 및 `Zeek JSON` (`/var/log/zeek/current.json`, `66001`–`66004`) 동시 방출 및 내보내기 포맷(`suricata`, `zeek`) 추가.

### 14. 방어 미션 랩 팩 & 자동 사후 분석 리포트(AAR) — ✅ 완료
- `src/archsim/missions.py` 구현 및 `live_engine.py` · `live_routes.py` · `cli.py` (`archsim missions`, `--mission`, `--aar-out`) · Dashboard Live SIEM Lab UI 연동 완료:
  - 실전형 **5개 방어 미션 팩** (`aws_imds_ssrf_breach`, `hospital_ransomware_outbreak`, `fintech_insider_exfil`, `cicd_supply_chain_takeover`, `full_spectrum_apt_defense`)과 다국어(`en`/`ko`/`ja`) 티켓 브리핑, Tier-0 Crown Jewel 자산, 블라인드 다단계 자동 실행 제공.
  - **자동 AAR 채점 엔진**: 등급(`S`–`F`), 0–100점 가중 점수, MTTR 대비 목표 시간, 격리 성공률, 초기 단계 차단율, Crown Jewel 보호 여부, IoC 적중/누락, 오탐 조치 페널티, 타임라인 및 Markdown 내보내기(`GET /api/v1/live/aar`).
