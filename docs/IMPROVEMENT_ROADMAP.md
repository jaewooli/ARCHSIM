# ArchSim v1.0.1 Improvement Roadmap

원래 목적(**임의의 인프라 구성에서 실제 SIEM/SOC에 바로 투입 가능한 현실적 보안 텔레메트리 생성**)의 완성도를 끌어올리기 위한 5단계 실행 계획입니다.

진행 순서: **#5 → #1 → #2 → #3 → #4**

---

## [DONE] 1단계 (항목 #5): 대형 파일 구조적 모듈화
- **목표**: 유지보수와 확장이 쉽도록 모놀리식 대형 파일을 역할별 모듈로 분리 (기능/테스트 100% 유지)
- **작업 범위**:
  - [x] `src/archsim/api/static/app.js` (`5,010줄 → 2,011줄`) → `js/i18n.js`, `js/tour.js`, `js/events.js`, `js/mitre.js`, `js/topology.js`, `js/simulation.js`, `js/llm_modal.js` 분리 완료
  - [x] `src/archsim/api/static/styles.css` (`3,031줄 → 655줄`) → `css/topology.css`, `css/modals.css`, `css/views.css` 분리 완료
  - [x] `src/archsim/simulator/threats.py` (`1,585줄`) → `src/archsim/simulator/threats/` 패키지(`common.py`, `external_chains.py`, `internal_chains.py`, `__init__.py`)로 분리 완료
  - [x] `tests/test_dashboard.py` 및 `ruff` / `node --check` / `pytest` 통과 확인

## [DONE] 2단계 (항목 #1): 규모(`tiny` → `enterprise`)에 따른 실제 인스턴스 풀 IP/호스트명 로그 분산
- **목표**: `fleet` 수량이 UI/그래프 표시에 그치지 않고, 실제 생성되는 이벤트의 `dst_ip`, `hostname`/`dst_instance`가 규모별 인스턴스 풀(`web-app-01..20`, `10.10.x.y` 등)에 현실적으로 분산되도록 개선
- **완료 내역**:
  - [x] `src/archsim/simulator/context.py`에 단일 진실 공급원 `compute_component_fleet_counts` + 충돌 없는 결정론적 `InstanceEndpoint` IP/FQDN 풀 구현
  - [x] `baseline.py`, `threats/common.py`, `simulator/__init__.py`, `api/simulation_helpers.py` 전체 연동 (`dst_ip`, `dst_instance`, `dst_fqdn`, `fleet_size` 자동 반영)
  - [x] `test_scaled_simulation_distributes_events_across_instance_pool` 포함 20/20 테스트 통과

## [DONE] 3단계 (항목 #2): Best-of-N 시뮬레이션의 진정한 다중 공격 가설 경쟁
- **목표**: `seed`만 `+1` 바꾸는 대신, 후보마다 서로 다른 공격 시나리오 조합·진입점·공격 스타일(스텔스 vs 공격적)을 경쟁시켜 3단계 평가(`Hard Gate → 정규화 Rubric → 선택적 LLM-as-a-Judge`)로 진짜 최적 시뮬레이션 선별
- **완료 내역**:
  - [x] `src/archsim/api/simulation_helpers.py`에 `build_candidate_strategies()` 추가 (`종합 위협 믹스`, `외부·클라우드 침투`, `단말·계정·내부확산`, `은밀 자격탈취·유출`, `고충격 침해·랜섬웨어` 5종 전략 프로파일)
  - [x] `/api/v1/simulate` 및 `js/simulation.js` 스코어보드에 후보별 전략명·점수·선정 결과 표시

## [DONE] 4단계 (항목 #3): LLM 모드 시 실제 로그 페이로드 다양화 & 체감 품질 강화
- **목표**: LLM이 연결된 경우 도메인/아키텍처에 특화된 실제 공격 명령어·HTTP URI·SQL 쿼리·프로세스 인자 풀을 생성해 규칙 모드 대비 로그 현실성 체감 격차 확보
- **완료 내역**:
  - [x] `src/archsim/llm_content.py`에 `AttackPayloadPool`(`sqli_uris`, `ssrf_uris`, `phish_subjects`, `phish_attachments`, `exfil_sql_queries`, `c2_domains`) + 업종별(`saas`/`fintech`/`healthcare`/`ecommerce`) 폴백 프리셋 + LLM 출력 새니타이저 추가
  - [x] `threats/external_chains.py`(`web_exploit_and_bruteforce`, `cloud_imds_ssrf`), `threats/internal_chains.py`(`phishing_edr_c2`, `insider_data_exfiltration`), `api/app.py`(`telemetry_plan_source`) 연동 완료
  - [x] `test_attack_payload_presets_vary_by_industry`, `test_llm_attack_payloads_propagate_into_threat_events` 포함 137/137 테스트 통과

## [DONE] 5단계 (항목 #4): 웹 대시보드 SIEM 실시간 전송(Replay Sink) 연동
- **목표**: `sinks.py`의 Syslog(UDP/TCP) / Splunk HEC / OpenSearch 실시간 전송을 REST API(`POST /api/v1/replay`) 및 웹 대시보드 UI에서 바로 실행·상태 확인 가능하도록 연결
- **완료 내역**:
  - [x] `src/archsim/api/replay_routes.py`에 `POST /api/v1/replay` 엔드포인트 구현 (`SyslogSink`, `SplunkHECSink`, `OpenSearchSink`, `replay_events` 연동, 422/502 오류 처리 및 시크릿 비노출)
  - [x] `index.html`, `js/replay_modal.js`, `js/i18n.js`, `app.js`에 상단 `SIEM 전송` 버튼 + 3탭(Syslog / Splunk HEC / OpenSearch) 전송 모달 및 실시간 전송 결과 리포트(성공·실패·배치·용량·소요시간) 표시 구현
  - [x] UDP 루프백 실시간 수신 및 입력 검증 테스트(`test_api_replay_syslog_udp_and_validation`) 포함 전체 테스트 통과
