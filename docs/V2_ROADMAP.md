# ArchSim V2 Core Roadmap (정예 9개 과제)

> **기준 시점**: `v1.0.1` (LLM-First 업무 맥락 프로파일링 · 시맨틱 1차 방어 차단 · Wazuh급 기기 배경 텔레메트리 · LLM 구조화 입력 완료 이후)  
> **최종 비전**: 물리 서버 10~20대를 직접 띄우지 않고도, **ArchSim이 가상 인프라 전체를 실시간으로 연기해 로그를 흘려보내고, 사용자가 Wazuh 등 실제 보안 솔루션에서 탐지·분석·대응(방어 실습)을 수행할 수 있게 하는 것**.  
> **역할 경계**: **ArchSim = 가상 인프라 기반 실시간/배치 보안 로그 생성기 + 외부 대응 조치 반영** / **외부 SIEM·SOC(Wazuh·Splunk·Elastic) = 탐지·분석·대응 실행**.

외부 SIEM/SOC의 영역(탐지 룰 작성, 사후 격리·대응, SIEM 알림 역조회 등)과 인위적 노이즈(로깅 누락·시계 오차)는 제외하고, **로그 생성 품질과 향후 실시간 연속 생성(Live Streaming)으로 가는 핵심 9개 과제**만 남겼습니다.

---

## A. 텔레메트리가 "진짜 현실 로그"가 되기 위한 핵심 (4개)

### 1. 구간 관통 동시 연쇄 로그 (Cross-Hop Correlation)
- `WAF → ALB → Web App → DB`로 1회 요청이 관통할 때, 동일 1초 내에 각 구간 장비가 같은 `trace_id` / `x-request-id` / `X-Forwarded-For`로 상관 로그를 동시 기록.

### 2. 실전 벤더 네이티브 원형 확장 (Wazuh · Windows/Sysmon · Nginx · Firewall)
- 현재 CloudTrail · Okta · CrowdStrike 3종에 더해, 기존 SIEM 디코더가 그대로 파싱하는 **Wazuh `archives.json`**, **Windows Security Event(4624/4625/4688) & Sysmon(1/3/11/22)**, **Nginx Combined**, **Palo Alto/Fortinet 방화벽** 원형 포맷 추가.

### 3. 시간대 곡선(Diurnal) + 오탐 유발 정상 행위 & 회색지대 (Gray-Area)
- 균일 분포 배경 로그를 업무시간 피크/야간 저조/정각 배치 스파이크 곡선으로 개선.
- 정기 취약점 스캐너, 새벽 대용량 백업, 개발자 Shadow IT(`curl | sh`), 정상 해외 출장, Low-and-Slow 내부자 등 **실제 SOC 분석가가 판별해야 하는 회색지대** 반영.

### 4. 세션 지문(`session_id`/`JA3`) & 사건 인과 파급 (World State)
- 세션 단위 `session_id`/`tls_ja3` 일관 부여.
- 랜섬웨어 암호화 직후 해당 서버 HTTP `500/503` 장애 연쇄, 계정 잠금 직후 원 사용자 로그인 실패, CI/CD 배포 직후 Pod 재시작 등 **사건이 인프라 상태를 바꾸는 인과 파급** 반영.

---

## B. 인프라·공격 정합성의 핵심 (3개)

### 5. 그래프 탐색 기반 동적 공격 경로 + 보안그룹/NetworkPolicy 포트 반영
- 고정 10종 템플릿 의존을 줄이고, 토폴로지 `edges` 그래프와 Terraform SG · K8s `NetworkPolicy`의 실제 허용 포트를 따라 인프라 고유의 침투 경로를 동적 조립.

### 6. 자산 취약점·설정 오류(Misconfiguration) 인과 & 자산 중요도 (Crown Jewels)
- 자산별 취약 설정(`imds_v1`, `mfa_enforced: false`, CVE 등)이 열려 있을 때만 해당 공격이 성공하도록 인과 연결하고, Tier-0 핵심 자산(Crown Jewels)과 일반 자산을 구분해 침해 Impact 표현.

### 7. 액터 간 연쇄 침해(Pivot) + 적응형 공격자 + 다중 커스텀 시나리오 동시 실행
- 피싱 탈취 계정 → 내부 서버 → 서비스 계정 탈취로 이어지는 멀티-액터 피벗, 방어에 막히면 우회·경로 전환하는 적응형 공격자, 그리고 2개 이상 커스텀 시나리오 동시 조합 실행 지원.

---

## C. 실사용 핵심 UX (2개)

### 8. AI 부분 수정(Refine) + 호환성 안내 + 내보내기 전 포맷 미리보기
- 기존 토폴로지/시나리오 YAML을 자연어로 부분 수정하는 AI Refine, 토폴로지 전환 시 기존 커스텀 시나리오 호환성 경고/변환, Export/Replay 전 1~3건 실제 포맷 샘플 미리보기 제공.

### 9. 실시간 연속 로그 생성 엔진 & Wazuh Active Response 연동 훅
- **현황**: 현재는 과거 60분 등 고정 시간창을 한꺼번에 생성(배치)하는 구조.
- **목표**:
  - 현재 시각(`now`) 기준으로 10~20대 가상 서버의 정상 업무 트래픽과 기기 배경 로그를 **실시간(`1x`)으로 끊김 없이 생성해 Wazuh/Syslog/OpenSearch/Splunk로 스트리밍**하고, 원하는 시점에 공격 시나리오를 **실시간 주입(Inject Attack)** + 정답지(IoC·타임라인) 내보내기 지원.
  - **Active Response 제어 훅(Webhook/API)**: 사용자가 Wazuh에서 내린 방어 조치(공격자 IP 차단 · 감염 호스트 격리 · 탈취 계정 잠금)를 ArchSim이 수신해 실시간 가상 인프라에 즉시 반영(후속 공격 차단/중단)함으로써 물리 서버 없이도 완전한 방어 실습 구현.
