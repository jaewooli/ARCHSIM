# Wazuh Virtual Agent Fleet 실습 가이드

ArchSim의 **Wazuh Virtual Agent Fleet (`wazuh-agent` 싱크)** 를 사용하면 별도 Docker 에이전트 컨테이너나 물리 VM 없이도, 가상 인프라 호스트들이 **Wazuh `Endpoints` 탭에 실제 `Active` 🟢 에이전트**로 등록되어 실시간 암호화(`1514/tcp` AES-256-CBC) 로그를 전송합니다.

## 1. 사전 준비 (Wazuh Manager)
Docker 환경에서 원클릭으로 단일 노드 Wazuh 4.9.2 실습 환경을 띄우려면 사전 마운트된 Compose 파일을 사용할 수 있습니다 (`archsim_rules.xml`, `archsim-active-response.sh` 자동 포함, 대시보드 `https://127.0.0.1:8443`):
```bash
docker compose -f labs/wazuh/docker-compose.wazuh.yml up -d
```
- 토폴로지/시나리오 맞춤형 탐지 룰을 추가로 생성하려면 (`parent_rule_id=100500`으로 기본 `archsim_rules.xml`과 충돌 없이 공존 가능):
  ```bash
  .venv/bin/archsim rules examples/enterprise_saas.yaml --format wazuh --parent-rule-id 100500 --out z_archsim_generated_rules.xml --no-llm
  ```
- Manager의 `1515/tcp` (`wazuh-authd`) 및 `1514/tcp` (`wazuh-remoted`) 포트가 ArchSim에서 접근 가능해야 합니다.
  - **Windows / WSL2 참고**: Hyper-V가 `1441–1640` 또는 `9173–9272` 포트를 예약해 바인딩이 거부될 경우(`netsh interface ipv4 show excludedportrange protocol=tcp`), Compose 호스트 포트를 `11514:1514`, `11515:1515`, `19200:9200`, `8443:5601`으로 매핑하고 ArchSim에 해당 포트를 입력하세요.
  - `wazuh.indexer`는 OpenSearch Security Plugin Direct Buffer 요구량 때문에 `-Xms1g -Xmx1g` 이상을 권장합니다.
- 기본 설정에서는 별도 비밀번호 없이 자동 등록되며, `authd.pass`가 설정된 경우에만 Enrollment Password를 입력하면 됩니다.
- (선택) 그룹 정리를 위해 Manager에 `archsim` 그룹을 미리 만들어 두면 한 번에 필터링할 수 있습니다.
  ```bash
  /var/ossec/bin/agent_groups -a -g archsim -q
  ```

## 2. 실행 방법

### 방법 A. 웹 대시보드 (`Live SIEM Lab`)
1. 대시보드 좌측 메뉴에서 **Live SIEM Lab**으로 이동합니다.
2. **Destination Sink**에서 `Wazuh Virtual Agent Fleet (1515/1514 — Endpoints)`를 선택합니다.
3. 아래 항목을 입력합니다:
   - **Wazuh Manager Host / IP**: Wazuh Manager IP (예: `127.0.0.1` 또는 Manager 호스트)
   - **Remoted Port (1514)**: `1514`
   - **Authd Port (1515)**: `1515`
   - **Enrollment Password**: `authd.pass` 사용 시 입력 (미사용 시 비워둠)
   - **Virtual Agents Limit (0 = Auto All, max 500)**: 등록할 가상 에이전트 한도 (기본 `150`, `0` = 전체 자동 등록, 최대 `500`)
   - **Collection Scope**:
     - `OS Hosts + Collector (Realistic)` (기본): `siem` 매니저(`#000`) 제외, OS 서버 + 모든 개별 PC(`endpoint:*`)만 개별 에이전트로 등록하고 WAF/ALB/S3/Okta/IAM 등 에이전트리스 장비는 `archsim-log-collector` 1대(`/var/log/collector/<장비명>/...`)로 전달
     - `All Assets (incl. Network/Cloud)`: 네트워크·클라우드 자산까지 개별 에이전트로 등록 (`siem`은 여전히 제외)
   - **Auto-Stop Timer**: 디스크 보호용 자동 종료 시간 (기본 `60분`, `30분`/`3시간`/`무제한` 선택 가능)
   - **Agent Group**: `archsim`
4. **Test 1515/1514 Connection** 버튼으로 Manager의 `wazuh-authd(1515)` 및 `wazuh-remoted(1514)` 포트 연결을 사전 점검합니다 (`POST /api/v1/live/wazuh/test`).
5. **Start Live Stream**을 클릭합니다.

### 방법 B. CLI (`archsim live`)
```bash
.venv/bin/archsim live examples/enterprise_saas.yaml \
  --sink wazuh-agent \
  --target 127.0.0.1:1514 \
  --auth-port 1515 \
  --agent-groups archsim \
  --agent-scope os_hosts \
  --max-agents 150 \
  --scale small \
  --volume compact \
  --no-llm
```

## 3. Wazuh 대시보드에서 확인
1. **Endpoints → Summary**: 가상 호스트 수만큼 `Active` 🟢 에이전트가 표시됩니다.
   - Linux 서버는 `Ubuntu 22.04.4 LTS`, Windows 단말은 `Microsoft Windows 11 Pro`, macOS는 `Darwin 23.5.0`으로 등록됩니다.
   - 각 에이전트에는 고유 `id` (`001`~), `name`, 가상 `ip` (`#"_agent_ip":...`)가 부여됩니다.
2. **Threat Hunting / Events**: `agent.name`별로 실제 웹(`nginx`), 방화벽(`paloalto`), SSH(`sshd`), Windows `EventChannel` (`f:EventChannel:` XML-in-JSON, 기본 ON / `--no-native-formats` 시 `/var/log/archsim-win.json`), Linux `auditd`/`sudo`/`pam_unix`, 가상 IDS `Suricata EVE`/`Zeek JSON` 로그가 실시간으로 수집됩니다.
   - 기본 `archsim_rules.xml` (`100500`–`100518`) 및 `archsim rules` 생성 룰은 `/var/log/archsim`뿐 아니라 `archsim-log-collector` 전달 경로(`/var/log/collector/<장비명>/...`)도 모두 매칭합니다.
   - **Indexer 포트 안내**: `labs/wazuh/docker-compose.wazuh.yml` 및 `wazuh-docker` v4.9.2 기본 포트는 **`9200`**입니다(리버스 프록시/포트포워딩 환경에서 `19200`을 쓰는 경우 `--indexer-port 19200` 지정).
3. **가상 에이전트 심층 모듈 (`Syscollector` · `FIM` · `SCA` · CVE Baseline, 기본 ON)**:
   - OS 호스트 에이전트(`archsim-log-collector` 제외)는 연결 시 `d:syscollector:` DBSync 7종 테이블(OS/하드웨어/인터페이스/IP/오픈 포트/OS별 패키지+24종 CVE 매핑/OS별 프로세스), `p:sca:` CIS 벤치마크 체크·요약(자산 설정 오류·취약점 및 역할별 `10007` 체크 반영), `8:syscheck:` FIM 스캔 마커를 전송합니다.
   - 스트리밍 중 `edr_file`/랜섬웨어/웹쉘/`/etc/passwd` 변조 시 실시간 `8:syscheck:` FIM 이벤트가 발생하며, 악성/고위험 `edr_process`/`edr_network` 이벤트 시 실시간 **`Syscollector` 프로세스·포트 델타(`dbsync_processes`/`dbsync_ports`)**가 함께 전송됩니다.
   - `DISABLE_VULN_DETECTION=1` 환경에서도 55GB 피드 다운로드 없이 취약점 탐지를 실습할 수 있도록 연결 시 `vuln_scan.json` CVE 베이스라인 로그(룰 **`100518`**)를 함께 전송합니다.
   - CLI `--no-agent-modules` 또는 대시보드 **Emit Agent Modules** 체크박스로 비활성화할 수 있습니다.
4. **디스크 보호 (`DISABLE_VULN_DETECTION`)**:
   - `labs/wazuh/start-wazuh-lab.sh`는 로컬 실습 디스크 폭증(~55GB RocksDB CVE 피드 스파이크)을 막기 위해 기본적으로 `DISABLE_VULN_DETECTION=1`로 `<vulnerability-detection>`을 끕니다.
   - ArchSim Syscollector 패키지/CVE 인벤토리와 실제 CVE DB 매칭을 실습하려면 `DISABLE_VULN_DETECTION=0 bash labs/wazuh/start-wazuh-lab.sh`로 실행하세요.
5. **키 캐시 & 재연결**: 발급된 키와 RIDS 카운터는 `~/.archsim/wazuh_agents/<host>_<auth_port>.json` (`0600`)에 자동 저장되어 재시작 시 중복 등록 없이 바로 재연결됩니다.

## 4. ArchSim 커스텀 탐지 룰 설치 (`archsim_rules.xml`)
> **공존 설정**: 기본 `archsim_rules.xml`(부모 룰 `100500`)과 추가 생성한 룰팩을 함께 쓰려면 웹 대시보드의 **Coexist with base archsim_rules.xml (`parent_rule_id = 100500`)** 체크박스 또는 CLI `--parent-rule-id 100500` 옵션을 사용하고 파일명을 `z_archsim_generated_rules.xml`처럼 `archsim_rules.xml` 뒤에 로드되도록 배치하세요.

Wazuh Manager에서 `/var/log/archsim.json` 및 `/var/log/archsim-win.json` 이벤트를 MITRE ATT&CK 기반으로 자동 탐지하려면 [archsim_rules.xml](../labs/wazuh/archsim_rules.xml) (`100500`–`100518`, `type="pcre2"` 검증 완료)을 설치합니다.
```bash
cp labs/wazuh/archsim_rules.xml /var/ossec/etc/rules/archsim_rules.xml
chown root:wazuh /var/ossec/etc/rules/archsim_rules.xml
chmod 660 /var/ossec/etc/rules/archsim_rules.xml
systemctl restart wazuh-manager
```

## 5. Wazuh Active Response 양방향 차단 연동 (네이티브 `#!-execd` & Webhook)
- **네이티브 `#!-execd` 자동 차단 (별도 스크립트 불필요)**: `wazuh-agent` 싱크는 `1514/tcp` 수신 스트림을 논블로킹으로 감시하여 Wazuh Manager가 직접 내려보내는 `#!-execd` Active Response 명령(`block_ip` 등)을 인프로세스로 즉시 파싱·반영합니다.
- **서버 측 Webhook 스크립트 연동 (선택)**:
1. [archsim-active-response.sh](../labs/wazuh/archsim-active-response.sh)를 Wazuh Manager의 `/var/ossec/active-response/bin/`에 복사합니다.
   ```bash
   cp labs/wazuh/archsim-active-response.sh /var/ossec/active-response/bin/
   chmod 750 /var/ossec/active-response/bin/archsim-active-response.sh
   chown root:wazuh /var/ossec/active-response/bin/archsim-active-response.sh
   ```
2. `ossec.conf`에 `<command>`와 `<active-response>`를 추가하고 `wazuh-manager`를 재시작합니다.
   ```xml
   <command>
     <name>archsim-block-ip</name>
     <executable>archsim-active-response.sh</executable>
     <timeout_allowed>yes</timeout_allowed>
   </command>
   <active-response>
     <command>archsim-block-ip</command>
     <location>server</location>
     <level>10</level>
   </active-response>
   ```
3. ArchSim `Live SIEM Lab`에서 공격을 주입하면 Wazuh 룰 탐지 → Active Response 스크립트 실행(`ARCHSIM_AR_ACTION=block_ip|isolate_host|lock_user`, `ARCHSIM_API_TOKEN` 지원) → ArchSim `/api/v1/live/actions` 반영 → 후속 공격 실시간 차단까지 폐루프(Closed-Loop) 방어 실습이 동작합니다.

## 6. Live Wazuh 룰 실험 루프 (`Fetch → Edit → /logtest → Deploy → Verify Δ%`)
`Live SIEM Lab`의 **Rules** 탭 또는 CLI로 실제 Wazuh Manager(`:55000`) 및 Indexer(`:9200`)와 끊김 없이 룰 실험을 반복할 수 있습니다.
1. **공격 주입 & Before 측정**: 공격을 주입한 뒤 **Verify Wazuh Alerts**(`archsim verify-wazuh`)로 현재 룰 탐지율·지연시간·미탐 MITRE 기법을 측정합니다.
2. **룰 불러오기 & 수정**: **Fetch from Wazuh**로 `/var/ossec/etc/rules/z_archsim_lab_rules.xml`을 편집기에 불러오거나, **Generate Rules Pack**으로 초안을 만든 뒤 직접 XML을 수정합니다.
3. **실시간 `/logtest` 검증**: **Test via Wazuh Logtest (:55000)**(`archsim wazuh-logtest`)로 실제 Wazuh 디코더·룰 ID·레벨 매칭 여부를 확인합니다.
4. **배포 & After 비교**: **Deploy to Wazuh (:55000)**(`archsim wazuh-deploy-rule`)로 XML 검증·업로드·재시작한 뒤 같은 시드로 공격을 **Re-inject**하고 **Verify Wazuh Alerts**를 다시 실행하면 이전 대비 탐지율 변화(`Δ%`)가 자동 계산됩니다.
