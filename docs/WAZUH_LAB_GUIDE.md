# Wazuh Virtual Agent Fleet 실습 가이드

ArchSim의 **Wazuh Virtual Agent Fleet (`wazuh-agent` 싱크)** 를 사용하면 별도 Docker 에이전트 컨테이너나 물리 VM 없이도, 가상 인프라 호스트들이 **Wazuh `Endpoints` 탭에 실제 `Active` 🟢 에이전트**로 등록되어 실시간 암호화(`1514/tcp` AES-256-CBC) 로그를 전송합니다.

## 1. 사전 준비 (Wazuh Manager)
- Manager의 `1515/tcp` (`wazuh-authd`) 및 `1514/tcp` (`wazuh-remoted`) 포트가 ArchSim에서 접근 가능해야 합니다.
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
   - **Virtual Agents Count**: 등록할 가상 에이전트 수 (기본 `30`, 최대 `200`)
   - **Agent Group**: `archsim`
4. **Start Live Stream**을 클릭합니다.

### 방법 B. CLI (`archsim live`)
```bash
.venv/bin/archsim live examples/enterprise_saas.yaml \
  --sink wazuh-agent \
  --target 127.0.0.1:1514 \
  --auth-port 1515 \
  --agent-groups archsim \
  --max-agents 20 \
  --scale small \
  --volume realistic \
  --no-llm
```

## 3. Wazuh 대시보드에서 확인
1. **Endpoints → Summary**: 가상 호스트 수만큼 `Active` 🟢 에이전트가 표시됩니다.
   - Linux 서버는 `Ubuntu 22.04.4 LTS`, Windows 단말은 `Microsoft Windows 11 Pro`, macOS는 `Darwin 23.5.0`으로 등록됩니다.
   - 각 에이전트에는 고유 `id` (`001`~), `name`, 가상 `ip` (`#"_agent_ip":...`)가 부여됩니다.
2. **Threat Hunting / Events**: `agent.name`별로 실제 웹(`nginx`), 방화벽(`paloalto`), SSH(`sshd`), Windows EventChannel, JSON(`/var/log/archsim.json`) 로그가 실시간으로 수집됩니다.
3. **키 캐시 & 재연결**: 발급된 키와 RIDS 카운터는 `~/.archsim/wazuh_agents/<host>_<auth_port>.json` (`0600`)에 자동 저장되어 재시작 시 중복 등록 없이 바로 재연결됩니다.

## 4. Wazuh Active Response 양방향 차단 연동 (선택)
1. [archsim-active-response.sh](file:///home/jaeu1341/42_ARCHSIM/labs/wazuh/archsim-active-response.sh)를 Wazuh Manager의 `/var/ossec/active-response/bin/`에 복사합니다.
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
3. ArchSim `Live SIEM Lab`에서 공격을 주입하면 Wazuh 룰 탐지 → Active Response 스크립트 실행 → ArchSim `/api/v1/live/actions` (`block_ip`) 반영 → 후속 공격 실시간 차단까지 폐루프(Closed-Loop) 방어 실습이 동작합니다.
