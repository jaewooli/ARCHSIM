'use strict';

(() => {
  const ZONE_ORDER = [
    'internet',
    'dmz',
    'private_app',
    'data',
    'corporate',
    'management',
    'cloud_control_plane',
  ];

  const ZONE_LABELS = {
    internet: 'Internet',
    dmz: 'DMZ / Edge',
    private_app: 'Private App',
    data: 'Data Tier',
    corporate: 'Corporate',
    management: 'Management',
    cloud_control_plane: 'Cloud Control',
  };

  const TACTIC_ORDER = [
    'Reconnaissance',
    'Initial Access',
    'Execution',
    'Persistence',
    'Privilege Escalation',
    'Defense Evasion',
    'Credential Access',
    'Discovery',
    'Lateral Movement',
    'Collection',
    'Command and Control',
    'Exfiltration',
    'Impact',
  ];

  const VIEW_BREADCRUMBS = {
    dashboard: 'Operations / <strong>Dashboard</strong>',
    simulation: 'Operations / <strong>Simulation</strong>',
    graph: 'Operations / <strong>Asset Graph</strong>',
    events: 'Operations / <strong>Events &amp; Traffic</strong>',
    mitre: 'Operations / <strong>MITRE Matrix</strong>',
    scope: 'Workspace / <strong>Topology &amp; Scope</strong>',
  };

  const I18N = {
    en: {
      'brand.sub': 'Telemetry & Actor Ops',
      'nav.group.ops': 'OPERATIONS',
      'nav.group.workspace': 'WORKSPACE',
      'nav.dashboard': 'Dashboard',
      'nav.simulation': 'Simulation',
      'nav.graph': 'Asset Graph',
      'nav.events': 'Events & Traffic',
      'nav.mitre': 'MITRE Matrix',
      'nav.benchmark': 'Sigma Benchmark',
      'nav.scope': 'Topology & Scope',
      'theme.light': 'Theme: Light',
      'theme.dark': 'Theme: Dark',
      'health.connecting': 'Connecting...',
      'health.offline': 'API Offline',
      'health.rule_mode': 'API v{ver} · Rule Mode',
      'health.llm_mode': 'API v{ver} · {model}',
      'cmd.trigger': 'Search views, assets, presets…',
      'cmd.trigger_title': 'Open Quick Command Palette',
      'cmd.modal_ph': 'Type a view, component ID, preset, or command…',
      'cmd.no_matches': 'No matching commands or assets.',
      'action.predict': 'Predict',
      'action.simulate': 'Run Simulation',
      'action.simulating': 'Simulating…',
      'action.benchmark': 'Benchmark',
      'action.export': 'Export',
      'help.btn': 'Help',
      'help.btn_title': 'Start Interactive Guide',
      'tour.skip': 'Skip Guide',
      'tour.prev': 'Prev',
      'tour.next': 'Next →',
      'tour.finish': 'Start Exploring ✓',
      'mitre.intro': 'Each column is an attacker goal (Tactic) and each card is a concrete attack method (Technique). Click any card to read what it means and inspect its logs.',
      'mitre.inspect_events': 'View Attack Logs →',
      'tip.input_format': 'Choose how to parse your input (YAML, Terraform, Kubernetes, Docker Compose, or natural language).',
      'tip.arch_input': 'Paste your own infrastructure spec or describe it in Korean/English sentences.',
      'tip.scale_preset': 'Preset organization size from tiny (20 actors) to enterprise (5,000 actors).',
      'tip.total_actors': 'Leave blank to use the Scale Preset, or type an exact total actor count.',
      'tip.threat_ratio': 'Percentage of actors that act as attackers/compromised hosts (0% = benign only).',
      'tip.window': 'Simulated time span in minutes across which events are distributed.',
      'tip.events_per_actor': 'Average number of baseline log events generated per actor.',
      'tip.seed': 'Random seed for deterministic reproducibility — same seed produces identical logs.',
      'tip.export_format': 'Output log schema used for preview and Export download (JSON, OCSF, Syslog, CEF, CloudTrail, etc.).',
      'tip.ui_cap': 'Maximum events displayed in the browser preview (Export always downloads all events).',
      'tip.strip_labels': 'Removes attacker/malicious answer labels so exported logs look like real unlabeled production SIEM logs.',
      'tip.use_llm': 'Uses configured LLM for richer natural-language parsing & domain terms; falls back to offline rules automatically.',
      'sim.step1': '1. Parse Topology',
      'sim.step2': '2. Predict Actors',
      'sim.step3': '3. Execute Attack Chains',
      'sim.step4': '4. Stream Telemetry',
      'sim.phase1': 'Parsing infrastructure topology & security boundaries…',
      'sim.phase2': 'Predicting human, machine & threat actor cohorts…',
      'sim.phase3': 'Executing MITRE ATT&CK kill-chains & streaming telemetry…',
      'sim.phase4': 'Simulation complete — telemetry & topology updated',
      'sim.ticker_init': 'Connecting to ArchSim deterministic simulation engine…',
      'sim.ticker_parsed': 'Topology loaded: {comps} components across {zones} zones',
      'sim.ticker_actors': 'Actors predicted: {actors} total ({threats} threat actors)',
      'sim.ticker_done': 'Generated {events} events ({mal} malicious, {ben} benign) · {techs} MITRE techniques',
      'kpi.actors': 'Predicted Actors',
      'kpi.actors_sub': 'Threat: {threat} | Baseline: {base}',
      'kpi.events': 'Simulated Events',
      'kpi.events_sub': 'Malicious: {mal} | Benign: {ben}',
      'kpi.sources': 'Provisioned Assets',
      'kpi.sources_sub': '{comps} logical types | {zones} zones | {sources} log sources',
      'kpi.mitre': 'MITRE ATT&CK',
      'kpi.mitre_observed': 'Observed in simulation',
      'kpi.mitre_covered': 'Covered: {cov}/{tot}',
      'kpi.sigma': 'Sigma Efficacy',
      'kpi.sigma_sub': 'Run Sigma Benchmark',
      'context.pill': '{name} · {scale} · {ratio}% Threat',
      'dash.severity': 'Telemetry Severity Distribution',
      'dash.total_events': '{n} total events',
      'dash.severity_empty': 'Run a simulation to inspect telemetry severity distribution.',
      'dash.feed': 'Live Telemetry & Attack Feed',
      'dash.feed_empty': 'No telemetry events yet. Click Run Simulation to stream operations.',
      'dash.inspect_all': 'Inspect All →',
      'dash.cohorts': 'Actor Cohorts',
      'dash.cohorts_empty': 'No actor cohort predictions yet.',
      'dash.logsources': 'Log Source Breakdown',
      'dash.logsources_empty': 'Run a simulation to inspect telemetry breakdown.',
      'graph.title': 'Exploration & Asset Topology Graph',
      'graph.hint': 'Drag nodes · Drag canvas to pan · Scroll to zoom',
      'graph.replay': '▶ Replay Attack',
      'graph.replaying': '● Playing…',
      'graph.pb_origin': 'ATTACK START',
      'graph.pb_same_host': '(in-host stage)',
      'graph.pb_no_attack': 'No malicious events in this run (0% threat).',
      'graph.all_zones': 'All Zones',
      'graph.lane.external': 'Perimeter · Network Edge',
      'graph.lane.dmz': 'DMZ · Public Services',
      'graph.lane.internal_app': 'Internal · App & Endpoints',
      'graph.lane.internal_data': 'Internal · Data & Control',
      'graph.role.net': 'NET Network/Edge',
      'graph.role.srv': 'SRV Workload',
      'graph.role.end': 'END Endpoint',
      'graph.role.data': 'DATA Storage',
      'graph.role.sec': 'SEC Identity/Ops',
      'graph.role.atk': 'Attack Hit',
      'graph.inspector': 'Asset Inspector',
      'graph.inspector_empty': 'Click any node on the dot-grid canvas to inspect role, fleet size, zone, IP, FQDN, log sources, and attack hits.',
      'insp.comp_id': 'Component ID',
      'insp.role': 'Device Role',
      'insp.fleet': 'Provisioned Fleet',
      'insp.fleet_val': '{n} instances ({preset})',
      'insp.type': 'Asset Type',
      'simv.scale': 'Scale & Window',
      'simv.fleet': 'Provisioned Assets',
      'simv.campaigns': 'Attack Campaigns',
      'simv.verify': 'Verification',
      'simv.play': '▶ Play Replay',
      'simv.pause': '⏸ Pause',
      'simv.campaign_label': 'Campaign:',
      'simv.empty_hint': 'Run a simulation to inspect chronological attack chains and step-by-step telemetry.',
      'simv.no_campaigns': 'No attack campaigns were generated in this run (Threat Ratio is 0% or labels were stripped).',
      'simv.stripped_note': 'Ground-truth labels are stripped (Strip Labels = ON), so campaign replay is hidden. Uncheck Strip Labels to inspect step-by-step attack replay.',
      'simv.storyboard_title': 'Chronological Kill-Chain Storyboard',
      'simv.inspector_title': 'Step Telemetry & Forensic Detail',
      'simv.goto_graph': 'Locate in Graph',
      'simv.goto_events': 'Open Raw Logs',
      'simv.select_step': 'Select any step in the storyboard or press Play Replay to inspect how each attack event unfolded.',
      'simv.steps_badge': '{n} steps',
      'simv.narrative_fmt': '[{time} UTC] {actor} ({cat}) ran {action} on {dst} ({tactic} · {tech}) → outcome: {outcome}',
      'insp.zone': 'Network Zone',
      'insp.ip': 'IP Address',
      'insp.fqdn': 'FQDN',
      'insp.vendor': 'Vendor',
      'insp.exposure': 'Exposure',
      'insp.public': 'Public (Internet)',
      'insp.hits': 'Malicious Hits',
      'insp.sources': 'Log Sources',
      'insp.inbound': 'Inbound',
      'insp.outbound': 'Outbound',
      'insp.none': 'None',
      'events.timeline_title': 'Event Timeline (Benign vs Malicious)',
      'events.benign': 'Benign',
      'events.stripped': 'Stripped',
      'events.malicious': 'Malicious',
      'events.clear_bucket': 'Clear Time Bucket',
      'events.filter_all': 'All Events',
      'events.filter_malicious': 'Malicious Only',
      'events.filter_benign': 'Benign Only',
      'events.filter_all_sources': 'All Log Sources',
      'events.filter_all_sev': 'All Severities',
      'sev.critical': 'Critical',
      'sev.high': 'High',
      'sev.medium': 'Medium',
      'sev.low': 'Low',
      'sev.info': 'Info',
      'events.search_ph': 'Filter by IP, actor, action, command line, MITRE…',
      'events.col_time': 'Time (UTC)',
      'events.col_source': 'Source',
      'events.col_severity': 'Severity',
      'events.col_actor': 'Actor',
      'events.col_action': 'Action',
      'events.col_target': 'Target',
      'events.col_gt': 'GT',
      'events.record_title': 'Event Record',
      'events.copy': 'Copy',
      'events.copied': 'Copied',
      'events.select_row': 'Select an event row to inspect the serialized payload.',
      'events.no_match': 'No events match the active filters.',
      'events.matching': '{n} matching',
      'events.matching_top': '{n} matching (top 250)',
      'events.capped': 'Preview capped at {shown} of {total} generated events (use Export for full output).',
      'events.stripped_note': 'Ground-truth labels stripped (strip_labels=true); per-event badges show STRIPPED.',
      'mitre.title': 'MITRE ATT&CK Tactic & Technique Coverage',
      'mitre.low': '1–2 events',
      'mitre.med': '3–6 events',
      'mitre.high': '7+ events',
      'mitre.empty': 'No MITRE ATT&CK techniques observed in current simulation.',
      'bench.rules_title': 'Sigma Detection Rules (YAML)',
      'bench.evaluate': 'Evaluate Rules',
      'bench.precision': 'Precision',
      'bench.recall': 'Recall',
      'bench.f1': 'F1 Score',
      'bench.mttd': 'MTTD',
      'bench.campaigns': 'Campaigns',
      'bench.kc': 'Kill-Chain Cov',
      'bench.per_rule': 'Per-Rule Metrics',
      'bench.col_rule': 'Rule ID',
      'bench.col_level': 'Level',
      'bench.kc_campaigns': 'Kill-Chain Campaigns',
      'bench.col_scenario': 'Scenario',
      'bench.col_actor': 'Actor',
      'bench.col_steps': 'Steps',
      'bench.col_status': 'Status',
      'bench.no_rules': 'No rule metrics available.',
      'bench.no_campaigns': 'No attack campaigns in simulated window.',
      'scope.arch_title': 'Target Architecture Specification',
      'scope.new_topo_btn': '✨ New Topology (AI)',
      'scope.gen_title': '✨ Create New Topology with AI (LLM)',
      'scope.gen_hint': 'Describe the service, cloud, network zones, and security tools in natural language. AI generates clean YAML topology automatically (falls back to offline rule parser if no LLM key).',
      'scope.gen_ph': 'e.g. AWS fintech payment platform with WAF, ALB, EKS cluster, PostgreSQL RDS, S3, Okta SSO, VPN, CrowdStrike EDR, and Splunk SIEM.',
      'scope.gen_run': 'Generate YAML',
      'scope.gen_running': 'Generating…',
      'scope.gen_done_llm': 'Generated by LLM · {comps} assets · {edges} edges',
      'scope.gen_done_rule': 'Generated by Rule Engine · {comps} assets · {edges} edges',
      'scope.gen_empty_err': 'Please describe the infrastructure you want to create.',
      'scope.tpl_fintech': 'Fintech Payment',
      'scope.tpl_hospital': 'Hospital EMR',
      'scope.tpl_startup': 'K8s SaaS Startup',
      'scope.next_steps_label': '✓ Step 1 (Topology) complete! Choose your next step:',
      'scope.next_ai_sc': 'Step 2: ✨ Create AI Scenario',
      'scope.next_auto_sc': 'Step 2: Auto-Select Built-in',
      'scope.next_run_sim': '▶ Run Simulation Now',
      'scope.new_sc_btn': '✨ AI Scenario',
      'scope.sc_gen_title': '✨ Create Custom Attack Scenario with AI (LLM)',
      'scope.sc_gen_hint': 'Describe an attack scenario against your current topology. Verified against entry-point, reachability, and OS invariants.',
      'scope.sc_gen_ph': 'e.g. External attacker exploits API Gateway SSRF to steal IAM role credentials and exfiltrate data from S3.',
      'scope.sc_gen_run': 'Compile & Verify',
      'scope.sc_gen_running': 'Compiling & Verifying…',
      'scope.sc_gen_empty_err': 'Please describe the attack scenario to generate.',
      'scope.sc_active': 'Custom AI Scenario Active: {id} ({steps} steps)',
      'verify.passed': '✓ Verified ({passed}/{total})',
      'verify.passed_warn': '⚠ Verified w/ {warns} advisory ({passed}/{total})',
      'verify.failed': '✕ Failed ({errs} errors)',
      'verify.sim_pill': '✓ Verified · Topo {tp}/{tt} · Attack {ap}/{at}',
      'verify.sim_pill_warn': '⚠ Advisory · Topo {tp}/{tt} · Attack {ap}/{at}',
      'verify.repaired_note': 'Auto-repaired ({attempts} LLM): ',
      'llm.open_title': 'Click to switch Rule / Local Ollama / API mode',
      'llm.modal_title': 'AI / LLM Engine Settings',
      'llm.modal_hint': 'Switch between offline Rule Mode, free local Ollama, or Gemini/OpenAI API immediately without restarting.',
      'llm.mode_rule': 'Rule Mode',
      'llm.mode_ollama': 'Local Ollama',
      'llm.mode_api': 'Cloud / External API',
      'llm.provider': 'LLM Provider',
      'llm.endpoint_url': 'API Endpoint URL',
      'llm.rule_desc': '100% offline deterministic engine. Zero latency and zero API cost.',
      'llm.select_model': 'Local Model (pick or edit)',
      'llm.base_url': 'Local Endpoint URL',
      'llm.refresh_models': '↻ Refresh',
      'llm.api_key': 'API Key (in-memory only)',
      'llm.model_name': 'Model Name',
      'llm.cancel': 'Cancel',
      'llm.apply': 'Apply Immediately',
      'llm.applying': 'Applying…',
      'llm.ollama_ok': 'Ollama detected ({n} local models ready)',
      'llm.ollama_none': 'Ollama not detected on localhost:11434',
      'ratio.benign': '0% Benign',
      'ratio.prod': '2% Production',
      'ratio.drill': '5% SOC Drill',
      'ratio.redteam': '15% Red Team',
      'scope.input_format': 'Input Format',
      'fmt.auto': 'Auto-detect',
      'fmt.topology': 'Topology (YAML / JSON)',
      'fmt.terraform': 'Terraform HCL / Plan',
      'fmt.kubernetes': 'Kubernetes YAML',
      'fmt.docker_compose': 'Docker Compose',
      'fmt.natural_language': 'Natural Language (KR/EN)',
      'scope.editor_label': 'Topology / IaC / Prompt Editor',
      'scope.editor_ph': 'Paste YAML, Terraform HCL, Kubernetes manifest, Docker Compose, or natural language…',
      'scope.params_title': 'Scale & Simulation Parameters',
      'scope.scale_preset': 'Scale Preset',
      'scope.total_actors': 'Total Actors Override',
      'scope.total_actors_ph': 'Auto (Preset)',
      'scope.threat_ratio': 'Threat Actor Ratio',
      'scope.window': 'Window (min)',
      'scope.events_per_actor': 'Events / Actor',
      'scope.seed': 'Seed',
      'scope.export_format': 'Export Format',
      'scope.ui_cap': 'UI Event Cap',
      'scope.strip_labels': 'Strip Ground-Truth Labels',
      'scope.use_llm': 'Use LLM if Configured',
      'scope.scenario_title': 'MITRE ATT&CK Scenario Matrix',
      'scope.auto_select': 'Auto Select',
      'scope.clear_select': 'Clear',
      'scope.scenario_auto_badge': 'Auto (all matching)',
      'scope.scenario_selected_badge': '{n} selected',
      'scope.scenario_hint': 'Leave all unselected for automatic topology-aware scenario assignment, or pin specific attack chains.',
      'err.no_arch': 'Please provide an architecture specification or natural language prompt.',
      'err.no_bench': 'Provide both architecture input and Sigma rules YAML to run benchmark.',
      'err.no_export': 'Provide an architecture specification before exporting.',
    },
    ko: {
      'brand.sub': '보안 텔레메트리 · 액터 운영',
      'nav.group.ops': '운영 현황',
      'nav.group.workspace': '워크스페이스',
      'nav.dashboard': '대시보드',
      'nav.simulation': '시뮬레이션',
      'nav.graph': '자산 그래프',
      'nav.events': '이벤트 · 트래픽',
      'nav.mitre': 'MITRE 매트릭스',
      'nav.benchmark': 'Sigma 벤치마크',
      'nav.scope': '토폴로지 · 설정',
      'theme.light': '테마: 라이트',
      'theme.dark': '테마: 다크',
      'health.connecting': '연결 중...',
      'health.offline': 'API 오프라인',
      'health.rule_mode': 'API v{ver} · 규칙 모드',
      'health.llm_mode': 'API v{ver} · {model}',
      'cmd.trigger': '뷰, 자산, 프리셋 검색…',
      'cmd.trigger_title': '빠른 명령 팔레트 열기',
      'cmd.modal_ph': '화면, 컴포넌트 ID, 프리셋 또는 명령을 입력하세요…',
      'cmd.no_matches': '일치하는 명령이나 자산이 없습니다.',
      'action.predict': '액터 예측',
      'action.simulate': '시뮬레이션 실행',
      'action.simulating': '시뮬레이션 중…',
      'action.benchmark': '벤치마크',
      'action.export': '내보내기',
      'help.btn': '도움말',
      'help.btn_title': '인터랙티브 가이드 시작',
      'tour.skip': '건너뛰기',
      'tour.prev': '이전',
      'tour.next': '다음 →',
      'tour.finish': '시작하기 ✓',
      'mitre.intro': '각 열은 공격자의 단계별 목표(전술, Tactic), 각 카드는 구체적인 공격 기법(Technique)입니다. 카드를 클릭하면 쉬운 설명과 해당 공격 로그를 바로 볼 수 있습니다.',
      'mitre.inspect_events': '해당 공격 로그 보기 →',
      'tip.input_format': '입력한 내용의 형식을 지정합니다. 자동 감지(Auto)로 두면 YAML·Terraform·K8s·자연어를 자동 판별합니다.',
      'tip.arch_input': '본인의 인프라 명세(YAML, .tf, K8s, Docker Compose)나 한국어/영어 인프라 설명을 입력하세요.',
      'tip.scale_preset': '조직 규모 프리셋입니다. tiny(20명)부터 enterprise(5,000명)까지 선택할 수 있습니다.',
      'tip.total_actors': '비워두면 위 규모 프리셋을 따르고, 숫자를 입력하면 정확한 총 액터 수를 강제합니다.',
      'tip.threat_ratio': '전체 액터 중 공격자/침해 단말이 차지하는 비율(%)입니다. 0%면 정상 로그만 생성합니다.',
      'tip.window': '로그가 생성될 전체 시뮬레이션 시간 범위(분)입니다. 예: 60분 동안의 로그.',
      'tip.events_per_actor': '액터 1명당 평균적으로 생성할 정상 활동 로그 건수입니다.',
      'tip.seed': '난수 시드 값입니다. 같은 시드와 설정을 쓰면 언제든 100% 동일한 로그가 재현됩니다.',
      'tip.export_format': '미리보기 및 내보내기 파일의 보안 로그 규격입니다 (JSON, OCSF, Syslog, CEF, CloudTrail 등).',
      'tip.ui_cap': '브라우저 화면에 표시할 최대 이벤트 수입니다. 내보내기(Export)는 제한 없이 전체를 저장합니다.',
      'tip.strip_labels': '체크하면 악성/공격자 정답 라벨을 제거해 실제 운영 환경과 동일한 비라벨 로그를 만듭니다.',
      'tip.use_llm': 'LLM API 키가 설정된 경우 자연어 파싱과 도메인 표현을 풍부하게 생성하며, 없으면 자동으로 규칙 엔진을 사용합니다.',
      'sim.step1': '1. 토폴로지 파싱',
      'sim.step2': '2. 액터 예측',
      'sim.step3': '3. 공격 체인 실행',
      'sim.step4': '4. 텔레메트리 스트리밍',
      'sim.phase1': '인프라 토폴로지 및 보안 경계 분석 중…',
      'sim.phase2': '사용자 · 시스템 · 위협 액터 코호트 예측 중…',
      'sim.phase3': 'MITRE ATT&CK 공격 체인 실행 및 로그 생성 중…',
      'sim.phase4': '시뮬레이션 완료 — 텔레메트리와 그래프가 갱신되었습니다',
      'sim.ticker_init': 'ArchSim 결정론적 시뮬레이션 엔진 초기화 중…',
      'sim.ticker_parsed': '토폴로지 로드 완료: {zones}개 존 · {comps}개 컴포넌트',
      'sim.ticker_actors': '액터 예측 완료: 총 {actors}명 (위협 액터 {threats}명)',
      'sim.ticker_done': '총 {events}건 생성 (악성 {mal}건, 정상 {ben}건) · MITRE 기법 {techs}개',
      'kpi.actors': '예측된 액터',
      'kpi.actors_sub': '위협: {threat} | 정상: {base}',
      'kpi.events': '시뮬레이션 이벤트',
      'kpi.events_sub': '악성: {mal} | 정상: {ben}',
      'kpi.sources': '프로비저닝 자산 규모',
      'kpi.sources_sub': '논리 구성 {comps}종 · 존 {zones}개 · 로그소스 {sources}개',
      'kpi.mitre': 'MITRE ATT&CK',
      'kpi.mitre_observed': '시뮬레이션에서 관측됨',
      'kpi.mitre_covered': '탐지 커버리지: {cov}/{tot}',
      'kpi.sigma': 'Sigma 탐지 성능',
      'kpi.sigma_sub': 'Sigma 벤치마크 실행',
      'context.pill': '{name} · {scale} · 위협 {ratio}%',
      'dash.severity': '텔레메트리 심각도 분포',
      'dash.total_events': '총 {n}건',
      'dash.severity_empty': '시뮬레이션을 실행하면 심각도 분포가 표시됩니다.',
      'dash.feed': '실시간 텔레메트리 · 공격 피드',
      'dash.feed_empty': '아직 생성된 이벤트가 없습니다. 시뮬레이션 실행을 눌러주세요.',
      'dash.inspect_all': '전체 보기 →',
      'dash.cohorts': '액터 코호트 분포',
      'dash.cohorts_empty': '예측된 액터 코호트가 없습니다.',
      'dash.logsources': '로그 소스별 분포',
      'dash.logsources_empty': '시뮬레이션을 실행하면 로그 소스별 분포가 표시됩니다.',
      'graph.title': '인프라 자산 토폴로지 그래프',
      'graph.hint': '노드 드래그 이동 · 배경 드래그 패닝 · 휠 확대/축소',
      'graph.replay': '▶ 공격 경로 재생',
      'graph.replaying': '● 재생 중…',
      'graph.pb_origin': '공격 시작',
      'graph.pb_same_host': '(동일 자산 내 단계)',
      'graph.pb_no_attack': '이번 시뮬레이션에는 공격 이벤트가 없습니다 (위협 비율 0%).',
      'graph.all_zones': '전체 존',
      'graph.lane.external': '외부 경계 · 네트워크 장비',
      'graph.lane.dmz': 'DMZ · 공개 서비스',
      'graph.lane.internal_app': '내부 · 앱/워크로드/단말',
      'graph.lane.internal_data': '내부 · 데이터/제어',
      'graph.role.net': 'NET 네트워크/경계',
      'graph.role.srv': 'SRV 서버/워크로드',
      'graph.role.end': 'END 단말(PC)',
      'graph.role.data': 'DATA 저장소',
      'graph.role.sec': 'SEC 보안/인증',
      'graph.role.atk': '공격 탐지',
      'graph.inspector': '자산 상세 정보',
      'graph.inspector_empty': '그래프의 노드를 클릭하면 장비 역할, 프로비저닝 수량, 존, IP, FQDN, 로그 소스 및 공격 탐지 횟수를 볼 수 있습니다.',
      'insp.comp_id': '컴포넌트 ID',
      'insp.role': '장비 역할',
      'insp.fleet': '프로비저닝 수량',
      'insp.fleet_val': '{n}대 ({preset} 규모)',
      'insp.type': '자산 유형',
      'simv.scale': '규모 · 시뮬레이션 시간',
      'simv.fleet': '프로비저닝 자산 수',
      'simv.campaigns': '실행된 공격 캠페인',
      'simv.verify': '불변식 검증 결과',
      'simv.play': '▶ 리플레이 재생',
      'simv.pause': '⏸ 일시정지',
      'simv.campaign_label': '공격 캠페인:',
      'simv.empty_hint': '시뮬레이션을 실행하면 시간순 공격 스토리보드와 단계별 상세 로그를 여기에서 재생·분석할 수 있습니다.',
      'simv.no_campaigns': '이번 실행에는 공격 캠페인이 없습니다 (위협 비율 0% 또는 라벨 제거 상태).',
      'simv.stripped_note': '정답 라벨 제거(Strip Labels)가 켜져 있어 공격 캠페인 리플레이가 숨겨져 있습니다. 단계별 리플레이를 보려면 라벨 제거를 해제하고 다시 실행하세요.',
      'simv.storyboard_title': '시간순 공격 킬체인 스토리보드',
      'simv.inspector_title': '단계별 상세 · 포렌식 로그',
      'simv.goto_graph': '자산 그래프에서 보기',
      'simv.goto_events': '원본 로그로 이동',
      'simv.select_step': '왼쪽 스토리보드에서 단계를 클릭하거나 "▶ 리플레이 재생"을 누르면 공격이 어떻게 전개되었는지 상세히 확인할 수 있습니다.',
      'simv.steps_badge': '{n}단계',
      'simv.narrative_fmt': '[{time} UTC] {actor} ({cat}) → {dst} 대상 {action} 수행 ({tactic} · {tech}) · 결과: {outcome}',
      'insp.zone': '네트워크 존',
      'insp.ip': 'IP 주소',
      'insp.fqdn': 'FQDN',
      'insp.vendor': '벤더',
      'insp.exposure': '노출 범위',
      'insp.public': '외부 공개 (인터넷)',
      'insp.hits': '악성 이벤트 수',
      'insp.sources': '로그 소스',
      'insp.inbound': '인바운드 연결',
      'insp.outbound': '아웃바운드 연결',
      'insp.none': '없음',
      'events.timeline_title': '이벤트 타임라인 (정상 vs 악성)',
      'events.benign': '정상',
      'events.stripped': '라벨 제거됨',
      'events.malicious': '악성',
      'events.clear_bucket': '시간 구간 해제',
      'events.filter_all': '전체 이벤트',
      'events.filter_malicious': '악성만 보기',
      'events.filter_benign': '정상만 보기',
      'events.filter_all_sources': '전체 로그 소스',
      'events.filter_all_sev': '전체 심각도',
      'sev.critical': '치명적 (Critical)',
      'sev.high': '높음 (High)',
      'sev.medium': '중간 (Medium)',
      'sev.low': '낮음 (Low)',
      'sev.info': '정보 (Info)',
      'events.search_ph': 'IP, 액터, 액션, 명령어, MITRE 기법 검색…',
      'events.col_time': '시간 (UTC)',
      'events.col_source': '소스',
      'events.col_severity': '심각도',
      'events.col_actor': '액터',
      'events.col_action': '액션',
      'events.col_target': '대상',
      'events.col_gt': '라벨',
      'events.record_title': '이벤트 원본 페이로드',
      'events.copy': '복사',
      'events.copied': '복사됨',
      'events.select_row': '이벤트 행을 선택하면 직렬화된 원본 로그가 표시됩니다.',
      'events.no_match': '필터 조건에 일치하는 이벤트가 없습니다.',
      'events.matching': '{n}건 일치',
      'events.matching_top': '{n}건 일치 (상위 250건 표시)',
      'events.capped': '생성된 {total}건 중 미리보기 {shown}건만 표시됩니다 (전체 로그는 내보내기 사용).',
      'events.stripped_note': '정답 라벨이 제거되었습니다(strip_labels=true). 이벤트 배지가 STRIPPED로 표시됩니다.',
      'mitre.title': 'MITRE ATT&CK 전술 · 기법 커버리지',
      'mitre.low': '1–2건',
      'mitre.med': '3–6건',
      'mitre.high': '7건 이상',
      'mitre.empty': '현재 시뮬레이션에서 관측된 MITRE ATT&CK 기법이 없습니다.',
      'bench.rules_title': 'Sigma 탐지 규칙 (YAML)',
      'bench.evaluate': '규칙 평가 실행',
      'bench.precision': '정밀도 (Precision)',
      'bench.recall': '재현율 (Recall)',
      'bench.f1': 'F1 점수',
      'bench.mttd': '평균 탐지시간',
      'bench.campaigns': '탐지 캠페인',
      'bench.kc': '킬체인 커버리지',
      'bench.per_rule': '규칙별 성능 지표',
      'bench.col_rule': '규칙 ID',
      'bench.col_level': '등급',
      'bench.kc_campaigns': '킬체인 공격 캠페인',
      'bench.col_scenario': '시나리오',
      'bench.col_actor': '공격자',
      'bench.col_steps': '단계',
      'bench.col_status': '상태',
      'bench.no_rules': '평가된 규칙 지표가 없습니다.',
      'bench.no_campaigns': '시뮬레이션 구간 내 공격 캠페인이 없습니다.',
      'scope.arch_title': '대상 아키텍처 명세',
      'scope.new_topo_btn': '✨ 새 토폴로지 만들기 (AI)',
      'scope.gen_title': '✨ AI(LLM)로 새 토폴로지 만들기',
      'scope.gen_hint': '원하는 서비스, 클라우드, 네트워크 구성, 보안 솔루션을 자연어로 설명하면 AI가 깔끔한 YAML 토폴로지를 자동 생성합니다 (LLM 키가 없으면 규칙 엔진으로 자동 생성).',
      'scope.gen_ph': '예: AWS 기반 핀테크 결제 플랫폼. 앞단에 WAF와 ALB가 있고 내부 EKS, PostgreSQL RDS, S3를 쓰며 임직원은 Okta SSO와 VPN, CrowdStrike EDR, Splunk SIEM을 사용해.',
      'scope.gen_run': 'YAML 자동 생성',
      'scope.gen_running': '생성 중…',
      'scope.gen_done_llm': 'LLM 생성 완료 · 자산 {comps}개 · 연결 {edges}개',
      'scope.gen_done_rule': '규칙 엔진 생성 완료 · 자산 {comps}개 · 연결 {edges}개',
      'scope.gen_empty_err': '만들고 싶은 인프라 설명을 먼저 입력해 주세요.',
      'scope.tpl_fintech': '핀테크 결제 SaaS',
      'scope.tpl_hospital': '병원 EMR 인프라',
      'scope.tpl_startup': 'K8s 스타트업 웹',
      'scope.next_steps_label': '✓ 1단계(토폴로지 생성) 완료! 다음 단계를 선택하세요:',
      'scope.next_ai_sc': '2단계: ✨ AI 공격 시나리오 만들기',
      'scope.next_auto_sc': '2단계: 내장 시나리오 자동 선택',
      'scope.next_run_sim': '▶ 바로 시뮬레이션 실행',
      'scope.new_sc_btn': '✨ AI 공격 시나리오',
      'scope.sc_gen_title': '✨ AI(LLM)로 맞춤형 공격 시나리오 만들기',
      'scope.sc_gen_hint': '현재 토폴로지를 대상으로 실행할 공격 흐름을 자연어로 설명하세요. 진입점·경로 도달성·OS 불변식 검증을 통과한 체인만 적용됩니다.',
      'scope.sc_gen_ph': '예: 외부 공격자가 API Gateway SSRF를 악용해 IAM 권한을 탈취하고 S3 버킷 데이터를 유출하는 시나리오.',
      'scope.sc_gen_run': '생성 및 검증',
      'scope.sc_gen_running': '생성 및 검증 중…',
      'scope.sc_gen_empty_err': '생성할 공격 시나리오 설명을 먼저 입력해 주세요.',
      'scope.sc_active': 'AI 커스텀 시나리오 적용 중: {id} ({steps}단계)',
      'verify.passed': '✓ 불변식 검증 통과 ({passed}/{total})',
      'verify.passed_warn': '⚠ 검증 통과 · 권고 {warns}건 ({passed}/{total})',
      'verify.failed': '✕ 검증 실패 ({errs}건 오류)',
      'verify.sim_pill': '✓ 검증 완료 · 구조 {tp}/{tt} · 공격 {ap}/{at}',
      'verify.sim_pill_warn': '⚠ 보안 권고 · 구조 {tp}/{tt} · 공격 {ap}/{at}',
      'verify.repaired_note': '자동 보정됨 (LLM {attempts}회): ',
      'llm.open_title': '클릭하여 규칙 모드 / 로컬 Ollama / 외부 API 전환',
      'llm.modal_title': 'AI / LLM 엔진 실시간 설정',
      'llm.modal_hint': '서버 재시작 없이 오프라인 규칙 모드, 무료 로컬 Ollama, 또는 Gemini/OpenAI API로 즉시 전환합니다.',
      'llm.mode_rule': '규칙 모드',
      'llm.mode_ollama': '로컬 Ollama',
      'llm.mode_api': '외부 API (전체 지원)',
      'llm.provider': 'LLM 서비스 제공자',
      'llm.endpoint_url': 'API 엔드포인트 URL',
      'llm.rule_desc': '100% 오프라인 결정론적 엔진입니다. 지연 시간 0, API 비용 0원.',
      'llm.select_model': '로컬 모델 (선택 또는 직접 입력)',
      'llm.base_url': '로컬 엔드포인트 URL',
      'llm.refresh_models': '↻ 목록 새로고침',
      'llm.api_key': 'API 키 (메모리에만 임시 보관)',
      'llm.model_name': '모델 이름',
      'llm.cancel': '취소',
      'llm.apply': '즉시 적용',
      'llm.applying': '적용 중…',
      'llm.ollama_ok': '로컬 Ollama 연결됨 (설치된 모델 {n}개)',
      'llm.ollama_none': '로컬 Ollama(11434)가 감지되지 않았습니다',
      'ratio.benign': '0% 정상 전용',
      'ratio.prod': '2% 실운영 기준',
      'ratio.drill': '5% 탐지 훈련',
      'ratio.redteam': '15% 레드팀 집중',
      'scope.input_format': '입력 형식',
      'fmt.auto': '자동 감지',
      'fmt.topology': '토폴로지 (YAML / JSON)',
      'fmt.terraform': 'Terraform HCL / Plan',
      'fmt.kubernetes': 'Kubernetes YAML',
      'fmt.docker_compose': 'Docker Compose',
      'fmt.natural_language': '자연어 설명 (한국어/영어)',
      'scope.editor_label': '토폴로지 / IaC / 자연어 편집기',
      'scope.editor_ph': 'YAML, Terraform HCL, Kubernetes 매니페스트, Docker Compose 또는 한국어 인프라 설명을 입력하세요…',
      'scope.params_title': '규모 · 시뮬레이션 파라미터',
      'scope.scale_preset': '규모 프리셋',
      'scope.total_actors': '총 액터 수 직접 지정',
      'scope.total_actors_ph': '자동 (프리셋)',
      'scope.threat_ratio': '위협 액터 비율',
      'scope.window': '시뮬레이션 시간 (분)',
      'scope.events_per_actor': '액터당 이벤트 수',
      'scope.seed': '난수 시드',
      'scope.export_format': '로그 출력 포맷',
      'scope.ui_cap': '화면 표시 최대 건수',
      'scope.strip_labels': '정답(Ground-Truth) 라벨 제거',
      'scope.use_llm': 'LLM 설정 시 사용',
      'scope.scenario_title': 'MITRE ATT&CK 시나리오 매트릭스',
      'scope.auto_select': '자동 선택',
      'scope.clear_select': '초기화',
      'scope.scenario_auto_badge': '자동 배정',
      'scope.scenario_selected_badge': '{n}개 선택됨',
      'scope.scenario_hint': '선택하지 않으면 토폴로지에 맞는 공격 시나리오가 자동 배정되며, 특정 공격 체인을 고정할 수도 있습니다.',
      'err.no_arch': '아키텍처 명세 또는 자연어 설명을 먼저 입력해 주세요.',
      'err.no_bench': '벤치마크를 실행하려면 아키텍처 입력과 Sigma 규칙 YAML이 모두 필요합니다.',
      'err.no_export': '내보내기 전에 아키텍처 명세를 입력해 주세요.',
    },
    ja: {
      'brand.sub': 'テレメトリ・アクター運用',
      'nav.group.ops': 'オペレーション',
      'nav.group.workspace': 'ワークスペース',
      'nav.dashboard': 'ダッシュボード',
      'nav.simulation': 'シミュレーション',
      'nav.graph': '資産グラフ',
      'nav.events': 'イベント・通信',
      'nav.mitre': 'MITRE マトリクス',
      'nav.benchmark': 'Sigma ベンチマーク',
      'nav.scope': 'トポロジ・設定',
      'theme.light': 'テーマ: ライト',
      'theme.dark': 'テーマ: ダーク',
      'health.connecting': '接続中...',
      'health.offline': 'API オフライン',
      'health.rule_mode': 'API v{ver} · ルールモード',
      'health.llm_mode': 'API v{ver} · {model}',
      'cmd.trigger': 'ビュー・資産・プリセットを検索…',
      'cmd.trigger_title': 'コマンドパレットを開く',
      'cmd.modal_ph': 'ビュー、コンポーネントID、プリセット、コマンドを入力…',
      'cmd.no_matches': '一致するコマンドまたは資産がありません。',
      'action.predict': 'アクター予測',
      'action.simulate': 'シミュレーション実行',
      'action.simulating': '実行中…',
      'action.benchmark': 'ベンチマーク',
      'action.export': 'エクスポート',
      'help.btn': 'ヘルプ',
      'help.btn_title': 'インタラクティブガイドを開始',
      'tour.skip': 'スキップ',
      'tour.prev': '前へ',
      'tour.next': '次へ →',
      'tour.finish': '始める ✓',
      'mitre.intro': '各列は攻撃者の目的(戦術: Tactic)、各カードは具体的な攻撃手法(Technique)です。カードをクリックすると解説と該当ログを確認できます。',
      'mitre.inspect_events': '攻撃ログを表示 →',
      'tip.input_format': '入力形式を指定します。自動判定にすると YAML / Terraform / K8s / 自然言語を自動で判別します。',
      'tip.arch_input': 'インフラ構成(YAML, .tf, K8s, Compose)または自然言語の説明を入力します。',
      'tip.scale_preset': '組織規模プリセットです (tiny: 20 〜 enterprise: 5,000 アクター)。',
      'tip.total_actors': '空欄ならプリセットを使用し、数値を入力すると総アクター数を直接指定します。',
      'tip.threat_ratio': '全アクターに対する攻撃者/侵害端末の割合(%)です。0%は正常ログのみ生成します。',
      'tip.window': 'ログを分布させるシミュレーション期間(分)です。',
      'tip.events_per_actor': '1アクターあたりに生成する平均ベースラインログ件数です。',
      'tip.seed': '再現性のための乱数シードです。同じシードなら毎回同一のログを生成します。',
      'tip.export_format': 'プレビューおよびエクスポート出力のログ形式です (JSON, OCSF, Syslog, CEF, CloudTrail 等)。',
      'tip.ui_cap': 'ブラウザ上に表示する最大件数です(エクスポート時は全件出力されます)。',
      'tip.strip_labels': '悪性/攻撃者の正解ラベルを除去し、本番環境と同様の未ラベルログを出力します。',
      'tip.use_llm': 'LLMが設定されている場合に使用し、未設定時は自動でルールエンジンへフォールバックします。',
      'sim.step1': '1. トポロジ解析',
      'sim.step2': '2. アクター予測',
      'sim.step3': '3. 攻撃チェーン実行',
      'sim.step4': '4. テレメトリ生成',
      'sim.phase1': 'インフラ構成とセキュリティ境界を解析中…',
      'sim.phase2': 'ユーザー・システム・脅威アクターを予測中…',
      'sim.phase3': 'MITRE ATT&CK 攻撃チェーン実行とログ生成中…',
      'sim.phase4': 'シミュレーション完了 — テレメトリを更新しました',
      'sim.ticker_init': 'ArchSim シミュレーションエンジンを初期化中…',
      'sim.ticker_parsed': 'トポロジ読込完了: {zones} ゾーン · {comps} コンポーネント',
      'sim.ticker_actors': 'アクター予測完了: 合計 {actors} ({threats} 脅威アクター)',
      'sim.ticker_done': '{events} 件生成 (悪性 {mal} 件, 正常 {ben} 件) · MITRE {techs} 手法',
      'kpi.actors': '予測アクター数',
      'kpi.actors_sub': '脅威: {threat} | 正常: {base}',
      'kpi.events': '生成イベント数',
      'kpi.events_sub': '悪性: {mal} | 正常: {ben}',
      'kpi.sources': '資産・ログソース',
      'kpi.sources_sub': 'コンポーネント: {comps} | ゾーン: {zones}',
      'kpi.mitre': 'MITRE ATT&CK',
      'kpi.mitre_observed': 'シミュレーションで観測',
      'kpi.mitre_covered': '検知カバー: {cov}/{tot}',
      'kpi.sigma': 'Sigma 検知性能',
      'kpi.sigma_sub': 'Sigma ベンチマークを実行',
      'context.pill': '{name} · {scale} · 脅威 {ratio}%',
      'dash.severity': 'テレメトリ深刻度分布',
      'dash.total_events': '合計 {n} 件',
      'dash.severity_empty': 'シミュレーションを実行すると深刻度分布が表示されます。',
      'dash.feed': 'ライブテレメトリ・攻撃フィード',
      'dash.feed_empty': 'イベントがありません。シミュレーション実行をクリックしてください。',
      'dash.inspect_all': 'すべて表示 →',
      'dash.cohorts': 'アクター構成',
      'dash.cohorts_empty': '予測されたアクターがありません。',
      'dash.logsources': 'ログソース別内訳',
      'dash.logsources_empty': 'シミュレーションを実行するとログソース別内訳が表示されます。',
      'graph.title': 'インフラ資産トポロジグラフ',
      'graph.hint': 'ノードをドラッグ · 背景ドラッグで移動 · スクロールで拡大縮小',
      'graph.replay': '▶ 攻撃経路再生',
      'graph.replaying': '● 再生中…',
      'graph.pb_origin': '攻撃開始',
      'graph.pb_same_host': '(同一資産内)',
      'graph.pb_no_attack': 'このシミュレーションに攻撃イベントはありません。',
      'graph.all_zones': '全ゾーン',
      'graph.lane.external': '外部境界 · ネットワーク機器',
      'graph.lane.dmz': 'DMZ · 公開サービス',
      'graph.lane.internal_app': '内部 · アプリ/端末',
      'graph.lane.internal_data': '内部 · データ/制御',
      'graph.role.net': 'NET ネットワーク機器',
      'graph.role.srv': 'SRV サーバ/基盤',
      'graph.role.end': 'END 端末',
      'graph.role.data': 'DATA データ',
      'graph.role.sec': 'SEC 認証/運用',
      'graph.role.atk': '攻撃検知',
      'graph.inspector': '資産インスペクタ',
      'graph.inspector_empty': 'ノードをクリックすると機器種別、規模台数、ゾーン、IP、FQDN、ログソース、攻撃ヒット数を確認できます。',
      'insp.comp_id': 'コンポーネントID',
      'insp.role': '機器ロール',
      'insp.fleet': 'プロビジョニング台数',
      'insp.fleet_val': '{n}台 ({preset})',
      'insp.type': '資産タイプ',
      'simv.scale': '規模・期間',
      'simv.fleet': 'プロビジョニング資産数',
      'simv.campaigns': '攻撃キャンペーン',
      'simv.verify': '不変条件検証',
      'simv.play': '▶ リプレイ再生',
      'simv.pause': '⏸ 一時停止',
      'simv.campaign_label': 'キャンペーン:',
      'simv.empty_hint': 'シミュレーションを実行すると、時系列の攻撃ストーリーボードと詳細ログを確認できます。',
      'simv.no_campaigns': '今回の実行には攻撃キャンペーンがありません（脅威比率0%またはラベル除去）。',
      'simv.stripped_note': '正解ラベル除去が有効なため、キャンペーンリプレイは非表示です。',
      'simv.storyboard_title': '時系列キルチェーン・ストーリーボード',
      'simv.inspector_title': 'ステップ詳細・テレメトリ',
      'simv.goto_graph': '資産グラフで表示',
      'simv.goto_events': '生ログを開く',
      'simv.select_step': '左のステップを選択するか「▶ リプレイ再生」を押して詳細を確認してください。',
      'simv.steps_badge': '{n}ステップ',
      'simv.narrative_fmt': '[{time} UTC] {actor} ({cat}) → {dst} に対し {action} ({tactic} · {tech}) · 結果: {outcome}',
      'insp.zone': 'ネットワークゾーン',
      'insp.ip': 'IPアドレス',
      'insp.fqdn': 'FQDN',
      'insp.vendor': 'ベンダー',
      'insp.exposure': '公開範囲',
      'insp.public': 'パブリック (インターネット)',
      'insp.hits': '悪性ヒット数',
      'insp.sources': 'ログソース',
      'insp.inbound': 'インバウンド',
      'insp.outbound': 'アウトバウンド',
      'insp.none': 'なし',
      'events.timeline_title': 'イベントタイムライン (正常 vs 悪性)',
      'events.benign': '正常',
      'events.stripped': 'ラベル除去',
      'events.malicious': '悪性',
      'events.clear_bucket': '時間帯フィルタ解除',
      'events.filter_all': 'すべてのイベント',
      'events.filter_malicious': '悪性のみ',
      'events.filter_benign': '正常のみ',
      'events.filter_all_sources': '全ログソース',
      'events.filter_all_sev': '全深刻度',
      'sev.critical': '緊急 (Critical)',
      'sev.high': '高 (High)',
      'sev.medium': '中 (Medium)',
      'sev.low': '低 (Low)',
      'sev.info': '情報 (Info)',
      'events.search_ph': 'IP、アクター、アクション、コマンド、MITRE で検索…',
      'events.col_time': '時刻 (UTC)',
      'events.col_source': 'ソース',
      'events.col_severity': '深刻度',
      'events.col_actor': 'アクター',
      'events.col_action': 'アクション',
      'events.col_target': '対象',
      'events.col_gt': 'ラベル',
      'events.record_title': 'イベント詳細',
      'events.copy': 'コピー',
      'events.copied': 'コピー済',
      'events.select_row': '行を選択するとシリアライズされたペイロードが表示されます。',
      'events.no_match': '条件に一致するイベントがありません。',
      'events.matching': '{n} 件一致',
      'events.matching_top': '{n} 件一致 (上位250件)',
      'events.capped': '生成された {total} 件中 {shown} 件をプレビュー表示中（全件はエクスポートを使用）。',
      'events.stripped_note': '正解ラベルが除去されています (strip_labels=true)。',
      'mitre.title': 'MITRE ATT&CK 戦術・手法カバレッジ',
      'mitre.low': '1–2 件',
      'mitre.med': '3–6 件',
      'mitre.high': '7 件以上',
      'mitre.empty': '現在のシミュレーションで観測された MITRE ATT&CK 手法はありません。',
      'bench.rules_title': 'Sigma 検知ルール (YAML)',
      'bench.evaluate': 'ルール評価',
      'bench.precision': '適合率',
      'bench.recall': '再現率',
      'bench.f1': 'F1 スコア',
      'bench.mttd': '平均検知時間',
      'bench.campaigns': '検知キャンペーン',
      'bench.kc': 'キルチェーン率',
      'bench.per_rule': 'ルール別メトリクス',
      'bench.col_rule': 'ルールID',
      'bench.col_level': 'レベル',
      'bench.kc_campaigns': 'キルチェーン・キャンペーン',
      'bench.col_scenario': 'シナリオ',
      'bench.col_actor': '攻撃者',
      'bench.col_steps': 'ステップ',
      'bench.col_status': '状態',
      'bench.no_rules': '評価済みルールがありません。',
      'bench.no_campaigns': 'シミュレーション範囲内に攻撃キャンペーンがありません。',
      'scope.arch_title': '対象アーキテクチャ仕様',
      'scope.new_topo_btn': '✨ 新規トポロジ作成 (AI)',
      'scope.gen_title': '✨ AI (LLM) で新規トポロジを作成',
      'scope.gen_hint': 'サービス構成やセキュリティ製品を自然言語で入力すると、AIがYAMLトポロジを自動生成します（LLM未設定時はルールエンジンで生成）。',
      'scope.gen_ph': '例: AWS上にWAFとALB、内部EKS、PostgreSQL RDS、S3、Okta SSO、VPN、CrowdStrike EDR、Splunk SIEMを備えた決済サービス。',
      'scope.gen_run': 'YAML を生成',
      'scope.gen_running': '生成中…',
      'scope.gen_done_llm': 'LLM生成完了 · 資産 {comps} · 接続 {edges}',
      'scope.gen_done_rule': 'ルール生成完了 · 資産 {comps} · 接続 {edges}',
      'scope.gen_empty_err': '作成したいインフラの説明を入力してください。',
      'scope.tpl_fintech': 'フィンテック決済',
      'scope.tpl_hospital': '病院 EMR 基盤',
      'scope.tpl_startup': 'K8s スタートアップ',
      'scope.next_steps_label': '✓ ステップ1（トポロジ作成）完了！次のステップを選択してください:',
      'scope.next_ai_sc': 'ステップ2: ✨ AI シナリオ作成',
      'scope.next_auto_sc': 'ステップ2: 内蔵シナリオ自動選択',
      'scope.next_run_sim': '▶ 今すぐシミュレーション実行',
      'ratio.benign': '0% 正常のみ',
      'ratio.prod': '2% 本番運用基準',
      'ratio.drill': '5% 検知訓練',
      'ratio.redteam': '15% レッドチーム',
      'scope.input_format': '入力形式',
      'fmt.auto': '自動判定',
      'fmt.topology': 'トポロジ (YAML / JSON)',
      'fmt.terraform': 'Terraform HCL / Plan',
      'fmt.kubernetes': 'Kubernetes YAML',
      'fmt.docker_compose': 'Docker Compose',
      'fmt.natural_language': '自然言語 (KR/EN)',
      'scope.editor_label': 'トポロジ / IaC / プロンプト編集',
      'scope.editor_ph': 'YAML、Terraform HCL、Kubernetes マニフェスト、Docker Compose、または自然言語を入力…',
      'scope.params_title': '規模・シミュレーション設定',
      'scope.scale_preset': '規模プリセット',
      'scope.total_actors': '総アクター数指定',
      'scope.total_actors_ph': '自動 (プリセット)',
      'scope.threat_ratio': '脅威アクター比率',
      'scope.window': '期間 (分)',
      'scope.events_per_actor': 'イベント数 / アクター',
      'scope.seed': 'シード値',
      'scope.export_format': '出力フォーマット',
      'scope.ui_cap': 'UI表示上限',
      'scope.strip_labels': '正解ラベルを除去',
      'scope.use_llm': '設定済みの場合はLLMを使用',
      'scope.scenario_title': 'MITRE ATT&CK シナリオ一覧',
      'scope.auto_select': '自動選択',
      'scope.clear_select': 'クリア',
      'scope.scenario_auto_badge': '自動割当',
      'scope.scenario_selected_badge': '{n} 件選択中',
      'scope.scenario_hint': '未選択時はトポロジに応じて自動割当されます。特定の攻撃チェーンを固定することも可能です。',
      'scope.new_sc_btn': '✨ AI シナリオ',
      'scope.sc_gen_title': '✨ AI (LLM) でカスタム攻撃シナリオを作成',
      'scope.sc_gen_hint': '現在のトポロジに対する攻撃シナリオを自然言語で入力してください。侵入経路・到達性・OS整合性を検証します。',
      'scope.sc_gen_ph': '例: 外部攻撃者が API Gateway の SSRF で IAM 認証情報を奪取し S3 からデータを持ち出す。',
      'scope.sc_gen_run': '生成・検証',
      'scope.sc_gen_running': '生成・検証中…',
      'scope.sc_gen_empty_err': '攻撃シナリオの説明を入力してください。',
      'scope.sc_active': 'AI カスタムシナリオ有効: {id} ({steps} ステップ)',
      'verify.passed': '✓ 検証通過 ({passed}/{total})',
      'verify.passed_warn': '⚠ 検証通過 · 勧告 {warns}件 ({passed}/{total})',
      'verify.failed': '✕ 検証失敗 ({errs}件)',
      'verify.sim_pill': '✓ 検証済 · 構成 {tp}/{tt} · 攻撃 {ap}/{at}',
      'verify.sim_pill_warn': '⚠ 勧告あり · 構成 {tp}/{tt} · 攻撃 {ap}/{at}',
      'verify.repaired_note': '自動修正済 (LLM {attempts}回): ',
      'llm.open_title': 'クリックしてルール / ローカル Ollama / API を切替',
      'llm.modal_title': 'AI / LLM エンジン設定',
      'llm.modal_hint': 'サーバー再起動なしでルールモード、ローカル Ollama、Gemini/OpenAI API を即時切替できます。',
      'llm.mode_rule': 'ルールモード',
      'llm.mode_ollama': 'Ollama',
      'llm.mode_api': '外部 API (全対応)',
      'llm.provider': 'LLM プロバイダー',
      'llm.endpoint_url': 'API エンドポイント URL',
      'llm.rule_desc': '100% オフライン決定論エンジン。待機時間・APIコスト 0。',
      'llm.select_model': 'ローカルモデル (選択または直接入力)',
      'llm.base_url': 'ローカルエンドポイント URL',
      'llm.refresh_models': '↻ 更新',
      'llm.api_key': 'API キー (メモリ内のみ保持)',
      'llm.model_name': 'モデル名',
      'llm.cancel': 'キャンセル',
      'llm.apply': '即時適用',
      'llm.applying': '適用中…',
      'llm.ollama_ok': 'Ollama 検出済 ({n} モデル利用可能)',
      'llm.ollama_none': 'Ollama (11434) が検出されませんでした',
      'err.no_arch': 'アーキテクチャ仕様または自然言語を入力してください。',
      'err.no_bench': 'ベンチマークにはアーキテクチャ入力と Sigma ルール YAML の両方が必要です。',
      'err.no_export': 'エクスポート前にアーキテクチャ仕様を入力してください。',
    },
  };

  const EXT_BY_FORMAT = {
    json: '.json',
    ndjson: '.ndjson',
    ocsf: '.ocsf.ndjson',
    syslog: '.syslog.log',
    cef: '.cef.log',
    cloudtrail: '.cloudtrail.ndjson',
    okta: '.okta.ndjson',
    crowdstrike: '.falcon.ndjson',
    native: '.native.ndjson',
  };

  const state = {
    catalog: null,
    examples: [],
    selectedScenarios: new Set(),
    architecture: null,
    fleet: null,
    campaigns: [],
    campaignsStripped: false,
    simCampaignIdx: 0,
    simStepIdx: 0,
    simPlaying: false,
    simPlayTimer: null,
    cohorts: [],
    summary: null,
    events: [],
    exportFormat: 'json',
    labelsStripped: false,
    eventsTruncated: false,
    lastRunConfig: null,
    runSeq: 0,
    activeAbort: null,
    benchmark: null,
    selectedNodeId: null,
    selectedZoneFilter: 'all',
    selectedBucketIdx: null,
    selectedEventIdx: null,
    selectedMitreTech: null,
    tourActive: false,
    tourStepIdx: 0,
    topoZoom: 1.0,
    topoTx: 0,
    topoTy: 0,
    topoNodePos: new Map(),
    topoEdgesMeta: [],
    topoNeedsFit: true,
    topoMinimapBounds: null,
    minimapFrozenBounds: null,
    topoSuppressClick: false,
    cmdSelectedIdx: 0,
    timelineBuckets: [],
    filteredIndices: [],
    activeView: 'dashboard',
    theme: 'light',
    lang: 'en',
    health: null,
    simHudTimer: null,
    topoFlowAnimId: null,
    topoFlowPending: false,
    pbSteps: [],
    pbIdx: -1,
    pbPaused: false,
    pbTimer: null,
    customScenarioYaml: null,
    customScenarioId: null,
    customScenarioSteps: 0,
    lastSimVerify: null,
    lastTopoVerify: null,
    lastScVerify: null,
    llmModalMode: 'rule',
  };

  const $ = (id) => document.getElementById(id);

  function t(key, vars = null) {
    const dict = I18N[state.lang] || I18N.en;
    let str = dict[key] !== undefined ? dict[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
    if (vars) {
      for (const [k, v] of Object.entries(vars)) {
        str = str.replace(new RegExp(`\\{${k}\\}`, 'g'), String(v));
      }
    }
    return str;
  }

  function renderBreadcrumb(viewName) {
    const isWorkspace = viewName === 'scope';
    const group = isWorkspace ? t('nav.group.workspace') : t('nav.group.ops');
    const title = t(`nav.${viewName}`);
    $('view-breadcrumb').innerHTML = `${escapeHtml(group)} / <strong>${escapeHtml(title)}</strong>`;
  }

  function renderHealthPill() {
    if (!state.health) return;
    $('health-text').textContent = state.health.llm_enabled
      ? t('health.llm_mode', { ver: state.health.version, model: state.health.llm_model })
      : t('health.rule_mode', { ver: state.health.version });
  }

  function applyLanguage(lang, persist = false) {
    state.lang = I18N[lang] ? lang : 'en';
    document.documentElement.lang = state.lang;
    document.querySelectorAll('.lang-btn[data-lang]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-lang') === state.lang);
    });
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key) el.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const key = el.getAttribute('data-i18n-placeholder');
      if (key) el.setAttribute('placeholder', t(key));
    });
    document.querySelectorAll('[data-i18n-title]').forEach((el) => {
      const key = el.getAttribute('data-i18n-title');
      if (key) el.setAttribute('title', t(key));
    });
    document.querySelectorAll('[data-i18n-tip]').forEach((el) => {
      const key = el.getAttribute('data-i18n-tip');
      if (key) el.setAttribute('data-tip', t(key));
    });
    $('theme-label').textContent = state.theme === 'dark' ? t('theme.dark') : t('theme.light');
    renderBreadcrumb(state.activeView);
    renderHealthPill();
    updateKPIs();
    updateEventsStatusNote();
    renderSeverityStrip();
    renderActivityFeed();
    renderCohortAndSourceBars();
    renderSimulationStudio();
    renderZoneFilters();
    renderTopology({ resetLayout: false, fit: false });
    renderNodeInspector();
    populateSourceFilter();
    renderEventTable();
    renderMitreHeatmap();
    updateScenarioBadge();
    renderVerifyStrip($('topo-verify-badge'), state.lastTopoVerify);
    renderVerifyStrip($('sc-verify-badge'), state.lastScVerify);
    renderCustomScenarioBar();
    renderSimVerifyPill(state.lastSimVerify);
    if (state.tourActive) renderTourStep();
    if (state.selectedEventIdx === null) {
      $('event-detail-pre').textContent = t('events.select_row');
    }
    if (persist) {
      try {
        localStorage.setItem('archsim.lang', state.lang);
      } catch (_) {
        // ignore storage errors
      }
    }
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showError(msg) {
    $('error-message').textContent = msg;
    $('error-banner').classList.remove('hidden');
  }

  function clearError() {
    $('error-banner').classList.add('hidden');
    $('error-message').textContent = '';
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body && body.detail) {
          detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
        }
      } catch (_) {
        // Ignore parse failure on error body
      }
      throw new Error(detail);
    }
    return res.json();
  }

  function setBusy(busy, isSimulating = false) {
    ['btn-predict', 'btn-simulate', 'btn-download'].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = busy;
    });
    const spinner = $('btn-simulate-spinner');
    const simLabel = $('btn-simulate-label');
    if (spinner) spinner.classList.toggle('hidden', !(busy && isSimulating));
    if (simLabel) simLabel.textContent = busy && isSimulating ? t('action.simulating') : t('action.simulate');
  }

  function switchView(viewName) {
    if (!VIEW_BREADCRUMBS[viewName]) return;
    state.activeView = viewName;
    renderBreadcrumb(viewName);

    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
    document.querySelectorAll('.view-pane').forEach((pane) => {
      pane.classList.toggle('active', pane.id === `view-${viewName}`);
    });
    if (viewName === 'graph') {
      requestAnimationFrame(() => {
        if (state.topoNeedsFit) {
          state.topoNeedsFit = false;
          fitTopologyView();
        } else {
          applyTopologyTransform();
        }
        if (state.topoFlowPending) {
          state.topoFlowPending = false;
          playTopologyFlowAnimation();
        }
      });
    }
  }

  function clampInt(raw, min, max, fallback) {
    const n = parseInt(String(raw ?? '').trim(), 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
  }

  function clampFloat(raw, min, max, fallback) {
    const n = parseFloat(String(raw ?? '').trim());
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
  }

  function startRun() {
    if (state.activeAbort) {
      try {
        state.activeAbort.abort();
      } catch (_) {
        // ignore abort error
      }
    }
    state.runSeq += 1;
    const ctrl = new AbortController();
    state.activeAbort = ctrl;
    return { seq: state.runSeq, signal: ctrl.signal };
  }

  function isAbortError(err) {
    return Boolean(err && (err.name === 'AbortError' || String(err.message || '').includes('aborted')));
  }

  function buildScalePayload() {
    const rawTotal = $('total-actors').value.trim();
    const totalActors = rawTotal ? clampInt(rawTotal, 1, 50000, 1) : null;
    const threatRatio = clampFloat($('threat-ratio').value, 0, 50, 2) / 100;
    const durationMin = clampInt($('duration-min').value || '60', 1, 10080, 60);
    const eventsPerActor = clampFloat($('events-per-actor').value || '4', 0.5, 500, 4);
    const seed = clampInt($('seed-input').value || '42', -2147483648, 2147483647, 42);

    const scenarios = new Set(state.selectedScenarios);
    if (state.customScenarioId) {
      scenarios.add(state.customScenarioId);
    }

    return {
      preset: $('scale-preset').value || 'tiny',
      total_actors: totalActors,
      threat_ratio: threatRatio,
      attack_scenarios: Array.from(scenarios),
      duration_minutes: durationMin,
      events_per_actor: eventsPerActor,
      seed,
    };
  }

  function splitCefHeader(line) {
    const fields = [];
    let cur = '';
    let escaped = false;
    let pushedTail = false;
    for (let i = 0; i < line.length; i++) {
      if (fields.length === 7) {
        fields.push(line.slice(i));
        pushedTail = true;
        break;
      }
      const ch = line[i];
      if (escaped) {
        cur += ch;
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '|') {
        fields.push(cur);
        cur = '';
        continue;
      }
      cur += ch;
    }
    if (!pushedTail) fields.push(cur);
    return fields;
  }

  function parseCefExtensions(extStr) {
    const out = {};
    const keyRe = /(?:^|\s)([A-Za-z0-9_.-]+)=/g;
    const hits = [];
    let m;
    while ((m = keyRe.exec(extStr)) !== null) {
      hits.push({ key: m[1], valStart: m.index + m[0].length, keyStart: m.index });
    }
    for (let i = 0; i < hits.length; i++) {
      const valEnd = i + 1 < hits.length ? hits[i + 1].keyStart : extStr.length;
      const rawVal = extStr.slice(hits[i].valStart, valEnd).trim();
      out[hits[i].key] = rawVal.replace(/\\([=\\])/g, '$1');
    }
    return out;
  }

  function mapCefSeverity(rawSev) {
    const n = Number(rawSev);
    if (!Number.isFinite(n)) return 'info';
    if (n >= 9) return 'critical';
    if (n >= 7) return 'high';
    if (n >= 5) return 'medium';
    if (n >= 3) return 'low';
    return 'info';
  }

  function mapSyslogPriSeverity(priStr) {
    const pri = parseInt(priStr, 10);
    if (!Number.isFinite(pri)) return 'info';
    const sevCode = pri % 8;
    if (sevCode <= 2) return 'critical';
    if (sevCode === 3) return 'high';
    if (sevCode === 4) return 'medium';
    if (sevCode === 5) return 'low';
    return 'info';
  }

  function parseSyslogLine(raw) {
    const m = raw.match(/^<(\d+)>1\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(.*)$/);
    if (!m) return null;
    const [, pri, tsStr, host, app, msgid, rest] = m;
    let sdPart = '';
    let msgPart = rest;
    if (rest.startsWith('[')) {
      let inQuotes = false;
      let esc = false;
      for (let i = 0; i < rest.length; i++) {
        const c = rest[i];
        if (esc) {
          esc = false;
          continue;
        }
        if (c === '\\') {
          esc = true;
          continue;
        }
        if (c === '"') {
          inQuotes = !inQuotes;
          continue;
        }
        if (c === ']' && !inQuotes) {
          sdPart = rest.slice(1, i);
          msgPart = rest.slice(i + 1).trim();
          break;
        }
      }
    } else if (rest.startsWith('- ')) {
      msgPart = rest.slice(2).trim();
    }
    const sd = {};
    const sdRe = /([A-Za-z0-9_.-]+)="((?:\\.|[^"\\])*)"/g;
    let sm;
    while ((sm = sdRe.exec(sdPart)) !== null) {
      sd[sm[1]] = sm[2].replace(/\\"/g, '"').replace(/\\\]/g, ']').replace(/\\\\/g, '\\');
    }
    const firstWord = msgPart ? msgPart.split(/\s+/)[0] : '';
    return {
      tsStr: tsStr === '-' ? '' : tsStr,
      source: msgid !== '-' ? msgid : app,
      severity: mapSyslogPriSeverity(pri),
      actor: sd.user || sd.actor || '-',
      action: sd.action || firstWord || '-',
      target: host !== '-' ? host : '-',
      mitre: sd.mitre || '',
      gtKnown: !state.labelsStripped,
      isMalicious: Boolean(sd.mitre),
    };
  }

  function extractEventMeta(item, exportFmt, labelsStripped = state.labelsStripped) {
    if (item && typeof item === 'object' && item.__rawLine !== undefined) {
      const raw = String(item.__rawLine);
      if (raw.startsWith('CEF:0|')) {
        const hdr = splitCefHeader(raw);
        const ext = parseCefExtensions(hdr[7] || '');
        const rtMs = Number(ext.rt);
        const tsMs = Number.isFinite(rtMs) ? rtMs : NaN;
        const tsStr = Number.isFinite(tsMs) ? new Date(tsMs).toISOString() : '';
        const mitre = ext.cs6 || '';
        return {
          tsStr,
          tsMs,
          source: hdr[4] || exportFmt,
          severity: mapCefSeverity(hdr[6]),
          actor: ext.suser || ext.suid || '-',
          action: ext.act || hdr[5] || '-',
          target: ext.cs2 || ext.dhost || '-',
          gtKnown: !labelsStripped,
          isMalicious: Boolean(mitre),
          mitre,
          tactic: '',
          searchText: raw.toLowerCase(),
          rawDisplay: raw,
        };
      }
      const sysParsed = parseSyslogLine(raw);
      if (sysParsed) {
        const tsMs = sysParsed.tsStr ? Date.parse(sysParsed.tsStr) : NaN;
        return {
          tsStr: sysParsed.tsStr,
          tsMs,
          source: sysParsed.source,
          severity: sysParsed.severity,
          actor: sysParsed.actor,
          action: sysParsed.action,
          target: sysParsed.target,
          gtKnown: !labelsStripped,
          isMalicious: sysParsed.isMalicious,
          mitre: sysParsed.mitre,
          tactic: '',
          searchText: raw.toLowerCase(),
          rawDisplay: raw,
        };
      }
      const isoMatch = raw.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?/);
      const tsStr = isoMatch ? isoMatch[0] : '';
      const tsMs = tsStr ? Date.parse(tsStr) : NaN;
      return {
        tsStr,
        tsMs,
        source: item.__source || exportFmt,
        severity: item.__severity || 'info',
        actor: item.__actor || '-',
        action: item.__action || raw.slice(0, 48),
        target: item.__target || '-',
        gtKnown: !labelsStripped,
        isMalicious: item.__isMalicious === true,
        mitre: item.__mitre || '',
        tactic: item.__tactic || '',
        searchText: raw.toLowerCase(),
        rawDisplay: raw,
      };
    }

    const obj = item || {};
    let tsStr = '';
    let source = 'event';
    let severity = 'info';
    let actor = '-';
    let action = '-';
    let target = '-';
    let gtKnown = !labelsStripped;
    let isMalicious = false;
    let mitre = '';
    let tactic = '';

    if (obj.event_id && obj.log_source) {
      tsStr = obj.timestamp || '';
      source = obj.log_source;
      severity = String(obj.severity || 'info').toLowerCase();
      actor = obj.username || obj.actor_id || '-';
      action = obj.action || obj.event_type || '-';
      target = obj.dst_component || '-';
      gtKnown = !labelsStripped && Object.prototype.hasOwnProperty.call(obj, 'labels');
      const gt = obj.labels || {};
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.class_uid !== undefined) {
      tsStr = obj.time_dt || '';
      source = obj.metadata?.product?.feature?.name || obj.class_name || 'ocsf';
      severity = String(obj.severity || 'info').toLowerCase().replace('informational', 'info');
      actor = obj.actor?.user?.name || obj.actor?.user?.uid || '-';
      action = obj.type_name || obj.activity_name || '-';
      target = obj.dst_endpoint?.svc_name || obj.dst_endpoint?.hostname || '-';
      const gt = Array.isArray(obj.enrichments)
        ? (obj.enrichments.find((e) => e.name === 'archsim_ground_truth')?.data || {})
        : {};
      gtKnown = !labelsStripped || Array.isArray(obj.enrichments);
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.eventVersion) {
      tsStr = obj.eventTime || '';
      source = obj.eventSource || 'cloudtrail';
      severity = obj.errorCode ? 'high' : 'info';
      actor = obj.userIdentity?.userName || obj.userIdentity?.principalId || '-';
      action = obj.eventName || '-';
      target =
        obj.requestParameters?.targetComponent ||
        obj.requestParameters?.bucketName ||
        obj.requestParameters?.role_arn ||
        obj.requestParameters?.resource_arn ||
        obj.awsRegion ||
        '-';
      const gt = obj.archsim_ground_truth || {};
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.uuid && obj.eventType) {
      tsStr = obj.published || '';
      source = 'idp_auth';
      severity = String(obj.severity || 'INFO').toLowerCase().replace('warn', 'medium').replace('error', 'high');
      actor = obj.actor?.alternateId || obj.actor?.displayName || '-';
      action = obj.eventType || '-';
      target = obj.target?.[0]?.id || obj.target?.[0]?.displayName || '-';
      const gt = obj.archsim_ground_truth || {};
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.event_simpleName) {
      const ms = Number(obj.timestamp);
      tsStr = Number.isFinite(ms) ? new Date(ms).toISOString() : '';
      const simpleToSource = {
        ProcessRollup2: 'edr_process',
        FileWritten: 'edr_file',
        FileOpenInfo: 'edr_file',
        NetworkConnectIP4: 'edr_network',
        DnsRequest: 'edr_dns',
      };
      source = simpleToSource[obj.event_simpleName] || obj.event_simpleName;
      const gt = obj.archsim_ground_truth || {};
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
      severity = isMalicious ? 'high' : 'info';
      actor = obj.UserName || '-';
      action = obj.ImageFileName || obj.DomainName || obj.TargetFileName || obj.event_simpleName;
      target = obj.ComputerName || '-';
    }

    const tsMs = tsStr ? Date.parse(tsStr) : NaN;
    return {
      tsStr,
      tsMs,
      source: String(source),
      severity,
      actor: String(actor),
      action: String(action),
      target: String(target),
      gtKnown,
      isMalicious,
      mitre: String(mitre),
      tactic: String(tactic),
      searchText: JSON.stringify(obj).toLowerCase(),
      rawDisplay: JSON.stringify(obj, null, 2),
    };
  }

  function updateEventsStatusNote() {
    const note = $('events-status-note');
    if (!note) return;
    const msgs = [];
    if (state.eventsTruncated && state.summary) {
      msgs.push(t('events.capped', { shown: state.events.length, total: state.summary.total_events }));
    }
    if (state.labelsStripped) {
      msgs.push(t('events.stripped_note'));
    }
    if (msgs.length > 0) {
      note.textContent = msgs.join(' ');
      note.classList.remove('hidden');
    } else {
      note.textContent = '';
      note.classList.add('hidden');
    }
  }

  function normalizeEventsPayload(resp) {
    const fmt = resp.export_format || 'json';
    const stripped = Boolean(state.lastRunConfig?.stripLabels);
    state.labelsStripped = stripped;
    state.eventsTruncated = Boolean(resp.events_truncated);
    updateEventsStatusNote();

    if (Array.isArray(resp.events)) {
      return resp.events.map((ev) => extractEventMeta(ev, fmt, stripped));
    }
    if (typeof resp.raw_output === 'string' && resp.raw_output.trim()) {
      const lines = resp.raw_output.split(/\r?\n/).filter((l) => l.trim().length > 0);
      return lines.map((line) => {
        if (fmt === 'ndjson' || fmt === 'native' || fmt === 'ocsf') {
          try {
            return extractEventMeta(JSON.parse(line), fmt, stripped);
          } catch (_) {
            // fallback to raw parser
          }
        }
        return extractEventMeta({ __rawLine: line }, fmt, stripped);
      });
    }
    return [];
  }

  function animateCountUp(el, targetVal, durationMs = 620) {
    if (!el) return;
    const target = Number(targetVal);
    if (!Number.isFinite(target) || target <= 0) {
      el.textContent = String(targetVal);
      return;
    }
    const start = performance.now();
    const step = (now) => {
      const p = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(target * eased));
      if (p < 1) {
        requestAnimationFrame(step);
      } else {
        el.textContent = String(target);
      }
    };
    requestAnimationFrame(step);
  }

  function updateKPIs(animate = false) {
    const sum = state.summary;
    const arch = state.architecture;
    const scaleLabel = $('total-actors').value.trim()
      ? `${$('total-actors').value.trim()} actors`
      : $('scale-preset').value || 'tiny';

    if (sum) {
      if (animate) {
        animateCountUp($('kpi-actors'), sum.total_actors, 520);
        animateCountUp($('kpi-events'), sum.total_events, 680);
      } else {
        $('kpi-actors').textContent = String(sum.total_actors);
        $('kpi-events').textContent = String(sum.total_events);
      }
      $('kpi-actors-sub').textContent = t('kpi.actors_sub', {
        threat: sum.threat_actors,
        base: sum.total_actors - sum.threat_actors,
      });
      $('kpi-events-sub').textContent = t('kpi.events_sub', {
        mal: sum.malicious_events,
        ben: sum.benign_events,
      });
      const srcCount = Object.keys(sum.events_by_log_source || {}).length;
      const techCount = Object.keys(sum.mitre_technique_counts || {}).length;
      const totalInstances = (state.fleet && state.fleet.total_instances) || (arch && (arch.components || []).length) || srcCount;
      if (animate) {
        animateCountUp($('kpi-sources'), totalInstances, 460);
        animateCountUp($('kpi-mitre'), techCount, 540);
      } else {
        $('kpi-sources').textContent = String(totalInstances);
        $('kpi-mitre').textContent = String(techCount);
      }
      $('kpi-mitre-sub').textContent = t('kpi.mitre_observed');

      $('nav-badge-events').textContent = String(sum.total_events);
      $('nav-badge-mitre').textContent = String(techCount);
      $('nav-badge-campaigns').textContent = String((state.campaigns || []).length);

      if (animate) {
        document.querySelectorAll('#view-dashboard .kpi-card').forEach((card, i) => {
          card.classList.remove('sim-flash');
          void card.offsetWidth;
          setTimeout(() => card.classList.add('sim-flash'), i * 65);
        });
      }
    }

    if (arch) {
      const comps = arch.components || [];
      const zones = new Set(comps.map((c) => c.zone));
      const srcCount = sum ? Object.keys(sum.events_by_log_source || {}).length : (arch.detected_log_sources || []).length;
      const totalInstances = (state.fleet && state.fleet.total_instances) || comps.length;
      if (!sum) {
        $('kpi-sources').textContent = String(totalInstances);
      }
      $('kpi-sources-sub').textContent = t('kpi.sources_sub', {
        comps: comps.length,
        zones: zones.size,
        sources: srcCount,
      });
      $('nav-badge-assets').textContent = String(totalInstances);
      $('active-context-pill').textContent = t('context.pill', {
        name: arch.name || 'Target',
        scale: scaleLabel,
        ratio: $('threat-ratio').value,
      });
    }
  }

  function renderSeverityStrip() {
    const strip = $('severity-strip');
    const bySev = (state.summary && state.summary.events_by_severity) || {};
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    const total = order.reduce((acc, s) => acc + (bySev[s] || 0), 0);
    $('severity-total-label').textContent = t('dash.total_events', { n: total });

    if (total === 0) {
      strip.innerHTML = `<p class="muted">${escapeHtml(t('dash.severity_empty'))}</p>`;
      return;
    }

    const segments = order
      .filter((s) => (bySev[s] || 0) > 0)
      .map((s) => {
        const pct = ((bySev[s] / total) * 100).toFixed(2);
        return `<div class="sev-seg-${s}" style="width:${pct}%" title="${s}: ${bySev[s]}"></div>`;
      })
      .join('');

    const legend = order
      .map((s) => `<span><strong class="mono">${bySev[s] || 0}</strong> ${s.toUpperCase()}</span>`)
      .join('');

    strip.innerHTML = `<div class="severity-bar-track">${segments}</div><div class="severity-legend">${legend}</div>`;
  }

  function renderActivityFeed(animate = false) {
    const container = $('activity-feed');
    if (!state.events || state.events.length === 0) {
      container.innerHTML = `<p class="muted">${escapeHtml(t('dash.feed_empty'))}</p>`;
      return;
    }

    // Prioritize malicious attack steps interleaved with recent baseline telemetry
    const indexed = state.events.map((ev, idx) => ({ ev, idx }));
    const mal = indexed.filter((x) => x.ev.isMalicious).slice(0, 14);
    const ben = indexed.filter((x) => !x.ev.isMalicious).slice(0, Math.max(6, 20 - mal.length));
    const sample = mal.concat(ben).sort((a, b) => (a.ev.tsMs || 0) - (b.ev.tsMs || 0)).slice(0, 22);

    container.innerHTML = sample
      .map(({ ev, idx }, rowPos) => {
        const tsShort = ev.tsStr ? ev.tsStr.slice(11, 19) : '--:--:--';
        let cls = 'is-ben';
        let tag = '<span class="pill pill-ben">BASE</span>';
        if (ev.isMalicious) {
          cls = 'is-mal';
          tag = `<span class="pill pill-mal">${escapeHtml(ev.mitre || 'ATTACK')}</span>`;
        } else if (!ev.gtKnown) {
          cls = 'is-stripped';
          tag = '<span class="pill pill-stripped">STRIPPED</span>';
        }
        const enterCls = animate ? ' sim-enter' : '';
        const delayStyle = animate ? ` style="animation-delay:${rowPos * 36}ms"` : '';
        return `
          <div class="feed-row ${cls}${enterCls}" data-feed-idx="${idx}"${delayStyle}>
            <span class="mono muted">${escapeHtml(tsShort)}</span>
            <span class="feed-source mono" title="${escapeHtml(ev.source)}">${escapeHtml(ev.source)}</span>
            <span class="feed-action mono">${escapeHtml(ev.actor)} &rarr; ${escapeHtml(ev.action)} (${escapeHtml(ev.target)})</span>
            <span>${tag}</span>
          </div>
        `;
      })
      .join('');

    container.querySelectorAll('.feed-row[data-feed-idx]').forEach((row) => {
      row.addEventListener('click', () => {
        const idx = parseInt(row.getAttribute('data-feed-idx'), 10);
        $('filter-nature').value = 'all';
        $('filter-source').value = 'all';
        $('filter-severity').value = 'all';
        $('filter-search').value = '';
        state.selectedBucketIdx = null;
        $('btn-clear-bucket').classList.add('hidden');
        state.selectedEventIdx = idx;
        switchView('events');
        renderTimeline();
        renderEventTable();
        const ev = state.events[idx];
        $('event-detail-pre').textContent = ev ? ev.rawDisplay : '';
        requestAnimationFrame(() => {
          const targetRow = document.querySelector(`#events-tbody tr[data-ev-idx="${idx}"]`);
          if (targetRow) targetRow.scrollIntoView({ block: 'nearest' });
        });
      });
    });
  }

  function renderZoneFilters() {
    const container = $('zone-filter-pills');
    const arch = state.architecture;
    if (!arch || !Array.isArray(arch.components)) {
      container.innerHTML = '';
      return;
    }
    const zones = Array.from(new Set(arch.components.map((c) => c.zone))).sort(
      (a, b) => ZONE_ORDER.indexOf(a) - ZONE_ORDER.indexOf(b)
    );
    const pills = ['all', ...zones];
    container.innerHTML = pills
      .map((z) => {
        const label = z === 'all' ? t('graph.all_zones') : (ZONE_LABELS[z] || z);
        const active = state.selectedZoneFilter === z ? 'active' : '';
        return `<button type="button" class="zone-pill ${active}" data-zone-pill="${escapeHtml(z)}">${escapeHtml(label)}</button>`;
      })
      .join('');
    container.querySelectorAll('.zone-pill').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedZoneFilter = btn.getAttribute('data-zone-pill');
        state.topoNodePos.clear();
        state.topoNeedsFit = true;
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: true });
      });
    });
  }

  const TOPO_NODE_W = 216;
  const TOPO_NODE_H = 84;
  const TOPO_COL_GAP = 76;
  const TOPO_ROW_GAP = 28;

  const ZONE_STYLE = {
    internet: { tag: 'EXT', glyph: 'W', color: '#64748b', bg: 'rgba(100, 116, 139, 0.14)' },
    dmz: { tag: 'DMZ', glyph: 'D', color: 'var(--amber)', bg: 'var(--amber-bg)' },
    private_app: { tag: 'APP', glyph: 'A', color: 'var(--accent)', bg: 'var(--accent-soft)' },
    data: { tag: 'DATA', glyph: 'S', color: 'var(--violet)', bg: 'var(--violet-bg)' },
    corporate: { tag: 'CORP', glyph: 'E', color: 'var(--emerald)', bg: 'var(--emerald-bg)' },
    management: { tag: 'MGMT', glyph: 'M', color: '#14b8a6', bg: 'rgba(20, 184, 166, 0.14)' },
    cloud_control_plane: { tag: 'CLOUD', glyph: 'C', color: '#6366f1', bg: 'rgba(99, 102, 241, 0.14)' },
  };

  function getVisibleTopologyComponents() {
    const arch = state.architecture;
    if (!arch || !Array.isArray(arch.components)) return [];
    return state.selectedZoneFilter === 'all'
      ? arch.components
      : arch.components.filter((c) => c.zone === state.selectedZoneFilter);
  }

  const DEVICE_ROLE_BY_TYPE = {
    waf: 'network',
    cdn: 'network',
    load_balancer: 'network',
    api_gateway: 'network',
    firewall: 'network',
    vpn: 'network',
    dns: 'network',
    email_gateway: 'network',
    workstation: 'endpoint',
    web_app: 'workload',
    kubernetes: 'workload',
    vm_server: 'workload',
    serverless: 'workload',
    microservice: 'workload',
    bastion: 'workload',
    database: 'data',
    object_storage: 'data',
    data_warehouse: 'data',
    cache: 'data',
    secrets_manager: 'data',
    idp_sso: 'security_identity',
    iam: 'security_identity',
    active_directory: 'security_identity',
    edr: 'security_identity',
    siem: 'security_identity',
    dlp: 'security_identity',
    cicd: 'security_identity',
    git_repo: 'security_identity',
    container_registry: 'security_identity',
  };

  const DEVICE_ROLE_STYLE = {
    network: { tag: 'NET', glyph: 'N', color: 'var(--amber)', bg: 'var(--amber-bg)', label: { ko: '네트워크 · 경계 장비', en: 'Network / Edge Appliance', ja: 'ネットワーク・境界機器' } },
    workload: { tag: 'SRV', glyph: 'S', color: 'var(--accent)', bg: 'var(--accent-soft)', label: { ko: '서버 · 워크로드', en: 'Server / Workload', ja: 'サーバ・ワークロード' } },
    endpoint: { tag: 'END', glyph: 'E', color: 'var(--emerald)', bg: 'var(--emerald-bg)', label: { ko: '단말 · 엔드포인트', en: 'Endpoint / Workstation', ja: '端末・エンドポイント' } },
    data: { tag: 'DATA', glyph: 'D', color: 'var(--violet)', bg: 'var(--violet-bg)', label: { ko: '데이터 · 저장소', en: 'Data / Storage', ja: 'データ・ストレージ' } },
    security_identity: { tag: 'SEC', glyph: 'K', color: '#14b8a6', bg: 'rgba(20, 184, 166, 0.14)', label: { ko: '보안 · 인증 · 운영', en: 'Security / Identity / Ops', ja: 'セキュリティ・認証・運用' } },
  };

  function getDeviceRole(comp) {
    const fleetEntry = state.fleet && state.fleet.by_component && state.fleet.by_component[comp.id];
    if (fleetEntry && fleetEntry.role) return fleetEntry.role;
    return DEVICE_ROLE_BY_TYPE[comp.type] || 'workload';
  }

  function getComponentFleetCount(compId) {
    const fleetEntry = state.fleet && state.fleet.by_component && state.fleet.by_component[compId];
    return (fleetEntry && fleetEntry.count) || 1;
  }

  const TIER_ORDER = ['external', 'dmz', 'internal_app', 'internal_data'];
  const EXTERNAL_EDGE_TYPES = new Set(['waf', 'cdn', 'dns', 'email_gateway', 'idp_sso', 'vpn', 'firewall']);
  const DATA_CONTROL_TYPES = new Set(['database', 'object_storage', 'data_warehouse', 'cache', 'secrets_manager', 'siem', 'iam']);

  function classifySecurityTier(comp, inDegreeMap) {
    const inDeg = inDegreeMap ? (inDegreeMap.get(comp.id) || 0) : 0;
    if (comp.zone === 'internet' || EXTERNAL_EDGE_TYPES.has(comp.type)) {
      if (comp.exposure === 'public' || comp.zone === 'internet' || comp.zone === 'dmz' || inDeg === 0) {
        return 'external';
      }
    }
    if (comp.zone === 'dmz' || comp.type === 'bastion' || comp.exposure === 'public') {
      return 'dmz';
    }
    if (comp.zone === 'data' || comp.zone === 'cloud_control_plane' || DATA_CONTROL_TYPES.has(comp.type)) {
      return 'internal_data';
    }
    return 'internal_app';
  }

  function computeDefaultNodePositions(visibleComps, forceReset = false) {
    if (forceReset) state.topoNodePos.clear();
    const arch = state.architecture || {};
    const visibleIds = new Set(visibleComps.map((c) => c.id));
    const inDegreeMap = new Map();
    for (const edge of arch.edges || []) {
      if (edge.source !== edge.target && visibleIds.has(edge.source) && visibleIds.has(edge.target)) {
        inDegreeMap.set(edge.target, (inDegreeMap.get(edge.target) || 0) + 1);
      }
    }

    const grouped = new Map();
    for (const tier of TIER_ORDER) grouped.set(tier, []);
    for (const comp of visibleComps) {
      const tier = classifySecurityTier(comp, inDegreeMap);
      grouped.get(tier).push(comp);
    }

    const activeTiers = Array.from(grouped.entries()).filter(([, list]) => list.length > 0);
    const maxRows = Math.max(1, ...activeTiers.map(([, list]) => list.length));
    const maxColH = maxRows * TOPO_NODE_H + Math.max(0, maxRows - 1) * TOPO_ROW_GAP;
    const laneMeta = [];

    activeTiers.forEach(([tierKey, comps], colIdx) => {
      const x = colIdx * (TOPO_NODE_W + TOPO_COL_GAP);
      const colH = comps.length * TOPO_NODE_H + Math.max(0, comps.length - 1) * TOPO_ROW_GAP;
      const yOffset = Math.round((maxColH - colH) / 2);
      comps.forEach((comp, rowIdx) => {
        if (forceReset || !state.topoNodePos.has(comp.id)) {
          state.topoNodePos.set(comp.id, {
            x,
            y: yOffset + rowIdx * (TOPO_NODE_H + TOPO_ROW_GAP),
          });
        }
      });
      laneMeta.push({
        tierKey,
        x: x - 16,
        y: -42,
        w: TOPO_NODE_W + 32,
        h: maxColH + 62,
      });
    });
    state.topoLanesMeta = laneMeta;
  }

  function getMalHitsByComponent() {
    if (state.summary && state.summary.malicious_hits_by_component) {
      const serverMap = state.summary.malicious_hits_by_component;
      if (Object.keys(serverMap).length > 0 || state.summary.malicious_events === 0) {
        return { ...serverMap };
      }
    }
    const counts = {};
    for (const ev of state.events) {
      if (ev.isMalicious && ev.target && ev.target !== '-') {
        counts[ev.target] = (counts[ev.target] || 0) + 1;
      }
    }
    return counts;
  }

  function computeEdgeGeometry(srcPos, dstPos, curveOffset = 0) {
    let x0;
    let y0;
    let cx1;
    let cy1;
    let cx2;
    let cy2;
    let x3;
    let y3;

    if (dstPos.x > srcPos.x + TOPO_NODE_W * 0.45) {
      x0 = srcPos.x + TOPO_NODE_W;
      y0 = srcPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      x3 = dstPos.x;
      y3 = dstPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      const dx = Math.max(46, Math.abs(x3 - x0) * 0.48);
      cx1 = x0 + dx;
      cy1 = y0 + curveOffset;
      cx2 = x3 - dx;
      cy2 = y3 + curveOffset;
    } else if (srcPos.x > dstPos.x + TOPO_NODE_W * 0.45) {
      x0 = srcPos.x;
      y0 = srcPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      x3 = dstPos.x + TOPO_NODE_W;
      y3 = dstPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      const dx = Math.max(46, Math.abs(x0 - x3) * 0.48);
      cx1 = x0 - dx;
      cy1 = y0 + curveOffset;
      cx2 = x3 + dx;
      cy2 = y3 + curveOffset;
    } else if (curveOffset < 0) {
      x0 = srcPos.x;
      y0 = srcPos.y + TOPO_NODE_H / 2;
      x3 = dstPos.x;
      y3 = dstPos.y + TOPO_NODE_H / 2;
      const bulge = Math.min(95, 36 + Math.abs(y3 - y0) * 0.16 + Math.abs(curveOffset) * 0.7);
      cx1 = x0 - bulge;
      cy1 = y0;
      cx2 = x3 - bulge;
      cy2 = y3;
    } else {
      x0 = srcPos.x + TOPO_NODE_W;
      y0 = srcPos.y + TOPO_NODE_H / 2;
      x3 = dstPos.x + TOPO_NODE_W;
      y3 = dstPos.y + TOPO_NODE_H / 2;
      const bulge = Math.min(95, 36 + Math.abs(y3 - y0) * 0.16 + Math.abs(curveOffset) * 0.7);
      cx1 = x0 + bulge;
      cy1 = y0;
      cx2 = x3 + bulge;
      cy2 = y3;
    }

    const d = `M ${x0.toFixed(1)} ${y0.toFixed(1)} C ${cx1.toFixed(1)} ${cy1.toFixed(1)}, ${cx2.toFixed(1)} ${cy2.toFixed(1)}, ${x3.toFixed(1)} ${y3.toFixed(1)}`;
    const lx = 0.125 * x0 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x3;
    const ly = 0.125 * y0 + 0.375 * cy1 + 0.375 * cy2 + 0.125 * y3;
    return { d, lx, ly };
  }

  function updateConnectedEdges(compId) {
    for (const meta of state.topoEdgesMeta) {
      if (meta.srcId !== compId && meta.dstId !== compId) continue;
      const srcPos = state.topoNodePos.get(meta.srcId);
      const dstPos = state.topoNodePos.get(meta.dstId);
      if (!srcPos || !dstPos) continue;
      const geom = computeEdgeGeometry(srcPos, dstPos, meta.curveOffset || 0);
      if (meta.pathEl) meta.pathEl.setAttribute('d', geom.d);
      if (meta.labelGroupEl) {
        meta.labelGroupEl.setAttribute('transform', `translate(${geom.lx.toFixed(1)}, ${geom.ly.toFixed(1)})`);
      }
    }
  }

  function focusTopologyNode(compId) {
    const pos = state.topoNodePos.get(compId);
    const container = $('topology-container');
    if (!pos || !container) return;
    const cw = container.clientWidth || 900;
    const ch = container.clientHeight || 600;
    state.topoZoom = Math.min(2.0, Math.max(0.85, state.topoZoom || 1.0));
    const cx = pos.x + TOPO_NODE_W / 2;
    const cy = pos.y + TOPO_NODE_H / 2;
    state.topoTx = cw / 2 - cx * state.topoZoom;
    state.topoTy = ch / 2 - cy * state.topoZoom;
    applyTopologyTransform();
  }

  function renderMiniMap() {
    const mm = $('topo-minimap');
    const container = $('topology-container');
    if (!mm) return;
    const visibleComps = getVisibleTopologyComponents();
    if (visibleComps.length === 0) {
      mm.innerHTML = '';
      state.topoMinimapBounds = null;
      return;
    }

    const cw = (container && container.clientWidth) || 900;
    const ch = (container && container.clientHeight) || 600;
    const k = state.topoZoom || 1;
    const vx0 = -state.topoTx / k;
    const vy0 = -state.topoTy / k;
    const vw = cw / k;
    const vh = ch / k;

    let minX = vx0;
    let minY = vy0;
    let maxX = vx0 + vw;
    let maxY = vy0 + vh;
    for (const comp of visibleComps) {
      const p = state.topoNodePos.get(comp.id);
      if (!p) continue;
      minX = Math.min(minX, p.x - 18);
      minY = Math.min(minY, p.y - 46);
      maxX = Math.max(maxX, p.x + TOPO_NODE_W + 18);
      maxY = Math.max(maxY, p.y + TOPO_NODE_H + 20);
    }

    const pad = 60;
    minX -= pad;
    minY -= pad;
    maxX += pad;
    maxY += pad;
    const mmW = 180;
    const mmH = 116;
    const spanX = Math.max(1, maxX - minX);
    const spanY = Math.max(1, maxY - minY);
    const scale = Math.min((mmW - 12) / spanX, (mmH - 12) / spanY);
    const offX = (mmW - spanX * scale) / 2;
    const offY = (mmH - spanY * scale) / 2;

    state.topoMinimapBounds = { minX, minY, scale, offX, offY, mmW, mmH };

    const malHits = getMalHitsByComponent();
    const parts = [];
    for (const comp of visibleComps) {
      const p = state.topoNodePos.get(comp.id);
      if (!p) continue;
      const rx = offX + (p.x - minX) * scale;
      const ry = offY + (p.y - minY) * scale;
      const rw = Math.max(5, TOPO_NODE_W * scale);
      const rh = Math.max(3, TOPO_NODE_H * scale);
      const st = ZONE_STYLE[comp.zone] || ZONE_STYLE.private_app;
      const fill = (malHits[comp.id] || 0) > 0 ? 'var(--rose)' : st.color;
      parts.push(`<rect x="${rx.toFixed(1)}" y="${ry.toFixed(1)}" width="${rw.toFixed(1)}" height="${rh.toFixed(1)}" rx="2" fill="${fill}" opacity="0.82"/>`);
    }

    const vrx = offX + (vx0 - minX) * scale;
    const vry = offY + (vy0 - minY) * scale;
    const vrw = Math.max(8, vw * scale);
    const vrh = Math.max(6, vh * scale);
    parts.push(`<rect class="minimap-viewport" x="${vrx.toFixed(1)}" y="${vry.toFixed(1)}" width="${vrw.toFixed(1)}" height="${vrh.toFixed(1)}" rx="2"/>`);
    mm.innerHTML = parts.join('');
  }

  function applyTopologyTransform() {
    const svg = $('topology-svg');
    const container = $('topology-container');
    state.topoZoom = Math.min(3.0, Math.max(0.25, state.topoZoom));
    const vp = svg ? svg.querySelector('#topo-viewport') : null;
    if (vp) {
      vp.setAttribute(
        'transform',
        `translate(${state.topoTx.toFixed(1)}, ${state.topoTy.toFixed(1)}) scale(${state.topoZoom.toFixed(4)})`
      );
    }
    const zoomLabel = $('topo-zoom-label');
    if (zoomLabel) {
      zoomLabel.textContent = `${Math.round(state.topoZoom * 100)}%`;
    }
    if (container) {
      const step = Math.max(8, Math.min(56, 20 * state.topoZoom));
      container.style.backgroundSize = `${step.toFixed(1)}px ${step.toFixed(1)}px`;
      container.style.backgroundPosition = `${(state.topoTx % step).toFixed(1)}px ${(state.topoTy % step).toFixed(1)}px`;
    }
    renderMiniMap();
  }

  function fitTopologyView() {
    const container = $('topology-container');
    const visibleComps = getVisibleTopologyComponents();
    if (visibleComps.length === 0) {
      state.topoZoom = 1.0;
      state.topoTx = 0;
      state.topoTy = 0;
      applyTopologyTransform();
      return;
    }

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const comp of visibleComps) {
      const p = state.topoNodePos.get(comp.id);
      if (!p) continue;
      minX = Math.min(minX, p.x - 18);
      minY = Math.min(minY, p.y - 46);
      maxX = Math.max(maxX, p.x + TOPO_NODE_W + 18);
      maxY = Math.max(maxY, p.y + TOPO_NODE_H + 20);
    }
    if (!Number.isFinite(minX)) return;

    const cw = (container && container.clientWidth > 0) ? container.clientWidth : 900;
    const ch = (container && container.clientHeight > 0) ? container.clientHeight : 600;
    const contentW = Math.max(100, maxX - minX);
    const contentH = Math.max(100, maxY - minY);
    const padW = 96;
    const padH = 128;
    const scale = Math.min(1.1, Math.max(0.35, Math.min((cw - padW) / contentW, (ch - padH) / contentH)));
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    state.topoZoom = scale;
    state.topoTx = cw / 2 - cx * scale;
    state.topoTy = ch / 2 - cy * scale;
    applyTopologyTransform();
  }

  function zoomTopologyAt(factor, clientX = null, clientY = null) {
    const container = $('topology-container');
    const rect = container ? container.getBoundingClientRect() : null;
    const cw = rect && rect.width > 0 ? rect.width : 900;
    const ch = rect && rect.height > 0 ? rect.height : 600;
    const mx = (clientX !== null && rect) ? (clientX - rect.left) : cw / 2;
    const my = (clientY !== null && rect) ? (clientY - rect.top) : ch / 2;

    const prevK = state.topoZoom || 1.0;
    const nextK = Math.min(3.0, Math.max(0.25, prevK * factor));
    const wx = (mx - state.topoTx) / prevK;
    const wy = (my - state.topoTy) / prevK;
    state.topoZoom = nextK;
    state.topoTx = mx - wx * nextK;
    state.topoTy = my - wy * nextK;
    applyTopologyTransform();
  }

  function renderTopology(options = {}) {
    const svg = $('topology-svg');
    const container = $('topology-container');
    const arch = state.architecture;
    state.topoEdgesMeta = [];
    if (!arch || !Array.isArray(arch.components) || arch.components.length === 0) {
      svg.innerHTML = '<text x="50%" y="50%" fill="var(--text-muted)" text-anchor="middle" font-size="14">No topology components parsed yet.</text>';
      renderMiniMap();
      return;
    }

    const visibleComps = getVisibleTopologyComponents();
    computeDefaultNodePositions(visibleComps, Boolean(options.resetLayout));

    const malHitsByComp = getMalHitsByComponent();

    const compById = new Map(visibleComps.map((c) => [c.id, c]));
    const defsHtml = `
      <defs>
        <filter id="node-shadow" x="-10%" y="-10%" width="120%" height="125%">
          <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#09090b" flood-opacity="0.08"/>
        </filter>
        <marker id="arrow-default" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--edge-arrow)"/>
        </marker>
        <marker id="arrow-public" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--amber)"/>
        </marker>
        <marker id="arrow-app" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--accent)"/>
        </marker>
        <marker id="arrow-internal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--emerald)"/>
        </marker>
        <marker id="arrow-threat" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--rose)"/>
        </marker>
      </defs>
    `;

    const edgeParts = [];
    const pendingEdges = [];
    const pairCounts = new Map();
    for (const edge of arch.edges || []) {
      if (edge.source === edge.target) continue;
      if (!compById.has(edge.source) || !compById.has(edge.target)) continue;
      const pairKey = [edge.source, edge.target].sort().join('||');
      pairCounts.set(pairKey, (pairCounts.get(pairKey) || 0) + 1);
    }
    const pairSeen = new Map();

    (arch.edges || []).forEach((edge, idx) => {
      const srcPos = state.topoNodePos.get(edge.source);
      const dstPos = state.topoNodePos.get(edge.target);
      const srcComp = compById.get(edge.source);
      const dstComp = compById.get(edge.target);
      if (!srcPos || !dstPos || !srcComp || !dstComp || edge.source === edge.target) return;

      const pairKey = [edge.source, edge.target].sort().join('||');
      const totalPair = pairCounts.get(pairKey) || 1;
      const seenIdx = pairSeen.get(pairKey) || 0;
      pairSeen.set(pairKey, seenIdx + 1);
      const curveOffset = totalPair > 1 ? (seenIdx - (totalPair - 1) / 2) * 32 : 0;

      const isThreatEdge = (malHitsByComp[edge.source] || 0) > 0 && (malHitsByComp[edge.target] || 0) > 0;
      let edgeKind = 'default';
      if (isThreatEdge) edgeKind = 'threat';
      else if (srcComp.zone === 'dmz' || srcComp.exposure === 'public') edgeKind = 'public';
      else if (srcComp.zone === 'private_app' || dstComp.zone === 'data') edgeKind = 'app';
      else if (srcComp.zone === 'corporate' || srcComp.zone === 'management') edgeKind = 'internal';

      const geom = computeEdgeGeometry(srcPos, dstPos, curveOffset);
      const edgeCls = edgeKind === 'default' ? 'topo-edge' : `topo-edge edge-${edgeKind}`;
      edgeParts.push(
        `<path id="topo-edge-path-${idx}" class="${edgeCls}" d="${geom.d}" marker-end="url(#arrow-${edgeKind})"/>`
      );
      if (edge.protocol) {
        const labelTxt = String(edge.protocol);
        const pillW = Math.max(28, labelTxt.length * 6.5 + 12);
        edgeParts.push(
          `<g id="topo-edge-label-${idx}" transform="translate(${geom.lx.toFixed(1)}, ${geom.ly.toFixed(1)})">` +
            `<rect class="topo-edge-pill" x="${(-pillW / 2).toFixed(1)}" y="-9" width="${pillW.toFixed(1)}" height="18" rx="9"/>` +
            `<text class="topo-edge-label" x="0" y="3.5" text-anchor="middle">${escapeHtml(labelTxt)}</text>` +
          '</g>'
        );
      }
      pendingEdges.push({ idx, srcId: edge.source, dstId: edge.target, curveOffset, hasLabel: Boolean(edge.protocol), isThreatEdge });
    });

    const nodeParts = [];
    for (const comp of visibleComps) {
      const pos = state.topoNodePos.get(comp.id);
      if (!pos) continue;
      const hits = malHitsByComp[comp.id] || 0;
      const isSelected = state.selectedNodeId === comp.id;
      const isPublic = comp.exposure === 'public';
      const role = getDeviceRole(comp);
      const roleSt = DEVICE_ROLE_STYLE[role] || DEVICE_ROLE_STYLE.workload;
      const isAppliance = role === 'network';
      const fleetCount = getComponentFleetCount(comp.id);
      const tier = classifySecurityTier(comp, null);
      const tagText = isAppliance
        ? (tier === 'external' ? 'NET · EDGE' : 'NET · DMZ')
        : `${roleSt.tag} · ${(ZONE_STYLE[comp.zone] || ZONE_STYLE.private_app).tag}`;
      const zoneCls = comp.zone ? `zone-${escapeHtml(comp.zone)}` : '';
      const cls = [
        'topo-node',
        zoneCls,
        isAppliance ? 'topo-node-appliance' : '',
        isPublic ? 'exposed' : '',
        hits > 0 ? 'threatened' : '',
        isSelected ? 'selected' : '',
      ]
        .filter(Boolean)
        .join(' ');
      const rawName = comp.name || comp.id;
      const label = rawName.length > 21 ? `${rawName.slice(0, 20)}…` : rawName;
      const rawSub = `${comp.type} · ${comp.ip_address || '-'}`;
      const sub = rawSub.length > 29 ? `${rawSub.slice(0, 28)}…` : rawSub;

      nodeParts.push(`<g class="${cls}" data-node-id="${escapeHtml(comp.id)}" transform="translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})">`);
      nodeParts.push(`<title>${escapeHtml(rawName)} (${escapeHtml(roleSt.tag)} ×${fleetCount} · ${escapeHtml(comp.zone)} / ${escapeHtml(comp.exposure)}) — Drag to reposition</title>`);
      if (fleetCount > 1) {
        nodeParts.push(`<rect class="topo-node-stack" x="5" y="5" width="${TOPO_NODE_W}" height="${TOPO_NODE_H}" rx="10"/>`);
      }
      nodeParts.push(`<rect class="node-box topo-node-bg" x="0" y="0" width="${TOPO_NODE_W}" height="${TOPO_NODE_H}" rx="${isAppliance ? '4' : '10'}" filter="url(#node-shadow)"/>`);
      // Header row: device-role icon box + role/zone tag + fleet count & ATK pills
      nodeParts.push(`<rect x="10" y="10" width="22" height="22" rx="${isAppliance ? '3' : '6'}" fill="${roleSt.bg}" stroke="${roleSt.color}" stroke-width="1.2"/>`);
      nodeParts.push(`<text x="21" y="24.5" fill="${roleSt.color}" font-size="11" font-weight="800" text-anchor="middle">${escapeHtml(roleSt.glyph)}</text>`);
      nodeParts.push(`<text class="node-zone-tag" x="38" y="24.5" fill="${roleSt.color}">${escapeHtml(tagText)}</text>`);

      const fleetStr = `×${fleetCount}`;
      const fleetW = Math.max(28, fleetStr.length * 6.5 + 10);
      const fleetX = TOPO_NODE_W - fleetW - 10;
      const scaledCls = fleetCount > 1 ? ' is-scaled' : '';
      nodeParts.push(`<rect class="topo-fleet-pill${scaledCls}" x="${fleetX.toFixed(1)}" y="12" width="${fleetW.toFixed(1)}" height="17" rx="5"/>`);
      nodeParts.push(`<text class="topo-fleet-text${scaledCls}" x="${(fleetX + fleetW / 2).toFixed(1)}" y="23.5" text-anchor="middle">${escapeHtml(fleetStr)}</text>`);

      if (hits > 0) {
        const atkW = 46;
        const atkX = TOPO_NODE_W - atkW - 10;
        nodeParts.push(`<rect class="topo-badge-atk" x="${atkX}" y="38" width="${atkW}" height="16" rx="5"/>`);
        nodeParts.push(`<text class="topo-badge-atk-text" x="${atkX + atkW / 2}" y="49" text-anchor="middle">${hits} ATK</text>`);
      }
      // Body row: Title + subtitle
      nodeParts.push(`<text class="topo-title" x="12" y="51">${escapeHtml(label)}</text>`);
      nodeParts.push(`<text class="topo-sub" x="12" y="70">${escapeHtml(sub)}</text>`);
      // React Flow left & right port handles
      nodeParts.push(`<circle class="node-handle" cx="0" cy="${TOPO_NODE_H / 2}" r="4.5"/>`);
      nodeParts.push(`<circle class="node-handle" cx="${TOPO_NODE_W}" cy="${TOPO_NODE_H / 2}" r="4.5"/>`);
      nodeParts.push('</g>');
    }

    const laneParts = (state.topoLanesMeta || []).map((lane) => {
      const title = t(`graph.lane.${lane.tierKey}`);
      return (
        `<g class="topo-lane">` +
          `<rect class="topo-lane-bg lane-${escapeHtml(lane.tierKey)}" x="${lane.x.toFixed(1)}" y="${lane.y.toFixed(1)}" width="${lane.w.toFixed(1)}" height="${lane.h.toFixed(1)}" rx="14"/>` +
          `<text class="topo-lane-title" x="${(lane.x + 14).toFixed(1)}" y="${(lane.y + 22).toFixed(1)}">${escapeHtml(title)}</text>` +
        '</g>'
      );
    });

    stopTopologyFlowAnimation();
    svg.innerHTML = `${defsHtml}<g id="topo-viewport"><g id="topo-lanes">${laneParts.join('')}</g><g id="topo-edges">${edgeParts.join('')}</g><g id="topo-nodes">${nodeParts.join('')}</g><g id="topo-anim-layer"></g></g>`;

    state.topoEdgesMeta = pendingEdges.map((p) => ({
      srcId: p.srcId,
      dstId: p.dstId,
      curveOffset: p.curveOffset || 0,
      isThreatEdge: Boolean(p.isThreatEdge),
      pathEl: svg.querySelector(`#topo-edge-path-${p.idx}`),
      labelGroupEl: p.hasLabel ? svg.querySelector(`#topo-edge-label-${p.idx}`) : null,
    }));

    svg.querySelectorAll('.topo-node').forEach((el) => {
      el.addEventListener('click', () => {
        if (state.topoSuppressClick) return;
        const nodeId = el.getAttribute('data-node-id');
        state.selectedNodeId = nodeId;
        svg.querySelectorAll('.topo-node').forEach((n) => {
          n.classList.toggle('selected', n.getAttribute('data-node-id') === nodeId);
        });
        renderNodeInspector();
      });
    });

    if (options.fit || (state.topoNeedsFit && container && container.clientWidth > 0)) {
      state.topoNeedsFit = false;
      fitTopologyView();
    } else {
      applyTopologyTransform();
    }
    renderNodeInspector();
  }

  function stopTopologyFlowAnimation(hideHud = true) {
    if (state.topoFlowAnimId !== null) {
      cancelAnimationFrame(state.topoFlowAnimId);
      state.topoFlowAnimId = null;
    }
    if (state.pbTimer !== null) {
      clearTimeout(state.pbTimer);
      state.pbTimer = null;
    }
    state.pbPaused = false;
    const svg = $('topology-svg');
    if (svg) {
      const layer = svg.querySelector('#topo-anim-layer');
      if (layer && hideHud) layer.innerHTML = '';
      svg.querySelectorAll('.topo-edge.sim-edge-active').forEach((el) => el.classList.remove('sim-edge-active'));
      svg.querySelectorAll('.topo-node.sim-node-active-hit').forEach((el) => el.classList.remove('sim-node-active-hit'));
    }
    if (hideHud) {
      const hud = $('topo-playback-hud');
      if (hud) hud.classList.add('hidden');
      state.pbSteps = [];
      state.pbIdx = -1;
    }
    const replayBtn = $('btn-replay-flow');
    if (replayBtn) {
      replayBtn.classList.remove('is-playing');
      replayBtn.textContent = t('graph.replay');
    }
    const pauseBtn = $('btn-pb-pause');
    if (pauseBtn) pauseBtn.innerHTML = '&#9208;';
  }

  function buildAttackPlaybackSteps() {
    const malEvents = (state.events || [])
      .filter((ev) => ev.isMalicious && ev.target && state.topoNodePos.has(ev.target))
      .slice()
      .sort((a, b) => (a.tsMs || 0) - (b.tsMs || 0));

    const steps = [];
    const lastNodeByActor = new Map();
    const seenDedup = new Set();

    for (const ev of malEvents) {
      const prevNode = lastNodeByActor.get(ev.actor) || null;
      const dedupKey = `${ev.actor}|${prevNode || 'START'}|${ev.target}|${ev.mitre || ev.action}`;
      if (seenDedup.has(dedupKey)) {
        lastNodeByActor.set(ev.actor, ev.target);
        continue;
      }
      seenDedup.add(dedupKey);
      steps.push({
        stepNum: steps.length + 1,
        actor: ev.actor,
        srcId: prevNode,
        dstId: ev.target,
        isOrigin: prevNode === null,
        tsStr: ev.tsStr ? ev.tsStr.slice(11, 19) : '--:--:--',
        mitre: ev.mitre || '',
        tactic: ev.tactic || '',
        action: ev.action || '',
        source: ev.source || '',
      });
      lastNodeByActor.set(ev.actor, ev.target);
      if (steps.length >= 18) break;
    }
    return steps;
  }

  function buildPlaybackPathD(srcPos, dstPos, isOrigin) {
    if (isOrigin || !srcPos) {
      const x1 = dstPos.x;
      const y1 = dstPos.y + TOPO_NODE_H / 2;
      const x0 = x1 - 76;
      const y0 = y1;
      return `M ${x0.toFixed(1)} ${y0.toFixed(1)} L ${x1.toFixed(1)} ${y1.toFixed(1)}`;
    }
    if (srcPos.x === dstPos.x && srcPos.y === dstPos.y) return null;
    const geom = computeEdgeGeometry(srcPos, dstPos, -18);
    return geom.d;
  }

  function renderPlaybackUpToStep(targetIdx, animateCurrent = true) {
    const svg = $('topology-svg');
    const steps = state.pbSteps;
    if (!svg || !steps || steps.length === 0) return;
    const layer = svg.querySelector('#topo-anim-layer');
    if (!layer) return;

    if (state.topoFlowAnimId !== null) {
      cancelAnimationFrame(state.topoFlowAnimId);
      state.topoFlowAnimId = null;
    }

    const SVG_NS = 'http://www.w3.org/2000/svg';
    layer.innerHTML = '';
    svg.querySelectorAll('.topo-node.sim-node-active-hit').forEach((el) => el.classList.remove('sim-node-active-hit'));

    const idx = Math.max(0, Math.min(steps.length - 1, targetIdx));
    state.pbIdx = idx;
    const cur = steps[idx];

    // Draw all past & current trails + numbered step badges on nodes
    const badgeCountPerNode = new Map();
    let activeTrailEl = null;

    for (let i = 0; i <= idx; i++) {
      const s = steps[i];
      const srcPos = s.srcId ? state.topoNodePos.get(s.srcId) : null;
      const dstPos = state.topoNodePos.get(s.dstId);
      if (!dstPos) continue;
      const isCurrent = i === idx;

      const d = buildPlaybackPathD(srcPos, dstPos, s.isOrigin);
      if (d) {
        const trail = document.createElementNS(SVG_NS, 'path');
        trail.setAttribute('d', d);
        trail.setAttribute('class', isCurrent ? 'sim-attack-trail' : 'sim-attack-trail is-past');
        trail.setAttribute('marker-end', 'url(#arrow-threat)');
        layer.appendChild(trail);
        if (isCurrent) activeTrailEl = trail;

        if (s.isOrigin) {
          const ox = dstPos.x - 76;
          const oy = dstPos.y + TOPO_NODE_H / 2;
          const pillW = 64;
          const originRect = document.createElementNS(SVG_NS, 'rect');
          originRect.setAttribute('x', (ox - pillW / 2).toFixed(1));
          originRect.setAttribute('y', (oy - 22).toFixed(1));
          originRect.setAttribute('width', String(pillW));
          originRect.setAttribute('height', '16');
          originRect.setAttribute('rx', '8');
          originRect.setAttribute('class', 'sim-origin-pill');
          layer.appendChild(originRect);

          const originTxt = document.createElementNS(SVG_NS, 'text');
          originTxt.setAttribute('x', ox.toFixed(1));
          originTxt.setAttribute('y', (oy - 11).toFixed(1));
          originTxt.setAttribute('text-anchor', 'middle');
          originTxt.setAttribute('class', 'sim-origin-text');
          originTxt.textContent = t('graph.pb_origin');
          layer.appendChild(originTxt);
        }
      }

      // Stamp numbered badge (#1, #2, ...) on destination node
      const prevBadges = badgeCountPerNode.get(s.dstId) || 0;
      badgeCountPerNode.set(s.dstId, prevBadges + 1);
      const bx = dstPos.x + 10 + prevBadges * 22;
      const by = dstPos.y - 2;

      const circ = document.createElementNS(SVG_NS, 'circle');
      circ.setAttribute('cx', bx.toFixed(1));
      circ.setAttribute('cy', by.toFixed(1));
      circ.setAttribute('r', '10');
      circ.setAttribute('class', s.isOrigin ? 'sim-step-badge-bg is-origin' : 'sim-step-badge-bg');
      layer.appendChild(circ);

      const numTxt = document.createElementNS(SVG_NS, 'text');
      numTxt.setAttribute('x', bx.toFixed(1));
      numTxt.setAttribute('y', (by + 3.5).toFixed(1));
      numTxt.setAttribute('text-anchor', 'middle');
      numTxt.setAttribute('class', 'sim-step-badge-text');
      numTxt.textContent = String(s.stepNum);
      layer.appendChild(numTxt);
    }

    // Highlight active target node
    const dstNodeEl = svg.querySelector(`.topo-node[data-node-id="${CSS.escape(cur.dstId)}"]`);
    if (dstNodeEl) dstNodeEl.classList.add('sim-node-active-hit');

    // Update Playback HUD
    const hud = $('topo-playback-hud');
    if (hud) hud.classList.remove('hidden');
    $('pb-step-badge').textContent = `STEP ${idx + 1} / ${steps.length}`;
    $('pb-time').textContent = `${cur.tsStr} UTC`;
    const techInfo = cur.mitre ? getTechniqueInfo(cur.mitre) : null;
    $('pb-mitre').textContent = cur.mitre
      ? `${cur.mitre} · ${techInfo ? techInfo.name : cur.tactic}`
      : (cur.tactic || cur.source);

    if (cur.isOrigin) {
      $('pb-route').textContent = `[${t('graph.pb_origin')}]  →  #${cur.stepNum} ${cur.dstId}`;
    } else if (cur.srcId === cur.dstId) {
      $('pb-route').textContent = `#${cur.stepNum} ${cur.dstId}  ${t('graph.pb_same_host')}`;
    } else {
      $('pb-route').textContent = `${cur.srcId}  →  #${cur.stepNum} ${cur.dstId}`;
    }
    $('pb-desc').textContent = `${cur.actor} · ${cur.action} (${cur.source})`;
    $('pb-bar').style.width = `${Math.round(((idx + 1) / steps.length) * 100)}%`;

    // Animate traveling crimson packet + arrival impact ring
    const dstPos = state.topoNodePos.get(cur.dstId);
    const spawnRing = () => {
      if (!dstPos) return;
      const ring = document.createElementNS(SVG_NS, 'circle');
      ring.setAttribute('cx', (dstPos.x + TOPO_NODE_W / 2).toFixed(1));
      ring.setAttribute('cy', (dstPos.y + TOPO_NODE_H / 2).toFixed(1));
      ring.setAttribute('r', '34');
      ring.setAttribute('class', 'sim-impact-ring');
      layer.appendChild(ring);
      setTimeout(() => ring.remove(), 860);
    };

    if (animateCurrent && activeTrailEl && typeof activeTrailEl.getTotalLength === 'function') {
      const len = activeTrailEl.getTotalLength();
      if (Number.isFinite(len) && len > 1) {
        const dot = document.createElementNS(SVG_NS, 'circle');
        dot.setAttribute('r', '6');
        dot.setAttribute('class', 'sim-packet-threat');
        layer.appendChild(dot);

        const startT = performance.now();
        const dur = 720;
        const tick = (now) => {
          const p = Math.min(1, (now - startT) / dur);
          const eased = p < 0.5 ? 2 * p * p : 1 - Math.pow(-2 * p + 2, 2) / 2;
          const pt = activeTrailEl.getPointAtLength(eased * len);
          dot.setAttribute('cx', pt.x.toFixed(1));
          dot.setAttribute('cy', pt.y.toFixed(1));
          if (p < 1) {
            state.topoFlowAnimId = requestAnimationFrame(tick);
          } else {
            state.topoFlowAnimId = null;
            dot.remove();
            spawnRing();
          }
        };
        state.topoFlowAnimId = requestAnimationFrame(tick);
      } else {
        spawnRing();
      }
    } else if (animateCurrent) {
      spawnRing();
    }
  }

  function scheduleNextPlaybackStep() {
    if (state.pbTimer !== null) {
      clearTimeout(state.pbTimer);
      state.pbTimer = null;
    }
    if (state.pbPaused || state.pbSteps.length === 0) return;
    if (state.pbIdx >= state.pbSteps.length - 1) {
      const replayBtn = $('btn-replay-flow');
      if (replayBtn) {
        replayBtn.classList.remove('is-playing');
        replayBtn.textContent = t('graph.replay');
      }
      const pauseBtn = $('btn-pb-pause');
      if (pauseBtn) pauseBtn.innerHTML = '&#9654;';
      return;
    }
    state.pbTimer = setTimeout(() => {
      state.pbTimer = null;
      if (state.pbPaused) return;
      renderPlaybackUpToStep(state.pbIdx + 1, true);
      scheduleNextPlaybackStep();
    }, 1150);
  }

  function playTopologyFlowAnimation() {
    stopTopologyFlowAnimation(true);
    const steps = buildAttackPlaybackSteps();
    if (steps.length === 0) {
      const hud = $('topo-playback-hud');
      if (hud) {
        hud.classList.remove('hidden');
        $('pb-step-badge').textContent = '0 / 0';
        $('pb-time').textContent = '';
        $('pb-mitre').textContent = '';
        $('pb-route').textContent = t('graph.pb_no_attack');
        $('pb-desc').textContent = '';
        $('pb-bar').style.width = '0%';
      }
      return;
    }

    state.pbSteps = steps;
    state.pbPaused = false;
    const replayBtn = $('btn-replay-flow');
    if (replayBtn) {
      replayBtn.classList.add('is-playing');
      replayBtn.textContent = t('graph.replaying');
    }
    const pauseBtn = $('btn-pb-pause');
    if (pauseBtn) pauseBtn.innerHTML = '&#9208;';

    renderPlaybackUpToStep(0, true);
    scheduleNextPlaybackStep();
  }

  function renderNodeInspector() {
    const pane = $('node-inspector');
    const arch = state.architecture;
    if (!arch || !state.selectedNodeId) {
      pane.innerHTML = `<p class="muted">${escapeHtml(t('graph.inspector_empty'))}</p>`;
      return;
    }
    const comp = (arch.components || []).find((c) => c.id === state.selectedNodeId);
    if (!comp) return;
    const inbound = (arch.edges || []).filter((e) => e.target === comp.id).map((e) => `${e.source} (${e.protocol})`);
    const outbound = (arch.edges || []).filter((e) => e.source === comp.id).map((e) => `${e.target} (${e.protocol})`);
    const malHits = getMalHitsByComponent();
    const malCount = malHits[comp.id] || 0;
    const role = getDeviceRole(comp);
    const roleSt = DEVICE_ROLE_STYLE[role] || DEVICE_ROLE_STYLE.workload;
    const roleLabel = (roleSt.label && (roleSt.label[state.lang] || roleSt.label.en)) || roleSt.tag;
    const fleetCount = getComponentFleetCount(comp.id);
    const presetName = (state.fleet && state.fleet.preset) || $('scale-preset').value || 'tiny';

    pane.innerHTML = `
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.comp_id'))}</span><strong class="mono">${escapeHtml(comp.id)}</strong></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.role'))}</span><strong>${escapeHtml(roleSt.tag)} · ${escapeHtml(roleLabel)}</strong></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.fleet'))}</span><strong class="mono">${escapeHtml(t('insp.fleet_val', { n: fleetCount, preset: presetName }))}</strong></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.type'))}</span><span>${escapeHtml(comp.type)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.zone'))}</span><span>${escapeHtml(comp.zone)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.ip'))}</span><span class="mono">${escapeHtml(comp.ip_address || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.fqdn'))}</span><span class="mono">${escapeHtml(comp.fqdn || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.vendor'))}</span><span>${escapeHtml(comp.vendor || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.exposure'))}</span><span>${comp.exposure === 'public' ? escapeHtml(t('insp.public')) : escapeHtml(comp.exposure)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.hits'))}</span><strong class="mono">${malCount}</strong></div>
      <div><span class="kv-key">${escapeHtml(t('insp.sources'))}</span><div class="muted mono">${escapeHtml((comp.log_sources || []).join(', ') || '-')}</div></div>
      <div><span class="kv-key">${escapeHtml(t('insp.inbound'))}</span><div class="muted">${escapeHtml(inbound.join(', ') || t('insp.none'))}</div></div>
      <div><span class="kv-key">${escapeHtml(t('insp.outbound'))}</span><div class="muted">${escapeHtml(outbound.join(', ') || t('insp.none'))}</div></div>
    `;
  }

  function renderCohortAndSourceBars(animate = false) {
    const cohortsEl = $('actor-cohorts');
    const cohorts = state.cohorts || [];
    if (cohorts.length === 0) {
      cohortsEl.innerHTML = `<p class="muted">${escapeHtml(t('dash.cohorts_empty'))}</p>`;
    } else {
      const maxCount = Math.max(1, ...cohorts.map((c) => c.count));
      cohortsEl.innerHTML = cohorts
        .slice()
        .sort((a, b) => b.count - a.count)
        .map((c) => {
          const pct = Math.max(3, Math.round((c.count / maxCount) * 100));
          return `
            <div class="bar-row">
              <div class="bar-meta">
                <span>${escapeHtml(c.display_name)} <span class="muted">(${escapeHtml(c.nature)})</span></span>
                <strong class="mono">${c.count} (${Math.round(c.ratio * 100)}%)</strong>
              </div>
              <div class="bar-track"><div class="bar-fill nature-${escapeHtml(c.nature)}" data-target-w="${pct}%" style="width:${animate ? '0%' : `${pct}%`}"></div></div>
            </div>
          `;
        })
        .join('');
    }

    const lsEl = $('logsource-bars');
    const bySource = (state.summary && state.summary.events_by_log_source) || {};
    const entries = Object.entries(bySource).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) {
      lsEl.innerHTML = `<p class="muted">${escapeHtml(t('dash.logsources_empty'))}</p>`;
    } else {
      const maxLs = Math.max(1, ...entries.map(([, v]) => v));
      lsEl.innerHTML = entries
        .map(([src, cnt]) => {
          const pct = Math.max(3, Math.round((cnt / maxLs) * 100));
          return `
            <div class="bar-row">
              <div class="bar-meta">
                <span class="mono">${escapeHtml(src)}</span>
                <strong class="mono">${cnt}</strong>
              </div>
              <div class="bar-track"><div class="bar-fill" data-target-w="${pct}%" style="width:${animate ? '0%' : `${pct}%`}"></div></div>
            </div>
          `;
        })
        .join('');
    }

    if (animate) {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          document.querySelectorAll('.bar-fill[data-target-w]').forEach((bar) => {
            bar.style.width = bar.getAttribute('data-target-w');
          });
        });
      });
    }
  }

  function renderTimeline() {
    const svg = $('timeline-svg');
    const dated = state.events.filter((e) => Number.isFinite(e.tsMs));
    if (dated.length === 0) {
      state.timelineBuckets = [];
      svg.innerHTML = '<text x="480" y="105" fill="var(--text-muted)" text-anchor="middle" font-size="13">No timestamped events in current view.</text>';
      return;
    }

    const minTs = Math.min(...dated.map((e) => e.tsMs));
    const maxTs = Math.max(...dated.map((e) => e.tsMs));
    const span = Math.max(60000, maxTs - minTs);
    const numBins = 18;
    const binWidthMs = span / numBins;

    const bins = Array.from({ length: numBins }, (_, idx) => ({
      idx,
      startMs: minTs + idx * binWidthMs,
      endMs: minTs + (idx + 1) * binWidthMs,
      benign: 0,
      stripped: 0,
      malicious: 0,
    }));

    for (const ev of dated) {
      const bIdx = Math.min(numBins - 1, Math.max(0, Math.floor((ev.tsMs - minTs) / binWidthMs)));
      if (ev.isMalicious) bins[bIdx].malicious += 1;
      else if (!ev.gtKnown) bins[bIdx].stripped += 1;
      else bins[bIdx].benign += 1;
    }
    state.timelineBuckets = bins;

    const maxTotal = Math.max(1, ...bins.map((b) => b.benign + b.stripped + b.malicious));
    const chartW = 920;
    const chartH = 155;
    const leftPad = 34;
    const topPad = 14;
    const slotW = (chartW - leftPad) / numBins;
    const barW = Math.max(14, slotW - 8);

    const parts = [
      `<line class="tl-axis" x1="${leftPad}" y1="${topPad + chartH}" x2="${chartW}" y2="${topPad + chartH}"/>`,
    ];

    bins.forEach((b, i) => {
      const total = b.benign + b.stripped + b.malicious;
      const benH = (b.benign / maxTotal) * chartH;
      const strH = (b.stripped / maxTotal) * chartH;
      const malH = (b.malicious / maxTotal) * chartH;
      const x = leftPad + i * slotW + 4;
      const yBen = topPad + chartH - benH;
      const yStr = yBen - strH;
      const yMal = yStr - malH;
      const selected = state.selectedBucketIdx === i;
      const tLabel = new Date(b.startMs).toISOString().slice(11, 16);
      const tipText = b.stripped > 0
        ? `${tLabel} UTC | Stripped: ${b.stripped}${b.malicious > 0 ? `, Malicious: ${b.malicious}` : ''}`
        : `${tLabel} UTC | Benign: ${b.benign}, Malicious: ${b.malicious}`;

      parts.push(`<g class="timeline-bar" data-bucket="${i}">`);
      parts.push(`<title>${escapeHtml(tipText)}</title>`);
      if (selected) {
        parts.push(`<rect class="tl-selected" x="${x - 2}" y="${topPad - 2}" width="${barW + 4}" height="${chartH + 4}" rx="3"/>`);
      }
      if (b.benign > 0) {
        parts.push(`<rect class="tl-benign" x="${x}" y="${yBen.toFixed(1)}" width="${barW}" height="${benH.toFixed(1)}" rx="2"/>`);
      }
      if (b.stripped > 0) {
        parts.push(`<rect class="tl-stripped" x="${x}" y="${yStr.toFixed(1)}" width="${barW}" height="${strH.toFixed(1)}" rx="2"/>`);
      }
      if (b.malicious > 0) {
        parts.push(`<rect class="tl-malicious" x="${x}" y="${yMal.toFixed(1)}" width="${barW}" height="${malH.toFixed(1)}" rx="2"/>`);
      }
      if (i % 3 === 0) {
        parts.push(`<text class="tl-label" x="${x + barW / 2}" y="${topPad + chartH + 16}" text-anchor="middle">${escapeHtml(tLabel)}</text>`);
      }
      if (total > 0 && selected) {
        parts.push(`<text class="tl-total" x="${x + barW / 2}" y="${Math.max(10, yMal - 4).toFixed(1)}" text-anchor="middle">${total}</text>`);
      }
      parts.push('</g>');
    });

    svg.innerHTML = parts.join('');
    svg.querySelectorAll('.timeline-bar').forEach((el) => {
      el.addEventListener('click', () => {
        const idx = parseInt(el.getAttribute('data-bucket'), 10);
        state.selectedBucketIdx = state.selectedBucketIdx === idx ? null : idx;
        $('btn-clear-bucket').classList.toggle('hidden', state.selectedBucketIdx === null);
        renderTimeline();
        renderEventTable();
      });
    });
  }

  function populateSourceFilter() {
    const sel = $('filter-source');
    const current = sel.value;
    const sources = Array.from(new Set(state.events.map((e) => e.source))).sort();
    sel.innerHTML = `<option value="all">${escapeHtml(t('events.filter_all_sources'))}</option>` +
      sources.map((s) => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`).join('');
    if (sources.includes(current)) sel.value = current;
  }

  function renderEventTable() {
    const nature = $('filter-nature').value;
    const src = $('filter-source').value;
    const sev = $('filter-severity').value;
    const query = $('filter-search').value.trim().toLowerCase();
    const bucket = state.selectedBucketIdx !== null ? state.timelineBuckets[state.selectedBucketIdx] : null;

    const indices = [];
    const isLastBucket =
      bucket && state.timelineBuckets.length > 0 && state.selectedBucketIdx === state.timelineBuckets.length - 1;
    state.events.forEach((ev, idx) => {
      if (nature === 'malicious' && (!ev.gtKnown || !ev.isMalicious)) return;
      if (nature === 'benign' && (!ev.gtKnown || ev.isMalicious)) return;
      if (src !== 'all' && ev.source !== src) return;
      if (sev !== 'all' && ev.severity !== sev) return;
      if (bucket) {
        if (!Number.isFinite(ev.tsMs) || ev.tsMs < bucket.startMs) return;
        if (isLastBucket ? ev.tsMs > bucket.endMs + 1 : ev.tsMs >= bucket.endMs) return;
      }
      if (query && !ev.searchText.includes(query)) return;
      indices.push(idx);
    });
    state.filteredIndices = indices;

    const slice = indices.slice(0, 250);
    $('event-count-badge').textContent = indices.length > 250
      ? t('events.matching_top', { n: indices.length })
      : t('events.matching', { n: indices.length });

    const tbody = $('events-tbody');
    if (slice.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted">${escapeHtml(t('events.no_match'))}</td></tr>`;
      return;
    }

    tbody.innerHTML = slice
      .map((idx) => {
        const ev = state.events[idx];
        const shortTs = ev.tsStr ? ev.tsStr.replace('T', ' ').slice(0, 19) : '-';
        let gtBadge = '<span class="pill pill-ben">BEN</span>';
        if (ev.isMalicious) {
          gtBadge = `<span class="pill pill-mal">${escapeHtml(ev.mitre || 'MAL')}</span>`;
        } else if (!ev.gtKnown) {
          gtBadge = '<span class="pill pill-stripped">STRIPPED</span>';
        }
        const selCls = state.selectedEventIdx === idx ? 'selected' : '';
        return `
          <tr class="${selCls}" data-ev-idx="${idx}">
            <td class="mono">${escapeHtml(shortTs)}</td>
            <td class="mono">${escapeHtml(ev.source)}</td>
            <td><span class="pill pill-sev-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
            <td>${escapeHtml(ev.actor)}</td>
            <td class="mono">${escapeHtml(ev.action.slice(0, 34))}</td>
            <td class="mono">${escapeHtml(ev.target)}</td>
            <td>${gtBadge}</td>
          </tr>
        `;
      })
      .join('');

    tbody.querySelectorAll('tr[data-ev-idx]').forEach((row) => {
      row.addEventListener('click', () => {
        state.selectedEventIdx = parseInt(row.getAttribute('data-ev-idx'), 10);
        const ev = state.events[state.selectedEventIdx];
        $('event-detail-pre').textContent = ev ? ev.rawDisplay : '';
        tbody.querySelectorAll('tr').forEach((r) => r.classList.remove('selected'));
        row.classList.add('selected');
      });
    });
  }

  const MITRE_TACTIC_LABELS = {
    Reconnaissance: { ko: '정찰 (정보 수집)', en: 'Reconnaissance', ja: '偵察' },
    'Initial Access': { ko: '최초 침투', en: 'Initial Access', ja: '初期アクセス' },
    Execution: { ko: '악성 코드 실행', en: 'Execution', ja: '実行' },
    Persistence: { ko: '지속성 확보', en: 'Persistence', ja: '永続化' },
    'Privilege Escalation': { ko: '권한 상승', en: 'Privilege Escalation', ja: '権限昇格' },
    'Defense Evasion': { ko: '방어 우회', en: 'Defense Evasion', ja: '防御回避' },
    'Credential Access': { ko: '자격 증명 탈취', en: 'Credential Access', ja: '認証情報アクセス' },
    Discovery: { ko: '내부 탐색', en: 'Discovery', ja: '探索' },
    'Lateral Movement': { ko: '내부 확산 (측면 이동)', en: 'Lateral Movement', ja: '横移動' },
    Collection: { ko: '데이터 수집', en: 'Collection', ja: '収集' },
    'Command and Control': { ko: '명령 제어 (C2)', en: 'Command and Control', ja: 'C2 通信' },
    Exfiltration: { ko: '외부 유출', en: 'Exfiltration', ja: 'データ持ち出し' },
    Impact: { ko: '피해 유발 (파괴/암호화)', en: 'Impact', ja: '影響 (破壊/暗号化)' },
  };

  const MITRE_TECHNIQUE_INFO = {
    T1595: { ko: ['능동 스캐닝', '외부 공격자가 웹 경로(/wp-login.php, /.git 등)나 열린 포트를 무작위로 찔러보며 취약점을 탐색합니다.'], en: ['Active Scanning', 'Attacker probes public endpoints and ports to discover vulnerabilities.'], ja: ['アクティブスキャン', '公開エンドポイントやポートを探索して脆弱性を探ります。'] },
    T1590: { ko: ['네트워크 정보 수집', '공격 전 대상 도메인, IP 대역, 인프라 구성 정보를 수집합니다.'], en: ['Gather Victim Network Info', 'Collects target domain, IP, and network topology details.'], ja: ['ネットワーク情報収集', '対象ドメインやIP構成情報を収集します。'] },
    T1190: { ko: ['공개 앱 취약점 악용', '인터넷에 노출된 웹 서버나 API의 취약점(SQLi, RCE 등)을 악용해 최초 침투합니다.'], en: ['Exploit Public-Facing App', 'Exploits vulnerabilities in internet-exposed web apps or APIs.'], ja: ['公開アプリの脆弱性悪用', 'インターネット公開Web/APIの脆弱性を突いて侵入します。'] },
    'T1566.001': { ko: ['스피어피싱 첨부파일', '임직원에게 악성 문서/첨부파일이 담긴 피싱 이메일을 보내 실행을 유도합니다.'], en: ['Spearphishing Attachment', 'Sends targeted phishing emails with malicious attachments.'], ja: ['スピアフィッシング添付', '悪性添付ファイル付きフィッシングメールで侵入します。'] },
    T1078: { ko: ['정상 계정 악용', '유출되거나 탈취한 정상 사용자/관리자 계정으로 로그인해 탐지를 피합니다.'], en: ['Valid Accounts', 'Uses stolen legitimate credentials to blend in with normal traffic.'], ja: ['正規アカウント悪用', '窃取した正規アカウントでログインし検知を回避します。'] },
    'T1078.004': { ko: ['클라우드 계정 악용', '탈취한 클라우드 IAM/SSO 계정으로 비정상 지역이나 시간대에 접속합니다.'], en: ['Cloud Accounts', 'Abuses compromised cloud IAM or SSO accounts (e.g., impossible travel).'], ja: ['クラウドアカウント悪用', '侵害されたクラウドIAM/SSOアカウントを不正利用します。'] },
    'T1195.002': { ko: ['소프트웨어 공급망 침해', 'CI/CD 파이프라인이나 빌드 스크립트를 변조해 악성 코드를 심습니다.'], en: ['Compromise Software Supply Chain', 'Tampers with CI/CD pipelines or build artifacts.'], ja: ['サプライチェーン侵害', 'CI/CDパイプラインやビルド成果物を改ざんします。'] },
    T1059: { ko: ['명령어 · 스크립트 실행', '셸이나 스크립트 인터프리터를 통해 악성 명령을 실행합니다.'], en: ['Command & Scripting Interpreter', 'Executes malicious commands via system shells or scripts.'], ja: ['コマンド・スクリプト実行', 'シェルやスクリプトで悪性コマンドを実行します。'] },
    'T1059.001': { ko: ['PowerShell 악용', 'Windows PowerShell로 난독화된 악성 페이로드나 다운로드 명령을 실행합니다.'], en: ['PowerShell', 'Runs obfuscated or encoded malicious commands via PowerShell.'], ja: ['PowerShell 悪用', 'PowerShellで難読化された悪性コマンドを実行します。'] },
    'T1059.002': { ko: ['AppleScript 악용', 'macOS 환경에서 AppleScript/osascript로 악성 행위를 수행합니다.'], en: ['AppleScript', 'Executes malicious scripts on macOS via osascript.'], ja: ['AppleScript 悪用', 'macOS上でosascriptを実行します。'] },
    'T1059.004': { ko: ['Unix 셸 악용', 'Linux/컨테이너 환경에서 bash/sh로 악성 명령을 실행합니다.'], en: ['Unix Shell', 'Executes malicious commands using bash/sh on Linux hosts.'], ja: ['Unix シェル悪用', 'Linux環境でbash/sh経由の悪性コマンドを実行します。'] },
    T1609: { ko: ['컨테이너 명령 실행', 'Kubernetes exec 등으로 실행 중인 컨테이너 내부에 명령을 주입합니다.'], en: ['Container Administration Command', 'Runs commands inside containers via Kubernetes exec API.'], ja: ['コンテナ管理コマンド', 'Kubernetes exec等でコンテナ内にコマンドを実行します。'] },
    T1610: { ko: ['악성 컨테이너 배포', '권한이 높은 악성 컨테이너나 Pod를 클러스터에 새로 띄웁니다.'], en: ['Deploy Container', 'Deploys a rogue or privileged container into the cluster.'], ja: ['コンテナ展開', '不正または特権コンテナをクラスタへ展開します。'] },
    T1098: { ko: ['계정 권한 조작 (지속성)', '탈취한 계정에 새 액세스 키·SSH 키·관리자 역할을 추가해 재접속 통로를 확보합니다.'], en: ['Account Manipulation', 'Adds keys or roles to maintain persistent access.'], ja: ['アカウント操作', 'アクセスキーや権限を追加して永続アクセスを確保します。'] },
    T1611: { ko: ['컨테이너 탈출 (Escape)', '특권 컨테이너나 호스트 마운트를 악용해 컨테이너 밖 호스트 OS 권한을 탈취합니다.'], en: ['Escape to Host', 'Breaks out of a container to gain host OS privileges.'], ja: ['ホストへの脱出', '特権コンテナからホストOSへ脱出します。'] },
    'T1003.001': { ko: ['LSASS 메모리 크리덴셜 덤프', 'Windows LSASS 프로세스 메모리에서 비밀번호 해시와 인증 토큰을 추출합니다.'], en: ['LSASS Memory', 'Dumps credentials from Windows LSASS process memory.'], ja: ['LSASS メモリダンプ', 'Windows LSASSメモリから認証情報を抽出します。'] },
    'T1003.008': { ko: ['/etc/passwd · shadow 탈취', 'Linux 시스템의 계정/패스워드 해시 파일을 읽어 자격 증명을 탈취합니다.'], en: ['/etc/passwd and /etc/shadow', 'Reads Linux password hash files to harvest credentials.'], ja: ['/etc/shadow 窃取', 'Linuxのパスワードハッシュファイルを読み取ります。'] },
    'T1555.001': { ko: ['macOS 키체인 탈취', 'macOS Keychain에 저장된 비밀번호와 인증서를 추출합니다.'], en: ['Keychain', 'Extracts stored credentials from macOS Keychain.'], ja: ['キーチェーン窃取', 'macOS Keychainから認証情報を抽出します。'] },
    'T1552.004': { ko: ['개인키(Private Key) 탈취', '서버나 단말에 저장된 SSH/TLS 개인키 파일을 찾아 탈취합니다.'], en: ['Private Keys', 'Harvests SSH or TLS private keys stored on disk.'], ja: ['秘密鍵の窃取', '端末やサーバ内のSSH/TLS秘密鍵を窃取します。'] },
    'T1552.005': { ko: ['클라우드 메타데이터(IMDS) 탈취', '169.254.169.254 메타데이터 서비스에서 임시 클라우드 IAM 자격 증명을 빼냅니다.'], en: ['Cloud Instance Metadata API', 'Steals temporary IAM credentials via cloud IMDS/SSRF.'], ja: ['クラウドIMDS窃取', 'メタデータAPI経由で一時IAM認証情報を取得します。'] },
    'T1552.007': { ko: ['컨테이너/K8s 시크릿 탈취', 'Kubernetes Secrets나 환경변수에 저장된 API 키·DB 비밀번호를 조회합니다.'], en: ['Container API / Secrets', 'Reads Kubernetes Secrets or container environment credentials.'], ja: ['コンテナシークレット窃取', 'Kubernetes Secretsや環境変数から鍵を取得します。'] },
    T1110: { ko: ['무차별 대입 공격 (Brute Force)', '반복적인 로그인 시도로 비밀번호를 추측해 계정 침투를 시도합니다.'], en: ['Brute Force', 'Repeatedly guesses passwords to gain unauthorized login.'], ja: ['ブルートフォース', 'ログイン試行を繰り返してパスワードを突破します。'] },
    'T1110.004': { ko: ['크리덴셜 스터핑', '외부에서 유출된 아이디/비밀번호 조합을 대량으로 대입해 로그인을 시도합니다.'], en: ['Credential Stuffing', 'Reuses leaked username/password pairs across login portals.'], ja: ['クレデンシャルスタッフィング', '流出したID/パスワード一覧で大量ログインを試行します。'] },
    T1087: { ko: ['계정 목록 탐색', '시스템이나 디렉터리에서 어떤 사용자·관리자 계정이 있는지 조회합니다.'], en: ['Account Discovery', 'Enumerates user and admin accounts in the environment.'], ja: ['アカウント探索', '環境内のユーザーや管理者アカウントを列挙します。'] },
    'T1087.004': { ko: ['클라우드 계정 탐색', '클라우드 IAM 사용자·역할 목록을 조회해 고권한 계정을 찾습니다.'], en: ['Cloud Account Discovery', 'Lists cloud IAM users and roles to find high-privilege targets.'], ja: ['クラウドアカウント探索', 'クラウドIAMユーザーやロールを列挙します。'] },
    T1526: { ko: ['클라우드 서비스 탐색', '클라우드 내 S3 버킷, DB, 시크릿 저장소 등 주요 서비스 자산을 탐색합니다.'], en: ['Cloud Service Discovery', 'Enumerates cloud storage, databases, and control-plane services.'], ja: ['クラウドサービス探索', 'クラウド内のストレージやDB資産を列挙します。'] },
    T1021: { ko: ['원격 서비스 측면 이동', 'SSH, RDP, VPN 등을 통해 침해된 자산에서 다른 내부 서버로 이동합니다.'], en: ['Remote Services', 'Moves laterally to other internal hosts via SSH, RDP, or VPN.'], ja: ['リモートサービス横移動', 'SSH/RDP等を使って他の内部サーバへ横展開します。'] },
    T1530: { ko: ['클라우드 스토리지 데이터 수집', 'S3 버킷이나 DB에서 고객 정보·백업 파일 등 민감 데이터를 대량 조회합니다.'], en: ['Data from Cloud Storage', 'Collects sensitive files or exports from cloud storage buckets.'], ja: ['クラウドストレージ収集', 'S3バケット等から機密データを大量取得します。'] },
    T1560: { ko: ['수집 데이터 압축/아카이빙', '유출 전 탈취한 파일들을 하나로 묶어 압축하거나 암호화합니다.'], en: ['Archive Collected Data', 'Compresses or stages stolen data before exfiltration.'], ja: ['収集データ圧縮', '持ち出し前にデータをアーカイブ・圧縮します。'] },
    'T1071.001': { ko: ['웹 프로토콜 C2 통신', '정상 HTTPS 트래픽처럼 위장해 외부 공격자 명령 제어(C2) 서버와 통신합니다.'], en: ['Web Protocols (C2)', 'Communicates with attacker C2 server over HTTP/HTTPS.'], ja: ['Webプロトコル C2', 'HTTP/HTTPS通信に偽装してC2サーバと通信します。'] },
    'T1071.004': { ko: ['DNS 터널링 C2', '긴 서브도메인 DNS 질의에 데이터를 숨겨 방화벽을 우회해 C2 통신합니다.'], en: ['DNS (C2 Tunneling)', 'Encodes C2 traffic or stolen data inside DNS queries.'], ja: ['DNS トンネリング C2', 'DNSクエリ内にデータを埋め込んでC2通信を行います。'] },
    T1048: { ko: ['대체 프로토콜 외부 유출', '기본 업무 채널이 아닌 외부 프로토콜로 민감 데이터를 몰래 빼돌립니다.'], en: ['Exfiltration Over Alternative Protocol', 'Exfiltrates data over non-standard network protocols.'], ja: ['代替プロトコル持ち出し', '通常と異なるプロトコルでデータを外部送信します。'] },
    'T1048.003': { ko: ['비암호화/DNS 대량 유출', 'DNS 쿼리 청크 등을 이용해 내부 데이터를 외부 공격자 도메인으로 유출합니다.'], en: ['Exfiltration Over Unencrypted/DNS', 'Streams stolen data out via encoded DNS chunks or raw sockets.'], ja: ['非暗号化/DNS 持ち出し', 'DNSチャンク等を用いて機密データを外部へ持ち出します。'] },
    T1567: { ko: ['웹 서비스 경유 유출', '외부 클라우드 스토리지나 웹 업로드로 탈취한 데이터를 반출합니다.'], en: ['Exfiltration Over Web Service', 'Uploads stolen data to external web/cloud services.'], ja: ['Webサービス経由持ち出し', '外部Web/クラウドへ機密データをアップロードします。'] },
    T1485: { ko: ['데이터 파괴', '중요 데이터베이스나 스토리지 파일을 삭제해 업무를 마비시킵니다.'], en: ['Data Destruction', 'Deletes critical databases or storage objects.'], ja: ['データ破壊', '重要なDBやファイルを削除します。'] },
    T1486: { ko: ['랜섬웨어 데이터 암호화', '단말·서버의 업무 파일을 대량 암호화해 복호화 대가를 요구합니다.'], en: ['Data Encrypted for Impact', 'Encrypts files at scale (ransomware impact).'], ja: ['ランサムウェア暗号化', 'ファイルを大量に暗号化して業務を停止させます。'] },
    T1490: { ko: ['백업·복구 기능 무력화', '랜섬웨어 실행 전 볼륨 섀도우 복사본이나 백업을 삭제해 복구를 방해합니다.'], en: ['Inhibit System Recovery', 'Deletes backups or shadow copies to prevent recovery.'], ja: ['システム復旧阻害', 'バックアップやシャドウコピーを削除して復旧を妨害します。'] },
  };

  function getTacticLabel(tactic) {
    const info = MITRE_TACTIC_LABELS[tactic];
    if (!info) return tactic;
    return info[state.lang] || info.en || tactic;
  }

  function getTechniqueInfo(techId) {
    const entry = MITRE_TECHNIQUE_INFO[techId];
    if (entry) {
      const pair = entry[state.lang] || entry.en;
      return { name: pair[0], desc: pair[1] };
    }
    return {
      name: techId,
      desc: state.lang === 'ko'
        ? '시뮬레이션된 공격 체인에서 관측된 MITRE ATT&CK 기법입니다.'
        : state.lang === 'ja'
          ? 'シミュレーションされた攻撃チェーンで観測された MITRE ATT&CK 手法です。'
          : 'MITRE ATT&CK technique observed in the simulated attack chain.',
    };
  }

  function renderMitreDetail(techId, tactic, count) {
    const card = $('mitre-detail-card');
    if (!card) return;
    if (!techId) {
      card.classList.add('hidden');
      return;
    }
    const info = getTechniqueInfo(techId);
    $('mitre-detail-id').textContent = techId;
    $('mitre-detail-name').textContent = info.name;
    $('mitre-detail-tactic').textContent = `${getTacticLabel(tactic)} (${tactic})`;
    $('mitre-detail-desc').textContent = info.desc;
    $('mitre-detail-count').textContent = t('dash.total_events', { n: count });
    card.classList.remove('hidden');
  }

  function renderMitreHeatmap() {
    const container = $('mitre-heatmap');
    const summaryCounts = (state.summary && state.summary.mitre_technique_counts) || {};
    const bmCov = (state.benchmark && state.benchmark.mitre_technique_coverage) || {};

    const techByTactic = new Map();
    for (const t of TACTIC_ORDER) techByTactic.set(t, new Map());

    const ensureEntry = (tactic, techId) => {
      const tac = techByTactic.has(tactic) ? tactic : 'Impact';
      const map = techByTactic.get(tac);
      if (!map.has(techId)) map.set(techId, { count: summaryCounts[techId] || 0, detected: null });
      return map.get(techId);
    };

    const techToTactic = new Map([
      ['T1595', 'Reconnaissance'],
      ['T1590', 'Reconnaissance'],
      ['T1190', 'Initial Access'],
      ['T1566.001', 'Initial Access'],
      ['T1078', 'Initial Access'],
      ['T1078.004', 'Defense Evasion'],
      ['T1195.002', 'Initial Access'],
      ['T1059', 'Execution'],
      ['T1609', 'Execution'],
      ['T1610', 'Execution'],
      ['T1098', 'Persistence'],
      ['T1611', 'Privilege Escalation'],
      ['T1003.001', 'Credential Access'],
      ['T1003.008', 'Credential Access'],
      ['T1555.001', 'Credential Access'],
      ['T1552.004', 'Credential Access'],
      ['T1552.005', 'Credential Access'],
      ['T1087', 'Discovery'],
      ['T1087.004', 'Discovery'],
      ['T1526', 'Discovery'],
      ['T1021', 'Lateral Movement'],
      ['T1530', 'Collection'],
      ['T1071.001', 'Command and Control'],
      ['T1071.004', 'Command and Control'],
      ['T1048.003', 'Exfiltration'],
      ['T1485', 'Impact'],
      ['T1486', 'Impact'],
      ['T1490', 'Impact'],
    ]);
    if (state.catalog && state.catalog.attack_scenarios) {
      for (const sc of Object.values(state.catalog.attack_scenarios)) {
        const tacs = sc.mitre_tactics || [];
        (sc.mitre_techniques || []).forEach((tech, idx) => {
          const tac = tacs[Math.min(idx, Math.max(0, tacs.length - 1))];
          if (tac && !techToTactic.has(tech)) techToTactic.set(tech, tac);
        });
      }
    }

    for (const ev of state.events) {
      if (ev.isMalicious && ev.mitre) {
        ensureEntry(ev.tactic || techToTactic.get(ev.mitre) || 'Execution', ev.mitre);
      }
    }

    for (const [techId, cnt] of Object.entries(summaryCounts)) {
      let exists = false;
      for (const map of techByTactic.values()) {
        if (map.has(techId)) {
          map.get(techId).count = Math.max(map.get(techId).count, cnt);
          exists = true;
        }
      }
      if (!exists && cnt > 0) {
        const e = ensureEntry(techToTactic.get(techId) || 'Execution', techId);
        e.count = cnt;
      }
    }

    for (const [techId, info] of Object.entries(bmCov)) {
      let found = false;
      for (const map of techByTactic.values()) {
        if (map.has(techId)) {
          map.get(techId).detected = info.detected;
          map.get(techId).count = Math.max(map.get(techId).count, info.total_events);
          found = true;
        }
      }
      if (!found) {
        const e = ensureEntry(techToTactic.get(techId) || 'Execution', techId);
        e.count = info.total_events;
        e.detected = info.detected;
      }
    }

    const activeTactics = Array.from(techByTactic.entries()).filter(([, m]) => m.size > 0);
    if (activeTactics.length === 0) {
      state.selectedMitreTech = null;
      renderMitreDetail(null);
      container.innerHTML = `<p class="muted">${escapeHtml(t('mitre.empty'))}</p>`;
      return;
    }

    const techLookup = new Map();
    for (const [tactic, techs] of activeTactics) {
      for (const [techId, meta] of techs.entries()) {
        techLookup.set(techId, { tactic, count: meta.count });
      }
    }
    if (!state.selectedMitreTech || !techLookup.has(state.selectedMitreTech)) {
      const firstEntry = techLookup.entries().next().value;
      state.selectedMitreTech = firstEntry ? firstEntry[0] : null;
    }

    container.innerHTML = activeTactics
      .map(([tactic, techs]) => {
        const localTac = getTacticLabel(tactic);
        const showSub = localTac !== tactic;
        const cells = Array.from(techs.entries())
          .sort((a, b) => b[1].count - a[1].count)
          .map(([techId, meta]) => {
            const heatCls = meta.count >= 7 ? 'heat-high' : meta.count >= 3 ? 'heat-med' : 'heat-low';
            const selCls = state.selectedMitreTech === techId ? ' selected' : '';
            const info = getTechniqueInfo(techId);
            return `
              <div class="tech-cell ${heatCls}${selCls}" data-mitre-tech="${escapeHtml(techId)}" title="${escapeHtml(info.desc)}">
                <div class="tech-cell-top">
                  <strong class="mono">${escapeHtml(techId)}</strong>
                  <span class="mono">${meta.count}</span>
                </div>
                <span class="tech-cell-name">${escapeHtml(info.name)}</span>
              </div>
            `;
          })
          .join('');
        return `
          <div class="tactic-col">
            <div class="tactic-title">
              <div>${escapeHtml(localTac)}</div>
              ${showSub ? `<div class="tactic-sub">${escapeHtml(tactic)}</div>` : ''}
            </div>
            ${cells}
          </div>
        `;
      })
      .join('');

    if (state.selectedMitreTech && techLookup.has(state.selectedMitreTech)) {
      const selMeta = techLookup.get(state.selectedMitreTech);
      renderMitreDetail(state.selectedMitreTech, selMeta.tactic, selMeta.count);
    }

    container.querySelectorAll('.tech-cell[data-mitre-tech]').forEach((cell) => {
      cell.addEventListener('click', () => {
        const techId = cell.getAttribute('data-mitre-tech');
        if (!techId || !techLookup.has(techId)) return;
        state.selectedMitreTech = techId;
        container.querySelectorAll('.tech-cell').forEach((c) => {
          c.classList.toggle('selected', c.getAttribute('data-mitre-tech') === techId);
        });
        const meta = techLookup.get(techId);
        renderMitreDetail(techId, meta.tactic, meta.count);
      });
    });
  }

  /* Game-Style Interactive Spotlight Help Tour */
  function getTourSteps() {
    const lang = state.lang;
    if (lang === 'ko') {
      return [
        {
          view: 'dashboard',
          selector: '.sidebar',
          title: 'ARCHSIM 보안 로그 시뮬레이터에 오신 것을 환영합니다!',
          body: '인프라 구성도(YAML, Terraform, K8s, 자연어)를 넣으면 실제 같은 정상·공격 보안 로그를 생성해주는 도구입니다. 왼쪽 메뉴로 5개 화면을 오갈 수 있습니다.',
          bullets: [
            '처음 보이는 데이터는 체험용 기본 샘플(Enterprise SaaS)입니다.',
            '하단에서 한국어/EN/日本語 언어와 라이트/다크 테마를 즉시 바꿀 수 있습니다.',
          ],
        },
        {
          view: 'dashboard',
          selector: '#cmdbar-actions',
          title: '상단 핵심 액션 버튼',
          body: '어느 화면에 있든 상단 버튼으로 시뮬레이션을 제어하고 결과를 내려받을 수 있습니다.',
          bullets: [
            '액터 예측: 로그는 만들지 않고 사용자·시스템·공격자 수만 빠르게 예측합니다.',
            '시뮬레이션 실행: 전체 공격 체인과 정상 트래픽 로그를 새로 생성합니다.',
            '내보내기: 생성된 전체 로그를 JSON/OCSF/Syslog/CloudTrail 등 파일로 다운로드합니다.',
          ],
        },
        {
          view: 'dashboard',
          selector: '#view-dashboard .kpi-strip',
          title: '대시보드 (종합 현황)',
          body: '방금 실행한 시뮬레이션의 핵심 수치와 분포를 한눈에 확인하는 화면입니다.',
          bullets: [
            '예측된 액터 수(정상 vs 위협)와 생성된 총 이벤트 수를 요약합니다.',
            '아래 피드의 이벤트를 클릭하면 원본 로그 상세 화면으로 바로 이동합니다.',
          ],
        },
        {
          view: 'graph',
          selector: '#topology-container',
          title: '자산 그래프 (외부 → DMZ → 내부)',
          body: '인프라 자산이 왼쪽(외부 공개) → 가운데(DMZ) → 오른쪽(내부 앱·데이터) 순으로 자동 배치됩니다.',
          bullets: [
            '빨간 테두리·점선은 공격이 관측된 자산과 경로, 주황색은 외부 공개 자산입니다.',
            '노드 드래그 이동, 배경 드래그 패닝, 휠 줌, 상단 "▶ 트래픽 재생"으로 공격 흐름을 볼 수 있습니다.',
          ],
        },
        {
          view: 'events',
          selector: '#view-events',
          title: '이벤트 · 트래픽 (보안 로그 탐색기)',
          body: '생성된 모든 정상·악성 보안 로그를 시간대별·소스별·심각도별로 분석하는 곳입니다.',
          bullets: [
            '상단 막대 타임라인을 클릭하면 해당 시간 구간의 로그만 필터링됩니다.',
            '행을 클릭하면 오른쪽에 실제 JSON/OCSF/Syslog/CEF 원본 페이로드가 표시됩니다.',
          ],
        },
        {
          view: 'mitre',
          selector: '#view-mitre',
          title: 'MITRE ATT&CK 매트릭스',
          body: '이번 시뮬레이션에서 공격자가 사용한 국제 표준 공격 전술(열)과 구체적 기법(카드)을 정리해 보여줍니다.',
          bullets: [
            '색이 진할수록 해당 기법의 공격 이벤트가 많이 발생했다는 뜻입니다.',
            '아무 카드나 클릭하면 쉬운 설명과 함께 "해당 공격 로그 보기"로 바로 이동할 수 있습니다.',
          ],
        },
        {
          view: 'scope',
          selector: '#scope-arch-card',
          title: '1단계: 토폴로지 만들기 (직접 입력 · ✨ AI 생성)',
          body: '내 인프라 명세를 직접 넣거나, 상단 "✨ 새 토폴로지 만들기 (AI)"로 자연어 설명에서 검증된 YAML을 자동 생성합니다.',
          bullets: [
            '좌측 하단 "규칙 모드 ⚙" 버튼에서 무료 로컬 Ollama나 Gemini/OpenAI API 키를 즉시 연결할 수 있습니다.',
            'YAML 생성이 끝나면 바로 화면을 넘기지 않고 다음 단계(AI 시나리오 / 내장 시나리오 / 바로 실행)를 선택할 수 있습니다.',
          ],
        },
        {
          view: 'scope',
          selector: '#scope-scenarios-card',
          title: '2단계: 공격 시나리오 선택 (내장 10종 · ✨ AI 생성)',
          body: '만든 토폴로지에 어떤 공격을 실행할지 정하는 단계입니다.',
          bullets: [
            '내장 MITRE ATT&CK 시나리오 10종을 "자동 선택"하거나 원하는 시나리오만 클릭해서 고를 수 있습니다.',
            '또는 "✨ AI 공격 시나리오" 버튼으로 현재 토폴로지에 맞는 새 공격 시나리오를 AI로 만들고 불변식 검증까지 통과시킬 수 있습니다.',
          ],
        },
        {
          view: 'scope',
          selector: '#scope-params-card',
          title: '3단계: 시뮬레이션 파라미터 & ? 도움말',
          body: '규모(액터 수), 위협 비율(%), 시간 범위, 난수 시드, 로그 출력 포맷(OCSF/Syslog/CloudTrail 등)을 조절한 뒤 "시뮬레이션 실행"을 누릅니다.',
          bullets: [
            '각 옵션 옆의 (?) 아이콘에 마우스를 올리면 정확한 뜻이 바로 표시됩니다.',
            '정답 라벨 제거를 체크하면 실제 운영 환경처럼 공격자 표시가 없는 로그가 생성됩니다.',
          ],
        },
        {
          view: 'scope',
          selector: '#btn-help-tour',
          title: '준비 완료! 언제든 다시 볼 수 있어요',
          body: '이제 토폴로지를 수정하고 "시뮬레이션 실행"을 눌러 직접 체험해보세요!',
          bullets: [
            '상단 "? 도움말" 버튼을 누르면 이 가이드를 언제든 다시 열 수 있습니다.',
            '단축키 ⌘K (또는 Ctrl+K)로 화면·자산·언어를 빠르게 검색할 수도 있습니다.',
          ],
        },
      ];
    }
    if (lang === 'ja') {
      return [
        { view: 'dashboard', selector: '.sidebar', title: 'ARCHSIM へようこそ！', body: 'インフラ構成(YAML/Terraform/K8s/自然言語)からリアルな正常・攻撃セキュリティログを生成するシミュレーターです。', bullets: ['初期表示は体験用サンプル(Enterprise SaaS)です。', '下部で言語(한국어/EN/日本語)とテーマを切り替えられます。'] },
        { view: 'dashboard', selector: '#cmdbar-actions', title: '上部アクションボタン', body: 'どの画面からでもシミュレーション実行やログのエクスポートが可能です。', bullets: ['アクター予測: ログを生成せずアクター数のみ高速予測。', 'シミュレーション実行: 攻撃チェーンと通常ログを生成。', 'エクスポート: 全ログをファイル出力します。'] },
        { view: 'dashboard', selector: '#view-dashboard .kpi-strip', title: 'ダッシュボード概要', body: '予測アクター数、生成イベント数、深刻度分布、ライブフィードを一目で確認できます。', bullets: ['フィードの行をクリックするとログ詳細画面へ移動します。'] },
        { view: 'graph', selector: '#topology-container', title: '資産グラフ (外部 → DMZ → 内部)', body: '左から右へ 外部公開 → DMZ → 内部アプリ/データ の順に自動配置されます。', bullets: ['赤枠は攻撃検知資産、ドラッグ移動・ズーム・「▶ フロー再生」に対応しています。'] },
        { view: 'events', selector: '#view-events', title: 'イベント・通信ログ探索', body: '生成された全イベントを時間帯・ソース・深刻度で絞り込み、生ペイロードを確認できます。', bullets: ['タイムライン棒グラフをクリックすると時間帯フィルタが掛かります。'] },
        { view: 'mitre', selector: '#view-mitre', title: 'MITRE ATT&CK マトリクス', body: '攻撃者の戦術(列)と具体的手法(カード)をヒートマップ表示します。', bullets: ['カードをクリックすると解説と該当攻撃ログへのショートカットが表示されます。'] },
        { view: 'scope', selector: '#scope-arch-card', title: 'ステップ1: トポロジ作成 (直接入力 · ✨ AI生成)', body: 'インフラ仕様を貼り付けるか、「✨ 新規トポロジ作成 (AI)」で自然言語から検証済みYAMLを自動生成します。', bullets: ['左下の「ルールモード ⚙」からローカルOllamaやGemini/OpenAI APIを即時切替できます。', '生成後は画面遷移せず、次のステップ（AIシナリオ・内蔵シナリオ・即実行）を選べます。'] },
        { view: 'scope', selector: '#scope-scenarios-card', title: 'ステップ2: 攻撃シナリオ選択 (内蔵10種 · ✨ AI生成)', body: '作成したトポロジに対して実行する攻撃チェーンを選びます。', bullets: ['内蔵シナリオの「自動選択」や手動選択のほか、「✨ AI シナリオ」で新しい攻撃チェーンを作成・検証できます。'] },
        { view: 'scope', selector: '#scope-params-card', title: 'ステップ3: シミュレーション設定と (?) ヒント', body: '規模、脅威比率(%)、期間、シード値、出力形式を調整して「シミュレーション実行」を押します。', bullets: ['各項目の (?) にカーソルを合わせると詳しい説明が表示されます。'] },
        { view: 'scope', selector: '#btn-help-tour', title: '準備完了！', body: '右上の「? ヘルプ」からいつでもこのガイドを再表示できます。', bullets: ['⌘K / Ctrl+K でコマンドパレットも利用できます。'] },
      ];
    }
    return [
      { view: 'dashboard', selector: '.sidebar', title: 'Welcome to ARCHSIM!', body: 'Generate realistic benign & attack security logs from any infrastructure spec (YAML, Terraform, K8s, Docker Compose, or natural language).', bullets: ['The initial screen shows a pre-loaded Enterprise SaaS demo.', 'Switch language (한국어/EN/日本語) and Light/Dark theme at the bottom of the sidebar.'] },
      { view: 'dashboard', selector: '#cmdbar-actions', title: 'Top Command Actions', body: 'Control simulations and export full datasets from any view.', bullets: ['Predict: Quickly estimate human, machine, and threat actors without generating logs.', 'Run Simulation: Execute full attack chains & baseline traffic.', 'Export: Download all generated logs in your chosen format.'] },
      { view: 'dashboard', selector: '#view-dashboard .kpi-strip', title: 'Dashboard Overview', body: 'Monitor predicted actors, total/malicious events, severity breakdown, and the live attack feed.', bullets: ['Click any row in the live feed to jump directly to its full raw payload.'] },
      { view: 'graph', selector: '#topology-container', title: 'Asset Graph (External → DMZ → Internal)', body: 'Assets flow left-to-right from External/Outbound → DMZ/Boundary → Internal App & Data tiers.', bullets: ['Red outlines/edges indicate observed attacks; amber indicates internet-exposed assets.', 'Drag nodes, pan/zoom canvas, or click "▶ Replay Flow" to watch live packet paths.'] },
      { view: 'events', selector: '#view-events', title: 'Events & Traffic Explorer', body: 'Filter simulated security logs by time bucket, log source, severity, or keyword search.', bullets: ['Click any bar in the timeline to filter that time window, and click rows to inspect raw payloads.'] },
      { view: 'mitre', selector: '#view-mitre', title: 'MITRE ATT&CK Matrix', body: 'Columns represent attacker goals (Tactics) and cards represent concrete methods (Techniques).', bullets: ['Darker heat colors mean more attack events.', 'Click any technique card to read its plain-language explanation and jump to its attack logs.'] },
      { view: 'scope', selector: '#scope-arch-card', title: 'Step 1: Create Topology (Paste or ✨ AI)', body: 'Paste YAML/Terraform/K8s/Docker Compose, or click "✨ New Topology (AI)" to generate verified YAML from plain language.', bullets: ['Click the bottom-left "Rule Mode ⚙" pill anytime to switch to local Ollama or Gemini/OpenAI API.', 'After generation, you stay here to pick Step 2 (AI Scenario, Auto-Select Built-in, or Run Simulation).'] },
      { view: 'scope', selector: '#scope-scenarios-card', title: 'Step 2: Choose Attack Scenarios (Built-in or ✨ AI)', body: 'Select which attack chains to run against your topology.', bullets: ['Use "Auto Select" or pick from 10 built-in MITRE ATT&CK scenarios.', 'Or click "✨ AI Scenario" to generate & verify a custom attack chain tailored to your new topology.'] },
      { view: 'scope', selector: '#scope-params-card', title: 'Step 3: Simulation Parameters & (?) Tooltips', body: 'Tune actor scale, threat ratio, time window, deterministic seed, and export log format, then click Run Simulation.', bullets: ['Hover or focus any (?) icon next to an option to see what it controls.', 'Check "Strip Ground-Truth Labels" for realistic unlabeled production-style logs.'] },
      { view: 'scope', selector: '#btn-help-tour', title: 'You Are Ready!', body: 'Edit your topology and click "Run Simulation" to start generating security telemetry.', bullets: ['Click "? Help" anytime to replay this interactive guide.', 'Press ⌘K (or Ctrl+K) to quickly jump to views, assets, or languages.'] },
    ];
  }

  function positionTourOverlay(selector) {
    const spotlight = $('tour-spotlight');
    const card = $('tour-card');
    if (!spotlight || !card) return;
    const target = selector ? document.querySelector(selector) : null;
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    if (!target || target.offsetWidth === 0 || target.offsetHeight === 0) {
      spotlight.style.top = '50%';
      spotlight.style.left = '50%';
      spotlight.style.width = '0px';
      spotlight.style.height = '0px';
      card.style.left = `${Math.max(16, Math.round((vw - card.offsetWidth) / 2))}px`;
      card.style.top = `${Math.max(16, Math.round((vh - card.offsetHeight) / 2))}px`;
      return;
    }

    const r = target.getBoundingClientRect();
    const pad = 6;
    const sTop = Math.max(4, r.top - pad);
    const sLeft = Math.max(4, r.left - pad);
    const sW = Math.min(vw - sLeft - 4, r.width + pad * 2);
    const sH = Math.min(vh - sTop - 4, r.height + pad * 2);

    spotlight.style.top = `${sTop}px`;
    spotlight.style.left = `${sLeft}px`;
    spotlight.style.width = `${sW}px`;
    spotlight.style.height = `${sH}px`;

    const cw = card.offsetWidth || 380;
    const ch = card.offsetHeight || 240;
    const gap = 14;
    let cLeft;
    let cTop;

    if (sLeft + sW + gap + cw <= vw - 12) {
      cLeft = sLeft + sW + gap;
      cTop = Math.min(vh - ch - 14, Math.max(14, sTop));
    } else if (sLeft - gap - cw >= 12) {
      cLeft = sLeft - gap - cw;
      cTop = Math.min(vh - ch - 14, Math.max(14, sTop));
    } else if (sTop + sH + gap + ch <= vh - 12) {
      cLeft = Math.min(vw - cw - 14, Math.max(14, sLeft));
      cTop = sTop + sH + gap;
    } else if (sTop - gap - ch >= 12) {
      cLeft = Math.min(vw - cw - 14, Math.max(14, sLeft));
      cTop = sTop - gap - ch;
    } else {
      cLeft = Math.max(14, Math.round((vw - cw) / 2));
      cTop = Math.max(14, Math.round((vh - ch) / 2));
    }

    card.style.left = `${Math.round(cLeft)}px`;
    card.style.top = `${Math.round(cTop)}px`;
  }

  function renderTourStep() {
    const steps = getTourSteps();
    const idx = Math.max(0, Math.min(steps.length - 1, state.tourStepIdx));
    state.tourStepIdx = idx;
    const step = steps[idx];

    if (step.view && state.activeView !== step.view) {
      switchView(step.view);
    }

    $('tour-step-badge').textContent = `STEP ${idx + 1} / ${steps.length}`;
    $('tour-title').textContent = step.title;
    $('tour-body').textContent = step.body;
    $('tour-bullets').innerHTML = (step.bullets || []).map((b) => `<li>${escapeHtml(b)}</li>`).join('');
    $('tour-dots').innerHTML = steps
      .map((_, i) => `<button type="button" class="tour-dot${i === idx ? ' active' : ''}" data-tour-dot="${i}" aria-label="Step ${i + 1}"></button>`)
      .join('');
    $('tour-dots').querySelectorAll('.tour-dot').forEach((dot) => {
      dot.addEventListener('click', () => {
        state.tourStepIdx = parseInt(dot.getAttribute('data-tour-dot'), 10);
        renderTourStep();
      });
    });

    $('btn-tour-prev').disabled = idx === 0;
    $('btn-tour-next').textContent = idx === steps.length - 1 ? t('tour.finish') : t('tour.next');

    requestAnimationFrame(() => {
      const target = step.selector ? document.querySelector(step.selector) : null;
      if (target && target.scrollIntoView) {
        target.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
      requestAnimationFrame(() => positionTourOverlay(step.selector));
    });
  }

  function startTour(stepIdx = 0) {
    state.tourActive = true;
    state.tourStepIdx = stepIdx;
    $('tour-overlay').classList.remove('hidden');
    renderTourStep();
  }

  function closeTour(markSeen = true) {
    state.tourActive = false;
    $('tour-overlay').classList.add('hidden');
    if (markSeen) {
      try {
        localStorage.setItem('archsim.tour_seen', '1');
      } catch (_) {
        // ignore storage errors
      }
    }
  }

  function stopSimReplay() {
    state.simPlaying = false;
    if (state.simPlayTimer !== null) {
      clearTimeout(state.simPlayTimer);
      state.simPlayTimer = null;
    }
    const playBtn = $('btn-sim-play');
    if (playBtn) playBtn.textContent = t('simv.play');
  }

  function getActiveSimCampaign() {
    const camps = state.campaigns || [];
    if (camps.length === 0) return null;
    const idx = Math.max(0, Math.min(camps.length - 1, state.simCampaignIdx || 0));
    state.simCampaignIdx = idx;
    return camps[idx];
  }

  function renderSimStepInspector(camp, step) {
    const insp = $('sim-step-inspector');
    if (!insp) return;
    if (!camp || !step) {
      insp.innerHTML = `<p class="muted">${escapeHtml(t('simv.select_step'))}</p>`;
      return;
    }
    const techInfo = MITRE_TECHNIQUE_INFO[step.mitre_technique];
    const techNote = techInfo ? (techInfo[state.lang] || techInfo.en || []) : null;
    const tacticMap = MITRE_TACTIC_LABELS[step.mitre_tactic];
    const tacticName = tacticMap ? (tacticMap[state.lang] || tacticMap.en) : (step.mitre_tactic || '-');
    const shortTs = step.timestamp ? step.timestamp.replace('T', ' ').slice(0, 19) : '-';

    insp.innerHTML = `
      <div class="sim-insp-kv">
        <span class="muted">Timestamp</span><strong class="mono">${escapeHtml(shortTs)} UTC</strong>
        <span class="muted">Scenario</span><strong>${escapeHtml(camp.scenario_name)} (${escapeHtml(camp.scenario_id)})</strong>
        <span class="muted">Actor</span><span class="mono">${escapeHtml(camp.username)} (${escapeHtml(camp.actor_category)})</span>
        <span class="muted">Route</span><strong class="mono">${escapeHtml(step.src_component)} (${escapeHtml(step.src_ip)}) → ${escapeHtml(step.dst_component)} (${escapeHtml(step.dst_ip || '-')})</strong>
        <span class="muted">MITRE</span><span><strong>${escapeHtml(tacticName)}</strong> · <span class="badge mono">${escapeHtml(step.mitre_technique || '-')}</span></span>
        <span class="muted">Action</span><span class="mono">${escapeHtml(step.action)} · <span class="pill pill-sev-${escapeHtml(step.severity)}">${escapeHtml(step.severity)}</span> · ${escapeHtml(step.outcome)}</span>
        <span class="muted">Log Source</span><span class="mono">${escapeHtml(step.log_source)} (${escapeHtml(step.vendor)})</span>
      </div>
      ${techNote ? `<div class="sim-narrative"><strong>${escapeHtml(techNote[0])}</strong> — ${escapeHtml(techNote[1])}</div>` : ''}
      ${step.snippet ? `<div class="sim-step-snippet mono">${escapeHtml(step.snippet)}</div>` : ''}
      <pre class="sim-insp-pre mono">${escapeHtml(JSON.stringify(step.details || {}, null, 2))}</pre>
    `;
  }

  function renderSimActiveState() {
    const camp = getActiveSimCampaign();
    const narrativeEl = $('sim-narrative');
    const pathEl = $('sim-path-strip');
    const progressEl = $('sim-play-progress');
    const counterEl = $('sim-step-counter');
    if (!camp || !camp.steps || camp.steps.length === 0) {
      if (progressEl) progressEl.style.width = '0%';
      if (counterEl) counterEl.textContent = '0 / 0';
      if (pathEl) pathEl.innerHTML = '';
      if (narrativeEl) {
        const msg = state.campaignsStripped ? t('simv.stripped_note') : t('simv.no_campaigns');
        narrativeEl.innerHTML = `<span class="muted">${escapeHtml(msg)}</span>`;
      }
      renderSimStepInspector(null, null);
      return;
    }

    const total = camp.steps.length;
    const idx = Math.max(0, Math.min(total - 1, state.simStepIdx || 0));
    state.simStepIdx = idx;
    const step = camp.steps[idx];

    if (counterEl) counterEl.textContent = `${idx + 1} / ${total}`;
    if (progressEl) progressEl.style.width = `${Math.round(((idx + 1) / total) * 100)}%`;

    const shortTime = step.timestamp ? step.timestamp.slice(11, 19) : '--:--:--';
    const tacticMap = MITRE_TACTIC_LABELS[step.mitre_tactic];
    const tacticName = tacticMap ? (tacticMap[state.lang] || tacticMap.en) : (step.mitre_tactic || '-');
    if (narrativeEl) {
      narrativeEl.innerHTML = `<strong>STEP ${idx + 1}/${total}</strong> · ${escapeHtml(
        t('simv.narrative_fmt', {
          time: shortTime,
          actor: camp.username,
          cat: camp.actor_category,
          action: step.action,
          dst: step.dst_component,
          tactic: tacticName,
          tech: step.mitre_technique || '-',
          outcome: step.outcome,
        })
      )}`;
    }

    // Build ordered unique hop chain for this campaign
    const hops = [];
    const seen = new Set();
    const firstSrc = camp.steps[0].src_component || 'external';
    hops.push({ id: firstSrc, role: firstSrc === 'external' ? 'network' : 'endpoint' });
    seen.add(firstSrc);
    for (const s of camp.steps) {
      if (s.dst_component && !seen.has(s.dst_component)) {
        seen.add(s.dst_component);
        hops.push({ id: s.dst_component, role: s.dst_role || 'workload' });
      }
    }
    const visited = new Set([firstSrc]);
    for (let i = 0; i <= idx; i += 1) {
      if (camp.steps[i].dst_component) visited.add(camp.steps[i].dst_component);
    }
    if (pathEl) {
      pathEl.innerHTML = hops
        .map((h, hIdx) => {
          const roleTag = (DEVICE_ROLE_STYLE[h.role] || DEVICE_ROLE_STYLE.workload).tag;
          const isAct = h.id === step.dst_component;
          const isVis = visited.has(h.id);
          const cls = `sim-hop-node${isAct ? ' is-active' : (isVis ? ' is-visited' : '')}`;
          const arrow = hIdx > 0 ? '<span class="sim-hop-arrow">&rarr;</span>' : '';
          return `${arrow}<span class="${cls}">[${escapeHtml(roleTag)}] ${escapeHtml(h.id)}</span>`;
        })
        .join('');
    }

    document.querySelectorAll('#sim-storyboard-list .sim-step-card').forEach((card, i) => {
      card.classList.toggle('is-active', i === idx);
      if (i === idx && state.simPlaying) {
        card.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    });

    renderSimStepInspector(camp, step);
  }

  function renderSimulationStudio() {
    const sum = state.summary;
    const fleet = state.fleet;
    const camps = state.campaigns || [];
    const preset = (fleet && fleet.preset) || $('scale-preset').value || 'tiny';
    const durMin = $('duration-min').value || '60';

    if ($('sim-kpi-scale')) {
      $('sim-kpi-scale').textContent = `${preset.toUpperCase()} · ${durMin}m`;
      $('sim-kpi-scale-sub').textContent = sum
        ? `${sum.total_actors} actors (${sum.threat_actors} threat) · seed ${$('seed-input').value || 42}`
        : '—';
    }
    if ($('sim-kpi-fleet')) {
      const totalInst = (fleet && fleet.total_instances) || (state.architecture && state.architecture.components ? state.architecture.components.length : 0);
      const roles = (fleet && fleet.by_role) || {};
      $('sim-kpi-fleet').textContent = `${totalInst}`;
      $('sim-kpi-fleet-sub').textContent = `NET ${roles.network || 0} · SRV ${roles.workload || 0} · END ${roles.endpoint || 0} · DATA ${roles.data || 0}`;
    }
    if ($('sim-kpi-campaigns')) {
      const totalSteps = camps.reduce((acc, c) => acc + (c.step_count || 0), 0);
      $('sim-kpi-campaigns').textContent = String(camps.length);
      $('sim-kpi-campaigns-sub').textContent = sum
        ? `${totalSteps} steps · ${sum.malicious_events} mal / ${sum.benign_events} ben`
        : '—';
    }
    if ($('sim-kpi-verify')) {
      const v = state.lastSimVerify;
      if (v && v.topology && v.attack_chains) {
        const ok = v.topology.passed && v.attack_chains.passed;
        $('sim-kpi-verify').textContent = ok ? 'PASS' : 'WARN';
        $('sim-kpi-verify-sub').textContent = `Topo ${v.topology.checks_passed}/${v.topology.checks_total} · Attack ${v.attack_chains.checks_passed}/${v.attack_chains.checks_total}`;
      } else {
        $('sim-kpi-verify').textContent = '—';
        $('sim-kpi-verify-sub').textContent = '—';
      }
    }

    const sel = $('sim-campaign-select');
    const chipsEl = $('sim-campaign-chips');
    const listEl = $('sim-storyboard-list');
    const badgeEl = $('sim-storyboard-badge');
    if (!sel || !listEl) return;

    if (camps.length === 0) {
      sel.innerHTML = '<option value="0">—</option>';
      if (chipsEl) chipsEl.innerHTML = '';
      if (badgeEl) badgeEl.textContent = t('simv.steps_badge', { n: 0 });
      listEl.innerHTML = `<p class="muted">${escapeHtml(state.campaignsStripped ? t('simv.stripped_note') : t('simv.no_campaigns'))}</p>`;
      renderSimActiveState();
      return;
    }

    if (state.simCampaignIdx >= camps.length) state.simCampaignIdx = 0;
    sel.innerHTML = camps
      .map((c, i) => `<option value="${i}">#${i + 1} ${escapeHtml(c.scenario_name)} · ${escapeHtml(c.username)} (${c.step_count})</option>`)
      .join('');
    sel.value = String(state.simCampaignIdx);

    if (chipsEl) {
      chipsEl.innerHTML = camps
        .map((c, i) => `<button type="button" class="sim-campaign-chip${i === state.simCampaignIdx ? ' active' : ''}" data-camp-idx="${i}">#${i + 1} ${escapeHtml(c.scenario_name)} (${c.step_count})</button>`)
        .join('');
      chipsEl.querySelectorAll('.sim-campaign-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          stopSimReplay();
          state.simCampaignIdx = parseInt(btn.getAttribute('data-camp-idx'), 10) || 0;
          state.simStepIdx = 0;
          renderSimulationStudio();
        });
      });
    }

    const camp = getActiveSimCampaign();
    if (badgeEl) badgeEl.textContent = t('simv.steps_badge', { n: camp.steps.length });

    listEl.innerHTML = camp.steps
      .map((s, i) => {
        const shortTime = s.timestamp ? s.timestamp.slice(11, 19) : '--:--:--';
        const tacticMap = MITRE_TACTIC_LABELS[s.mitre_tactic];
        const tacticName = tacticMap ? (tacticMap[state.lang] || tacticMap.en) : (s.mitre_tactic || '-');
        return `
          <div class="sim-step-card sev-${escapeHtml(s.severity)}${i === state.simStepIdx ? ' is-active' : ''}" data-step-idx="${i}">
            <div class="sim-step-head">
              <span class="mono"><strong>#${s.step}</strong> · ${escapeHtml(shortTime)} UTC · ${escapeHtml(s.log_source)}</span>
              <span><span class="badge mono">${escapeHtml(s.mitre_technique || '-')}</span> <span class="pill pill-sev-${escapeHtml(s.severity)}">${escapeHtml(s.outcome)}</span></span>
            </div>
            <div class="sim-step-route mono">${escapeHtml(s.src_component)} &rarr; ${escapeHtml(s.dst_component)} · ${escapeHtml(s.action)} <span class="muted">(${escapeHtml(tacticName)})</span></div>
            ${s.snippet ? `<div class="sim-step-snippet mono">${escapeHtml(s.snippet)}</div>` : ''}
          </div>
        `;
      })
      .join('');

    listEl.querySelectorAll('.sim-step-card').forEach((card) => {
      card.addEventListener('click', () => {
        stopSimReplay();
        state.simStepIdx = parseInt(card.getAttribute('data-step-idx'), 10) || 0;
        renderSimActiveState();
      });
    });

    renderSimActiveState();
  }

  function scheduleSimReplayTick() {
    if (!state.simPlaying) return;
    const camp = getActiveSimCampaign();
    if (!camp || state.simStepIdx >= camp.steps.length - 1) {
      stopSimReplay();
      return;
    }
    const speedMs = parseInt(($('sim-speed-select') && $('sim-speed-select').value) || '950', 10) || 950;
    state.simPlayTimer = setTimeout(() => {
      state.simPlayTimer = null;
      if (!state.simPlaying) return;
      state.simStepIdx += 1;
      renderSimActiveState();
      scheduleSimReplayTick();
    }, speedMs);
  }

  function toggleSimReplay() {
    const camp = getActiveSimCampaign();
    if (!camp || !camp.steps || camp.steps.length === 0) return;
    if (state.simPlaying) {
      stopSimReplay();
      return;
    }
    if (state.simStepIdx >= camp.steps.length - 1) {
      state.simStepIdx = 0;
    }
    state.simPlaying = true;
    const playBtn = $('btn-sim-play');
    if (playBtn) playBtn.textContent = t('simv.pause');
    renderSimActiveState();
    scheduleSimReplayTick();
  }

  function renderAllViews(animate = false) {
    updateKPIs(animate);
    renderSeverityStrip();
    renderActivityFeed(animate);
    renderCohortAndSourceBars(animate);
    renderSimulationStudio();
    renderZoneFilters();
    renderTopology();
    renderTimeline();
    populateSourceFilter();
    renderEventTable();
    renderMitreHeatmap();
  }

  function applyTheme(theme, persist = false) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    if (state.theme === 'dark') {
      document.documentElement.dataset.theme = 'dark';
      $('theme-label').textContent = t('theme.dark');
    } else {
      delete document.documentElement.dataset.theme;
      $('theme-label').textContent = t('theme.light');
    }
    if (persist) {
      try {
        localStorage.setItem('archsim.theme', state.theme);
      } catch (_) {
        // ignore storage errors
      }
    }
  }

  function toggleTheme() {
    applyTheme(state.theme === 'light' ? 'dark' : 'light', true);
  }

  function buildCommandItems() {
    const items = [
      { kind: 'Action', label: t('action.simulate'), run: () => runSimulation({ animate: true }) },
      { kind: 'Action', label: t('action.predict'), run: () => runPredictOnly() },
      { kind: 'Action', label: t('help.btn_title'), run: () => startTour(0) },
      { kind: 'Action', label: t('llm.modal_title'), run: () => openLlmModal() },
      { kind: 'Action', label: `${t('theme.light')} / ${t('theme.dark')}`, run: () => toggleTheme() },
      { kind: 'Lang', label: '한국어 (Korean)', run: () => applyLanguage('ko', true) },
      { kind: 'Lang', label: 'English (EN)', run: () => applyLanguage('en', true) },
      { kind: 'Lang', label: '日本語 (Japanese)', run: () => applyLanguage('ja', true) },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.dashboard')}`, run: () => switchView('dashboard') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.graph')}`, run: () => switchView('graph') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.events')}`, run: () => switchView('events') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.mitre')}`, run: () => switchView('mitre') },
      { kind: 'View', label: `${t('nav.group.workspace')} / ${t('nav.scope')}`, run: () => switchView('scope') },
    ];
    for (const ex of state.examples) {
      items.push({
        kind: 'Preset',
        label: `Load ${ex.label}`,
        run: () => {
          $('example-select').value = ex.id;
          $('input-format').value = ex.format;
          $('arch-input').value = ex.content;
          runSimulation();
        },
      });
    }
    if (state.architecture && Array.isArray(state.architecture.components)) {
      for (const comp of state.architecture.components) {
        items.push({
          kind: 'Asset',
          label: `${comp.id} (${comp.type} · ${comp.zone})`,
          run: () => {
            state.selectedZoneFilter = 'all';
            state.selectedNodeId = comp.id;
            switchView('graph');
            renderZoneFilters();
            renderTopology({ resetLayout: false, fit: false });
            requestAnimationFrame(() => focusTopologyNode(comp.id));
          },
        });
      }
    }
    return items;
  }

  function highlightCmdOption(listEl, idx) {
    const options = Array.from(listEl.querySelectorAll('.cmd-option'));
    if (options.length === 0) return;
    const clamped = ((idx % options.length) + options.length) % options.length;
    state.cmdSelectedIdx = clamped;
    options.forEach((btn, i) => {
      const isAct = i === clamped;
      btn.classList.toggle('active', isAct);
      if (isAct) btn.scrollIntoView({ block: 'nearest' });
    });
  }

  function renderCommandList(query) {
    const q = (query || '').trim().toLowerCase();
    const matches = buildCommandItems()
      .filter((item) => !q || item.label.toLowerCase().includes(q) || item.kind.toLowerCase().includes(q))
      .slice(0, 18);
    const list = $('cmd-palette-list');
    state.cmdSelectedIdx = 0;
    list.innerHTML = matches.length
      ? matches
          .map(
            (m, i) => `
            <button type="button" class="cmd-option${i === 0 ? ' active' : ''}" data-cmd-idx="${i}">
              <span>${escapeHtml(m.label)}</span>
              <span class="cmd-kind">${escapeHtml(m.kind)}</span>
            </button>`
          )
          .join('')
      : `<div class="muted" style="padding:10px">${escapeHtml(t('cmd.no_matches'))}</div>`;

    list.querySelectorAll('.cmd-option').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.getAttribute('data-cmd-idx'), 10);
        closeCommandPalette();
        if (matches[idx]) matches[idx].run();
      });
    });
  }

  function openCommandPalette() {
    $('cmd-palette-modal').classList.remove('hidden');
    $('cmd-palette-input').value = '';
    renderCommandList('');
    $('cmd-palette-input').focus();
  }

  function closeCommandPalette() {
    $('cmd-palette-modal').classList.add('hidden');
  }

  async function runPredictOnly() {
    clearError();
    const content = $('arch-input').value.trim();
    if (!content) {
      showError('Please provide an architecture specification or natural language prompt.');
      return;
    }
    const run = startRun();
    setBusy(true);
    try {
      const format = $('input-format').value;
      const useLlm = $('use-llm').checked;
      const scale = buildScalePayload();
      const parsedSpec = await apiJson('/api/v1/parse', {
        method: 'POST',
        signal: run.signal,
        body: JSON.stringify({ content, format, use_llm: useLlm }),
      });
      if (state.runSeq !== run.seq) return;
      const pred = await apiJson('/api/v1/predict', {
        method: 'POST',
        signal: run.signal,
        body: JSON.stringify({ architecture: parsedSpec, scale, include_actors: false, use_llm: useLlm }),
      });
      if (state.runSeq !== run.seq) return;
      state.architecture = parsedSpec;
      state.fleet = pred.fleet || null;
      state.campaigns = [];
      state.campaignsStripped = false;
      state.simCampaignIdx = 0;
      state.simStepIdx = 0;
      stopSimReplay();
      state.cohorts = pred.cohorts || [];
      state.summary = {
        total_actors: pred.total_actors,
        threat_actors: pred.threat_actors,
        total_events: 0,
        malicious_events: 0,
        benign_events: 0,
        events_by_log_source: {},
        events_by_severity: {},
        mitre_technique_counts: {},
        malicious_hits_by_component: {},
      };
      state.events = [];
      state.labelsStripped = false;
      state.eventsTruncated = false;
      updateEventsStatusNote();
      state.selectedNodeId = null;
      state.selectedZoneFilter = 'all';
      state.topoNodePos.clear();
      state.topoNeedsFit = true;
      state.selectedBucketIdx = null;
      state.selectedEventIdx = null;
      $('btn-clear-bucket').classList.add('hidden');
      $('filter-source').value = 'all';
      $('event-detail-pre').textContent = t('events.select_row');
      renderAllViews();
    } catch (err) {
      if (!isAbortError(err)) showError(`Prediction failed: ${err.message}`);
    } finally {
      if (state.runSeq === run.seq) setBusy(false);
    }
  }

  function sleepMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function hideSimHud() {
    if (state.simHudTimer) {
      clearTimeout(state.simHudTimer);
      state.simHudTimer = null;
    }
    const hud = $('sim-hud');
    if (hud) {
      hud.classList.add('hidden');
      hud.classList.remove('sim-hud-done', 'sim-hud-fading');
    }
  }

  function setSimHudStage(stepNum, pct, phaseText, tickerText) {
    const hud = $('sim-hud');
    if (!hud) return;
    if (state.simHudTimer) {
      clearTimeout(state.simHudTimer);
      state.simHudTimer = null;
    }
    hud.classList.remove('hidden', 'sim-hud-fading');
    hud.classList.toggle('sim-hud-done', stepNum >= 4);
    $('sim-hud-phase').textContent = phaseText;
    $('sim-hud-meta').textContent = `${pct}%`;
    $('sim-hud-bar').style.width = `${pct}%`;
    if (tickerText !== undefined) {
      $('sim-hud-ticker').textContent = tickerText;
    }
    const stepsWrap = $('sim-hud-steps');
    if (stepsWrap) {
      stepsWrap.querySelectorAll('.sim-step').forEach((el) => {
        const idx = parseInt(el.getAttribute('data-sim-step'), 10);
        el.classList.toggle('done', idx < stepNum || stepNum >= 4);
        el.classList.toggle('active', idx === stepNum && stepNum < 4);
      });
    }
  }

  function scheduleSimHudFade(delayMs = 1900) {
    if (state.simHudTimer) clearTimeout(state.simHudTimer);
    state.simHudTimer = setTimeout(() => {
      const hud = $('sim-hud');
      if (!hud) return;
      hud.classList.add('sim-hud-fading');
      state.simHudTimer = setTimeout(() => {
        hud.classList.add('hidden');
        hud.classList.remove('sim-hud-done', 'sim-hud-fading');
        state.simHudTimer = null;
      }, 360);
    }, delayMs);
  }

  async function runSimulation(options = {}) {
    const animate = options && options.animate !== undefined ? Boolean(options.animate) : true;
    clearError();
    const content = $('arch-input').value.trim();
    if (!content) {
      showError(t('err.no_arch'));
      return;
    }
    const run = startRun();
    setBusy(true, animate);
    try {
      const format = $('input-format').value;
      const exportFormat = $('export-format').value;
      const stripLabels = $('strip-labels').checked;
      const useLlm = $('use-llm').checked;
      const scale = buildScalePayload();
      const maxReturned = clampInt($('max-events').value || '500', 50, 20000, 500);
      const runConfig = { content, format, scale, exportFormat, stripLabels, useLlm };

      if (animate) {
        setSimHudStage(1, 18, t('sim.phase1'), t('sim.ticker_init'));
      }

      const fetchPromise = apiJson('/api/v1/simulate', {
        method: 'POST',
        signal: run.signal,
        body: JSON.stringify({
          content,
          format,
          scale,
          custom_scenarios_yaml: state.customScenarioYaml || null,
          export_format: exportFormat,
          strip_labels: stripLabels,
          max_events_returned: maxReturned,
          include_architecture: true,
          use_llm: useLlm,
        }),
      });

      let resp;
      if (animate) {
        await sleepMs(260);
        if (state.runSeq !== run.seq) return;
        setSimHudStage(2, 46, t('sim.phase2'));
        const [apiResp] = await Promise.all([fetchPromise, sleepMs(320)]);
        resp = apiResp;
        if (state.runSeq !== run.seq) return;

        const archTmp = resp.architecture || {};
        const comps = archTmp.components || [];
        const zones = new Set(comps.map((c) => c.zone));
        const sumTmp = resp.summary || {};
        setSimHudStage(
          3,
          76,
          t('sim.phase3'),
          `${t('sim.ticker_parsed', { comps: comps.length, zones: zones.size })} · ${t('sim.ticker_actors', { actors: sumTmp.total_actors || 0, threats: sumTmp.threat_actors || 0 })}`
        );
        await sleepMs(360);
        if (state.runSeq !== run.seq) return;
      } else {
        resp = await fetchPromise;
        if (state.runSeq !== run.seq) return;
      }

      state.lastRunConfig = runConfig;
      state.architecture = resp.architecture || null;
      state.fleet = resp.fleet || null;
      state.campaigns = resp.campaigns || [];
      state.campaignsStripped = Boolean(resp.campaigns_stripped);
      state.simCampaignIdx = 0;
      state.simStepIdx = 0;
      stopSimReplay();
      state.cohorts = resp.cohorts || [];
      state.summary = resp.summary || null;
      state.lastSimVerify = resp.verification || null;
      state.exportFormat = resp.export_format || exportFormat;
      state.events = normalizeEventsPayload(resp);
      renderSimVerifyPill(state.lastSimVerify);
      state.selectedNodeId = null;
      state.selectedZoneFilter = 'all';
      state.topoNodePos.clear();
      state.topoNeedsFit = true;
      state.selectedBucketIdx = null;
      state.selectedEventIdx = null;
      $('btn-clear-bucket').classList.add('hidden');
      $('event-detail-pre').textContent = t('events.select_row');

      if (animate && state.activeView === 'scope') {
        switchView('simulation');
      }

      renderAllViews(animate);

      if (animate) {
        const sum = state.summary || {};
        const techs = Object.keys(sum.mitre_technique_counts || {}).length;
        setSimHudStage(
          4,
          100,
          t('sim.phase4'),
          t('sim.ticker_done', {
            events: sum.total_events || 0,
            mal: sum.malicious_events || 0,
            ben: sum.benign_events || 0,
            techs,
          })
        );
        scheduleSimHudFade(2000);
        if (state.activeView === 'graph') {
          requestAnimationFrame(() => playTopologyFlowAnimation());
        } else {
          state.topoFlowPending = true;
        }
      }
    } catch (err) {
      if (animate) hideSimHud();
      if (!isAbortError(err)) showError(`Simulation failed: ${err.message}`);
    } finally {
      if (state.runSeq === run.seq) setBusy(false, false);
    }
  }

  async function downloadStream() {
    clearError();
    const content = $('arch-input').value.trim();
    if (!content) {
      showError('Provide an architecture specification before exporting.');
      return;
    }
    setBusy(true);
    try {
      const fmt = $('export-format').value;
      const res = await fetch('/api/v1/simulate/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: buildScalePayload(),
          custom_scenarios_yaml: state.customScenarioYaml || null,
          export_format: fmt,
          strip_labels: $('strip-labels').checked,
          use_llm: $('use-llm').checked,
        }),
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = await res.json();
          if (body && body.detail) {
            detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
          }
        } catch (_) {
          const textBody = await res.text().catch(() => '');
          if (textBody) detail = textBody.slice(0, 200);
        }
        throw new Error(detail);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `archsim_events${EXT_BY_FORMAT[fmt] || '.ndjson'}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      showError(`Stream export failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  const TOPO_GEN_TEMPLATES = {
    fintech: {
      ko: 'AWS 기반 핀테크 결제 SaaS 서비스. 외부 앞단에 AWS WAF와 ALB, API Gateway가 있고 내부 EKS 클러스터에서 결제 마이크로서비스가 동작해. 데이터 계층에는 PostgreSQL RDS와 S3 버킷, HashiCorp Vault가 있으며, 임직원 PC는 CrowdStrike EDR과 Okta SSO, VPN, Bastion으로 관리하고 GitHub Actions CI/CD와 Splunk SIEM을 운영해.',
      en: 'AWS fintech payment SaaS with public AWS WAF, ALB, and API Gateway routing to an internal EKS cluster, PostgreSQL RDS, S3 bucket, and HashiCorp Vault. Staff use Okta SSO, VPN, SSH Bastion, CrowdStrike EDR, GitHub Actions CI/CD, and Splunk SIEM.',
      ja: 'AWS上のフィンテック決済SaaS。公開WAF、ALB、API Gatewayから内部EKS、PostgreSQL RDS、S3、Vaultへ接続。社員はOkta SSO、VPN、Bastion、CrowdStrike EDR、GitHub Actions CI/CD、Splunk SIEMを利用。',
    },
    hospital: {
      ko: '대형 병원 EMR 및 환자 포털 인프라. 외부 환자 포털은 WAF와 로드밸런서를 거쳐 내부 웹 서버와 의료 데이터베이스(PostgreSQL), 백업 스토리지(S3)에 연결돼. 의료진 PC는 사내 EDR과 이메일 보안 게이트웨이, VPN, Active Directory/Okta SSO로 보호하고 SIEM으로 감사 로그를 수집해.',
      en: 'Hospital EMR and patient portal infrastructure with public WAF and load balancer fronting internal web servers, PostgreSQL clinical database, and S3 medical archive. Clinical workstations use EDR, email gateway, VPN, Okta SSO, and SIEM.',
      ja: '病院EMRおよび患者ポータル基盤。公開WAFとロードバランサー経由で内部Webサーバ、PostgreSQL DB、S3へ接続。医療端末はEDR、メールゲートウェイ、VPN、Okta SSO、SIEMで保護。',
    },
    startup: {
      ko: '스타트업 클라우드 웹 서비스. 외부 ALB와 API Gateway 뒤에 Kubernetes 클러스터와 Redis 캐시, PostgreSQL DB, S3가 있고 개발자는 GitHub Actions CI/CD와 SSH Bastion으로 배포해.',
      en: 'Cloud startup web service with public ALB and API Gateway in front of a Kubernetes cluster, Redis cache, PostgreSQL database, and S3 storage. Developers deploy via GitHub Actions CI/CD and SSH Bastion.',
      ja: 'スタートアップ向けWebサービス。公開ALBとAPI Gatewayの背後にKubernetes、Redisキャッシュ、PostgreSQL、S3を配置し、GitHub Actions CI/CDとSSH Bastionで運用。',
    },
  };

  function renderVerifyStrip(el, report) {
    if (!el) return;
    if (!report) {
      el.classList.add('hidden');
      el.innerHTML = '';
      return;
    }
    el.classList.remove('hidden', 'is-warn', 'is-err');
    const errs = report.errors || [];
    const warns = report.warnings || [];
    const repairs = report.repairs || [];

    let headline;
    if (!report.passed || errs.length > 0) {
      el.classList.add('is-err');
      headline = t('verify.failed', { errs: errs.length });
    } else if (warns.length > 0) {
      el.classList.add('is-warn');
      headline = t('verify.passed_warn', {
        warns: warns.length,
        passed: report.checks_passed,
        total: report.checks_total,
      });
    } else {
      headline = t('verify.passed', { passed: report.checks_passed, total: report.checks_total });
    }

    const bullets = [];
    if (repairs.length > 0) {
      bullets.push(`<li>${escapeHtml(t('verify.repaired_note', { attempts: report.repair_attempts || 0 }))}${escapeHtml(repairs.join('; '))}</li>`);
    }
    for (const w of warns.slice(0, 3)) {
      bullets.push(`<li>[${escapeHtml(w.code)}] ${escapeHtml(w.message)}</li>`);
    }
    for (const e of errs.slice(0, 3)) {
      bullets.push(`<li>[${escapeHtml(e.code)}] ${escapeHtml(e.message)}</li>`);
    }

    el.innerHTML = `<strong>${escapeHtml(headline)}</strong>${bullets.length ? `<ul>${bullets.join('')}</ul>` : ''}`;
  }

  function renderSimVerifyPill(verifyObj) {
    const pill = $('sim-verify-pill');
    if (!pill) return;
    if (!verifyObj || !verifyObj.topology || !verifyObj.attack_chains) {
      pill.classList.add('hidden');
      return;
    }
    const tv = verifyObj.topology;
    const av = verifyObj.attack_chains;
    pill.classList.remove('hidden', 'is-warn', 'is-err');
    const hasErr = !tv.passed || !av.passed;
    const hasWarn = (tv.warnings && tv.warnings.length > 0) || (av.warnings && av.warnings.length > 0);
    if (hasErr) pill.classList.add('is-err');
    else if (hasWarn) pill.classList.add('is-warn');

    const key = hasWarn || hasErr ? 'verify.sim_pill_warn' : 'verify.sim_pill';
    pill.textContent = t(key, {
      tp: tv.checks_passed,
      tt: tv.checks_total,
      ap: av.checks_passed,
      at: av.checks_total,
    });
    const notes = [
      ...(tv.warnings || []).map((w) => `[${w.code}] ${w.message}`),
      ...(av.errors || []).map((e) => `[${e.code}] ${e.message}`),
    ];
    pill.title = notes.length > 0 ? notes.join('\n') : 'All architectural and attack-chain invariants passed.';
  }

  function renderCustomScenarioBar() {
    const bar = $('custom-sc-active-bar');
    const lbl = $('custom-sc-active-label');
    if (!bar || !lbl) return;
    if (state.customScenarioYaml && state.customScenarioId) {
      lbl.textContent = t('scope.sc_active', { id: state.customScenarioId, steps: state.customScenarioSteps });
      bar.classList.remove('hidden');
    } else {
      bar.classList.add('hidden');
      lbl.textContent = '';
    }
  }

  async function generateNewTopology() {
    clearError();
    const prompt = $('topo-gen-prompt').value.trim();
    if (!prompt) {
      showError(t('scope.gen_empty_err'));
      return;
    }
    const genBtn = $('btn-gen-topology');
    const statusEl = $('topo-gen-status');
    const nextBar = $('topo-next-steps');
    if (nextBar) nextBar.classList.add('hidden');
    genBtn.disabled = true;
    genBtn.textContent = t('scope.gen_running');
    statusEl.textContent = t('scope.gen_running');
    try {
      const resp = await apiJson('/api/v1/topology/generate', {
        method: 'POST',
        body: JSON.stringify({
          prompt,
          use_llm: $('use-llm').checked,
        }),
      });
      $('input-format').value = 'topology';
      $('arch-input').value = resp.yaml || '';
      if (resp.architecture) {
        state.architecture = resp.architecture;
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: false });
      }
      state.lastTopoVerify = resp.verification || null;
      renderVerifyStrip($('topo-verify-badge'), state.lastTopoVerify);
      statusEl.textContent = resp.used_llm
        ? t('scope.gen_done_llm', { comps: resp.component_count, edges: resp.edge_count })
        : t('scope.gen_done_rule', { comps: resp.component_count, edges: resp.edge_count });
      if (!resp.used_llm && $('use-llm').checked && state.health && state.health.llm_enabled) {
        const reason = (resp.llm_warnings && resp.llm_warnings.length > 0)
          ? resp.llm_warnings.join(' | ')
          : 'LLM API call failed or returned invalid JSON; check API Endpoint URL, API Key, and Model Name.';
        showError(`LLM fallback → Rule Engine: ${reason}`);
      }
      if (nextBar) nextBar.classList.remove('hidden');
    } catch (err) {
      statusEl.textContent = '';
      if (nextBar) nextBar.classList.add('hidden');
      showError(`Topology generation failed: ${err.message}`);
    } finally {
      genBtn.disabled = false;
      genBtn.textContent = t('scope.gen_run');
    }
  }

  async function generateCustomScenario() {
    clearError();
    const prompt = $('sc-gen-prompt').value.trim();
    if (!prompt) {
      showError(t('scope.sc_gen_empty_err'));
      return;
    }
    const genBtn = $('btn-gen-scenario');
    const statusEl = $('sc-gen-status');
    genBtn.disabled = true;
    genBtn.textContent = t('scope.sc_gen_running');
    statusEl.textContent = t('scope.sc_gen_running');
    try {
      const archContent = $('arch-input').value.trim();
      const resp = await apiJson('/api/v1/scenarios/compile', {
        method: 'POST',
        body: JSON.stringify({
          prompt,
          content: archContent || null,
          format: $('input-format').value,
          architecture: archContent ? null : state.architecture,
          use_llm: $('use-llm').checked,
        }),
      });
      const firstSc = (resp.scenarios && resp.scenarios[0]) || null;
      state.customScenarioYaml = resp.yaml || null;
      state.customScenarioId = firstSc ? firstSc.id : null;
      state.customScenarioSteps = firstSc && Array.isArray(firstSc.steps) ? firstSc.steps.length : 0;
      state.lastScVerify = resp.verification || null;
      renderVerifyStrip($('sc-verify-badge'), state.lastScVerify);
      renderCustomScenarioBar();
      statusEl.textContent = firstSc ? `${firstSc.id} (${state.customScenarioSteps} steps)` : '';
      await runSimulation({ animate: true });
    } catch (err) {
      statusEl.textContent = '';
      showError(`Scenario compilation failed: ${err.message}`);
    } finally {
      genBtn.disabled = false;
      genBtn.textContent = t('scope.sc_gen_run');
    }
  }

  function applyApiProviderPreset(providerKey, forceOverwrite = true) {
    const presets = state.llmProviders || {};
    const p = presets[providerKey];
    const modelEl = $('llm-api-model');
    const urlEl = $('llm-api-base-url');
    const listEl = $('llm-api-models-list');
    if (p) {
      if (listEl) {
        listEl.innerHTML = (p.models || []).map((m) => `<option value="${escapeHtml(m)}"></option>`).join('');
      }
      if (forceOverwrite || !modelEl.value.trim()) {
        modelEl.value = p.default_model || '';
      }
      if (forceOverwrite || !urlEl.value.trim()) {
        urlEl.value = p.base_url || '';
      }
    } else {
      if (listEl) listEl.innerHTML = '';
      if (forceOverwrite) {
        modelEl.value = '';
        urlEl.value = '';
      }
    }
  }

  function selectLlmModalMode(mode) {
    const tabMode = (mode === 'rule' || mode === 'ollama') ? mode : 'api';
    state.llmModalMode = tabMode;
    document.querySelectorAll('.llm-mode-tab[data-llm-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-llm-mode') === tabMode);
    });
    $('llm-pane-rule').classList.toggle('hidden', tabMode !== 'rule');
    $('llm-pane-ollama').classList.toggle('hidden', tabMode !== 'ollama');
    $('llm-pane-api').classList.toggle('hidden', tabMode !== 'api');
    if (tabMode === 'api') {
      const provSel = $('llm-api-provider');
      if (mode !== 'api' && provSel && Array.from(provSel.options).some((o) => o.value === mode)) {
        provSel.value = mode;
      }
      applyApiProviderPreset(provSel ? provSel.value : 'gemini', false);
    }
    $('llm-modal-msg').classList.add('hidden');
  }

  async function refreshOllamaModelsList(currentModel = null) {
    const st = await apiJson('/api/v1/llm/status');
    state.llmProviders = st.providers || {};
    const models = st.ollama_models || [];
    const listEl = $('llm-ollama-models-list');
    const inputEl = $('llm-ollama-model');
    const urlEl = $('llm-ollama-base-url');
    if (models.length > 0) {
      listEl.innerHTML = models.map((m) => `<option value="${escapeHtml(m)}"></option>`).join('');
      $('llm-ollama-status').textContent = t('llm.ollama_ok', { n: models.length });
    } else {
      listEl.innerHTML = '<option value="llama3.1:latest"></option>';
      $('llm-ollama-status').textContent = t('llm.ollama_none');
    }
    const chosen = currentModel || st.llm_model || (models[0] || 'llama3.1:latest');
    if (!inputEl.value.trim() || currentModel !== null) {
      inputEl.value = chosen;
    }
    if (!urlEl.value.trim()) {
      const defUrl = ['http:', '//127.0.0.1:11434/v1'].join('');
      urlEl.value = (st.mode === 'ollama' && st.llm_base_url) ? st.llm_base_url : defUrl;
    }
    return st;
  }

  async function openLlmModal() {
    $('llm-config-modal').classList.remove('hidden');
    $('llm-modal-msg').classList.add('hidden');
    try {
      const st = await refreshOllamaModelsList();
      if (st.llm_model && st.mode === 'ollama') {
        $('llm-ollama-model').value = st.llm_model;
      } else if (st.mode && st.mode !== 'rule' && st.mode !== 'ollama') {
        if ($('llm-api-provider')) $('llm-api-provider').value = st.mode;
        if (st.llm_model) $('llm-api-model').value = st.llm_model;
        if (st.llm_base_url) $('llm-api-base-url').value = st.llm_base_url;
      }
      selectLlmModalMode(st.mode || 'rule');
    } catch (_) {
      selectLlmModalMode('rule');
    }
  }

  function closeLlmModal() {
    $('llm-config-modal').classList.add('hidden');
  }

  async function applyLlmModalConfig() {
    const tabMode = state.llmModalMode || 'rule';
    const applyBtn = $('btn-llm-apply');
    const msgEl = $('llm-modal-msg');
    msgEl.classList.add('hidden');
    applyBtn.disabled = true;
    applyBtn.textContent = t('llm.applying');
    try {
      const payload = { mode: tabMode };
      if (tabMode === 'ollama') {
        payload.model = $('llm-ollama-model').value.trim();
        const rawUrl = $('llm-ollama-base-url').value.trim();
        if (rawUrl) payload.base_url = rawUrl;
      } else if (tabMode === 'api') {
        payload.mode = ($('llm-api-provider') && $('llm-api-provider').value) || 'custom';
        payload.api_key = $('llm-api-key').value.trim();
        payload.model = $('llm-api-model').value.trim();
        const apiUrl = $('llm-api-base-url').value.trim();
        if (apiUrl) payload.base_url = apiUrl;
      }
      const res = await apiJson('/api/v1/llm/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      state.health = {
        ...(state.health || {}),
        version: res.version || (state.health && state.health.version) || '1.2.0',
        llm_enabled: Boolean(res.llm_enabled),
        llm_model: res.llm_model || null,
        llm_base_url: res.llm_base_url || null,
      };
      renderHealthPill();
      $('use-llm').checked = Boolean(res.llm_enabled);
      closeLlmModal();
    } catch (err) {
      msgEl.textContent = err.message;
      msgEl.classList.remove('hidden');
    } finally {
      applyBtn.disabled = false;
      applyBtn.textContent = t('llm.apply');
    }
  }

  function syncThreatRatioUI(val) {
    const num = Number(val);
    const label = Number.isInteger(num) ? `${num}%` : `${num.toFixed(1)}%`;
    $('threat-ratio-val').textContent = label;
    document.querySelectorAll('.ratio-pill[data-ratio]').forEach((btn) => {
      btn.classList.toggle('active', Number(btn.getAttribute('data-ratio')) === num);
    });
  }

  function wireBackdropClose(backdropEl, onClose) {
    if (!backdropEl) return;
    let downOnBackdrop = false;
    backdropEl.addEventListener('pointerdown', (e) => {
      downOnBackdrop = e.target === backdropEl;
    });
    backdropEl.addEventListener('click', (e) => {
      if (downOnBackdrop && e.target === backdropEl) {
        onClose();
      }
      downOnBackdrop = false;
    });
  }

  function wireEvents() {
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
    });

    $('btn-view-all-events').addEventListener('click', () => switchView('events'));
    $('btn-sim-play').addEventListener('click', toggleSimReplay);
    $('btn-sim-prev').addEventListener('click', () => {
      stopSimReplay();
      const camp = getActiveSimCampaign();
      if (!camp) return;
      state.simStepIdx = Math.max(0, state.simStepIdx - 1);
      renderSimActiveState();
    });
    $('btn-sim-next').addEventListener('click', () => {
      stopSimReplay();
      const camp = getActiveSimCampaign();
      if (!camp) return;
      state.simStepIdx = Math.min(camp.steps.length - 1, state.simStepIdx + 1);
      renderSimActiveState();
    });
    $('sim-campaign-select').addEventListener('change', (e) => {
      stopSimReplay();
      state.simCampaignIdx = parseInt(e.target.value, 10) || 0;
      state.simStepIdx = 0;
      renderSimulationStudio();
    });
    $('btn-sim-goto-graph').addEventListener('click', () => {
      const camp = getActiveSimCampaign();
      const step = camp && camp.steps[state.simStepIdx];
      if (!step || !step.dst_component) return;
      state.selectedZoneFilter = 'all';
      state.selectedNodeId = step.dst_component;
      switchView('graph');
      renderZoneFilters();
      renderTopology({ resetLayout: false, fit: false });
      requestAnimationFrame(() => focusTopologyNode(step.dst_component));
    });
    $('btn-sim-goto-events').addEventListener('click', () => {
      const camp = getActiveSimCampaign();
      const step = camp && camp.steps[state.simStepIdx];
      if (!step) return;
      $('filter-nature').value = 'malicious';
      $('filter-source').value = 'all';
      $('filter-severity').value = 'all';
      $('filter-search').value = step.mitre_technique || step.dst_component || '';
      state.selectedBucketIdx = null;
      $('btn-clear-bucket').classList.add('hidden');
      switchView('events');
      renderTimeline();
      renderEventTable();
    });
    $('btn-theme-toggle').addEventListener('click', toggleTheme);
    $('health-pill').addEventListener('click', openLlmModal);
    $('btn-llm-close').addEventListener('click', closeLlmModal);
    $('btn-llm-cancel').addEventListener('click', closeLlmModal);
    $('btn-llm-apply').addEventListener('click', applyLlmModalConfig);
    $('btn-ollama-refresh').addEventListener('click', () => {
      refreshOllamaModelsList().catch(() => {});
    });
    wireBackdropClose($('llm-config-modal'), closeLlmModal);
    document.querySelectorAll('.llm-mode-tab[data-llm-mode]').forEach((btn) => {
      btn.addEventListener('click', () => selectLlmModalMode(btn.getAttribute('data-llm-mode')));
    });
    $('llm-api-provider').addEventListener('change', (e) => {
      applyApiProviderPreset(e.target.value, true);
    });
    document.querySelectorAll('.lang-btn[data-lang]').forEach((btn) => {
      btn.addEventListener('click', () => applyLanguage(btn.getAttribute('data-lang'), true));
    });
    $('btn-replay-flow').addEventListener('click', () => playTopologyFlowAnimation());
    $('btn-pb-prev').addEventListener('click', () => {
      if (state.pbSteps.length === 0) return;
      state.pbPaused = true;
      if (state.pbTimer !== null) {
        clearTimeout(state.pbTimer);
        state.pbTimer = null;
      }
      $('btn-pb-pause').innerHTML = '&#9654;';
      renderPlaybackUpToStep(Math.max(0, state.pbIdx - 1), false);
    });
    $('btn-pb-next').addEventListener('click', () => {
      if (state.pbSteps.length === 0) return;
      state.pbPaused = true;
      if (state.pbTimer !== null) {
        clearTimeout(state.pbTimer);
        state.pbTimer = null;
      }
      $('btn-pb-pause').innerHTML = '&#9654;';
      renderPlaybackUpToStep(Math.min(state.pbSteps.length - 1, state.pbIdx + 1), true);
    });
    $('btn-pb-pause').addEventListener('click', () => {
      if (state.pbSteps.length === 0) return;
      if (state.pbIdx >= state.pbSteps.length - 1) {
        playTopologyFlowAnimation();
        return;
      }
      state.pbPaused = !state.pbPaused;
      $('btn-pb-pause').innerHTML = state.pbPaused ? '&#9654;' : '&#9208;';
      if (!state.pbPaused) {
        scheduleNextPlaybackStep();
      } else if (state.pbTimer !== null) {
        clearTimeout(state.pbTimer);
        state.pbTimer = null;
      }
    });
    $('btn-pb-close').addEventListener('click', () => stopTopologyFlowAnimation(true));
    $('btn-dismiss-error').addEventListener('click', clearError);
    $('btn-predict').addEventListener('click', runPredictOnly);
    $('btn-simulate').addEventListener('click', () => runSimulation({ animate: true }));
    $('btn-download').addEventListener('click', downloadStream);
    $('btn-help-tour').addEventListener('click', () => startTour(0));
    $('btn-tour-close').addEventListener('click', () => closeTour(true));
    $('btn-tour-skip').addEventListener('click', () => closeTour(true));
    $('btn-tour-prev').addEventListener('click', () => {
      if (state.tourStepIdx > 0) {
        state.tourStepIdx -= 1;
        renderTourStep();
      }
    });
    $('btn-tour-next').addEventListener('click', () => {
      const steps = getTourSteps();
      if (state.tourStepIdx >= steps.length - 1) {
        closeTour(true);
      } else {
        state.tourStepIdx += 1;
        renderTourStep();
      }
    });
    wireBackdropClose($('tour-overlay'), () => closeTour(true));
    $('btn-mitre-inspect').addEventListener('click', () => {
      if (!state.selectedMitreTech) return;
      $('filter-nature').value = 'malicious';
      $('filter-source').value = 'all';
      $('filter-severity').value = 'all';
      $('filter-search').value = state.selectedMitreTech;
      state.selectedBucketIdx = null;
      $('btn-clear-bucket').classList.add('hidden');
      switchView('events');
      renderTimeline();
      renderEventTable();
    });
    window.addEventListener('resize', () => {
      if (state.tourActive) {
        const steps = getTourSteps();
        const step = steps[state.tourStepIdx];
        if (step) positionTourOverlay(step.selector);
      }
    });

    $('btn-cmd-palette').addEventListener('click', openCommandPalette);
    wireBackdropClose($('cmd-palette-modal'), closeCommandPalette);
    $('cmd-palette-input').addEventListener('input', (e) => renderCommandList(e.target.value));
    $('cmd-palette-input').addEventListener('keydown', (e) => {
      const listEl = $('cmd-palette-list');
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        highlightCmdOption(listEl, state.cmdSelectedIdx + 1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        highlightCmdOption(listEl, state.cmdSelectedIdx - 1);
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const active = listEl.querySelector('.cmd-option.active') || listEl.querySelector('.cmd-option');
        if (active) active.click();
      }
    });
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if ($('cmd-palette-modal').classList.contains('hidden')) {
          openCommandPalette();
        } else {
          closeCommandPalette();
        }
      } else if (e.key === 'Escape' && state.tourActive) {
        closeTour(true);
      } else if (state.tourActive && e.key === 'ArrowRight') {
        e.preventDefault();
        $('btn-tour-next').click();
      } else if (state.tourActive && e.key === 'ArrowLeft') {
        e.preventDefault();
        $('btn-tour-prev').click();
      } else if (e.key === 'Escape' && !$('llm-config-modal').classList.contains('hidden')) {
        closeLlmModal();
      } else if (e.key === 'Escape' && !$('cmd-palette-modal').classList.contains('hidden')) {
        closeCommandPalette();
      }
    });

    $('threat-ratio').addEventListener('input', (e) => {
      syncThreatRatioUI(e.target.value);
    });
    document.querySelectorAll('.ratio-pill[data-ratio]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const val = btn.getAttribute('data-ratio');
        $('threat-ratio').value = val;
        syncThreatRatioUI(val);
      });
    });

    $('btn-open-topo-gen').addEventListener('click', () => {
      const panel = $('topo-gen-panel');
      panel.classList.toggle('hidden');
      if (!panel.classList.contains('hidden')) {
        $('topo-gen-prompt').focus();
      }
    });
    $('btn-close-topo-gen').addEventListener('click', () => {
      $('topo-gen-panel').classList.add('hidden');
    });
    document.querySelectorAll('.gen-preset-chip[data-gen-tpl]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const tplKey = chip.getAttribute('data-gen-tpl');
        const entry = TOPO_GEN_TEMPLATES[tplKey];
        if (entry) {
          $('topo-gen-prompt').value = entry[state.lang] || entry.en;
          $('topo-gen-prompt').focus();
        }
      });
    });
    $('btn-gen-topology').addEventListener('click', generateNewTopology);
    $('btn-next-ai-scenario').addEventListener('click', () => {
      const panel = $('sc-gen-panel');
      panel.classList.remove('hidden');
      panel.scrollIntoView({ behavior: 'smooth', block: 'center' });
      $('sc-gen-prompt').focus();
    });
    $('btn-next-auto-scenarios').addEventListener('click', () => {
      $('btn-auto-scenarios').click();
      const card = $('scope-scenarios-card');
      if (card) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
    $('btn-next-run-sim').addEventListener('click', () => runSimulation({ animate: true }));
    $('btn-open-sc-gen').addEventListener('click', () => {
      const panel = $('sc-gen-panel');
      panel.classList.toggle('hidden');
      if (!panel.classList.contains('hidden')) {
        $('sc-gen-prompt').focus();
      }
    });
    $('btn-close-sc-gen').addEventListener('click', () => {
      $('sc-gen-panel').classList.add('hidden');
    });
    $('btn-gen-scenario').addEventListener('click', generateCustomScenario);
    $('btn-clear-custom-sc').addEventListener('click', () => {
      state.customScenarioYaml = null;
      state.customScenarioId = null;
      state.customScenarioSteps = 0;
      state.lastScVerify = null;
      renderCustomScenarioBar();
      renderVerifyStrip($('sc-verify-badge'), null);
    });

    $('example-select').addEventListener('change', (e) => {
      const chosen = state.examples.find((ex) => ex.id === e.target.value);
      if (chosen) {
        $('input-format').value = chosen.format;
        $('arch-input').value = chosen.content;
      }
    });

    $('scale-preset').addEventListener('change', () => {
      $('total-actors').value = '';
    });

    $('btn-auto-scenarios').addEventListener('click', async () => {
      const catalogScenarios = (state.catalog && state.catalog.attack_scenarios) || {};
      let spec = state.architecture;
      const rawContent = $('arch-input').value.trim();
      if (rawContent && (!state.lastRunConfig || state.lastRunConfig.content !== rawContent)) {
        try {
          spec = await apiJson('/api/v1/parse', {
            method: 'POST',
            body: JSON.stringify({
              content: rawContent,
              format: $('input-format').value,
              use_llm: $('use-llm').checked,
            }),
          });
        } catch (_) {
          // fall back to current state.architecture
        }
      }
      const presentTypes = new Set(((spec && spec.components) || []).map((c) => c.type));
      state.selectedScenarios.clear();
      for (const [scId, sc] of Object.entries(catalogScenarios)) {
        const reqAssets = sc.required_any_assets || [];
        if (reqAssets.length === 0 || reqAssets.some((a) => presentTypes.has(a))) {
          state.selectedScenarios.add(scId);
        }
      }
      syncScenarioChipsUI();
    });

    $('btn-clear-scenarios').addEventListener('click', () => {
      state.selectedScenarios.clear();
      syncScenarioChipsUI();
    });

    $('btn-zoom-in').addEventListener('click', () => {
      zoomTopologyAt(1.25);
    });
    $('btn-zoom-out').addEventListener('click', () => {
      zoomTopologyAt(1 / 1.25);
    });
    $('btn-zoom-reset').addEventListener('click', () => {
      fitTopologyView();
    });
    $('btn-layout-reset').addEventListener('click', () => {
      renderTopology({ resetLayout: true, fit: true });
    });

    const topoContainer = $('topology-container');
    topoContainer.addEventListener(
      'wheel',
      (e) => {
        e.preventDefault();
        const intensity = e.ctrlKey ? 0.01 : 0.0018;
        const factor = Math.exp(Math.max(-0.35, Math.min(0.35, -e.deltaY * intensity)));
        zoomTopologyAt(factor, e.clientX, e.clientY);
      },
      { passive: false }
    );

    topoContainer.addEventListener('dblclick', (e) => {
      if (e.target && e.target.closest && e.target.closest('.topo-node, .topo-controls, .topo-minimap-wrap')) return;
      fitTopologyView();
    });

    let activePointerId = null;
    let dragMode = null; // 'node' | 'pan'
    let dragNodeId = null;
    let dragNodeEl = null;
    let startX = 0;
    let startY = 0;
    let lastX = 0;
    let lastY = 0;
    let didDrag = false;

    topoContainer.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (e.target && e.target.closest && e.target.closest('.topo-controls, .topo-minimap-wrap, .topo-legend, .topo-playback-hud')) {
        return;
      }
      const nodeEl = e.target && e.target.closest ? e.target.closest('.topo-node') : null;
      activePointerId = e.pointerId;
      dragMode = nodeEl ? 'node' : 'pan';
      dragNodeEl = nodeEl;
      dragNodeId = nodeEl ? nodeEl.getAttribute('data-node-id') : null;
      startX = e.clientX;
      startY = e.clientY;
      lastX = e.clientX;
      lastY = e.clientY;
      didDrag = false;
    });

    topoContainer.addEventListener('pointermove', (e) => {
      if (activePointerId !== e.pointerId || !dragMode) return;
      const dxTotal = e.clientX - startX;
      const dyTotal = e.clientY - startY;
      if (!didDrag) {
        if (Math.hypot(dxTotal, dyTotal) <= 3) return;
        didDrag = true;
        if (dragMode === 'node' && dragNodeEl) {
          dragNodeEl.classList.add('is-dragging');
        } else {
          topoContainer.classList.add('is-panning');
        }
        try {
          topoContainer.setPointerCapture(e.pointerId);
        } catch (_) {
          // ignore if capture is unavailable
        }
      }

      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;

      if (dragMode === 'node' && dragNodeId) {
        const pos = state.topoNodePos.get(dragNodeId);
        if (!pos) return;
        const k = state.topoZoom || 1;
        pos.x += dx / k;
        pos.y += dy / k;
        if (dragNodeEl) {
          dragNodeEl.setAttribute('transform', `translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})`);
        }
        updateConnectedEdges(dragNodeId);
        renderMiniMap();
      } else if (dragMode === 'pan') {
        state.topoTx += dx;
        state.topoTy += dy;
        applyTopologyTransform();
      }
    });

    const endDrag = (e) => {
      if (activePointerId !== e.pointerId) return;
      const wasDrag = didDrag;
      if (dragNodeEl) dragNodeEl.classList.remove('is-dragging');
      topoContainer.classList.remove('is-panning');
      activePointerId = null;
      dragMode = null;
      dragNodeId = null;
      dragNodeEl = null;
      didDrag = false;
      try {
        if (topoContainer.hasPointerCapture && topoContainer.hasPointerCapture(e.pointerId)) {
          topoContainer.releasePointerCapture(e.pointerId);
        }
      } catch (_) {
        // ignore
      }
      if (wasDrag) {
        state.topoSuppressClick = true;
        setTimeout(() => {
          state.topoSuppressClick = false;
        }, 0);
      }
    };

    topoContainer.addEventListener('pointerup', endDrag);
    topoContainer.addEventListener('pointercancel', endDrag);

    const miniMap = $('topo-minimap');
    let mmPointerId = null;
    const panToMiniMapPoint = (clientX, clientY) => {
      const b = state.minimapFrozenBounds || state.topoMinimapBounds;
      if (!b || !miniMap) return;
      const rect = miniMap.getBoundingClientRect();
      if (!rect || rect.width <= 0 || rect.height <= 0) return;
      const mx = ((clientX - rect.left) / rect.width) * b.mmW;
      const my = ((clientY - rect.top) / rect.height) * b.mmH;
      const wx = b.minX + (mx - b.offX) / b.scale;
      const wy = b.minY + (my - b.offY) / b.scale;
      const cw = topoContainer.clientWidth || 900;
      const ch = topoContainer.clientHeight || 600;
      state.topoTx = cw / 2 - wx * state.topoZoom;
      state.topoTy = ch / 2 - wy * state.topoZoom;
      applyTopologyTransform();
    };

    miniMap.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      e.stopPropagation();
      mmPointerId = e.pointerId;
      state.minimapFrozenBounds = state.topoMinimapBounds ? { ...state.topoMinimapBounds } : null;
      try {
        miniMap.setPointerCapture(e.pointerId);
      } catch (_) {
        // ignore
      }
      panToMiniMapPoint(e.clientX, e.clientY);
    });
    miniMap.addEventListener('pointermove', (e) => {
      if (mmPointerId !== e.pointerId) return;
      panToMiniMapPoint(e.clientX, e.clientY);
    });
    const endMiniMapDrag = (e) => {
      if (mmPointerId !== e.pointerId) return;
      mmPointerId = null;
      state.minimapFrozenBounds = null;
      try {
        if (miniMap.hasPointerCapture && miniMap.hasPointerCapture(e.pointerId)) {
          miniMap.releasePointerCapture(e.pointerId);
        }
      } catch (_) {
        // ignore
      }
    };
    miniMap.addEventListener('pointerup', endMiniMapDrag);
    miniMap.addEventListener('pointercancel', endMiniMapDrag);

    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(() => {
        if (state.activeView === 'graph' && state.architecture) {
          applyTopologyTransform();
        }
      }).observe(topoContainer);
    }

    ['filter-nature', 'filter-source', 'filter-severity'].forEach((id) => {
      $(id).addEventListener('change', renderEventTable);
    });
    $('filter-search').addEventListener('input', renderEventTable);
    $('btn-clear-bucket').addEventListener('click', () => {
      state.selectedBucketIdx = null;
      $('btn-clear-bucket').classList.add('hidden');
      renderTimeline();
      renderEventTable();
    });
    $('btn-copy-event').addEventListener('click', async () => {
      const txt = $('event-detail-pre').textContent || '';
      if (txt && navigator.clipboard) {
        await navigator.clipboard.writeText(txt).catch(() => {});
      }
    });
  }

  function updateScenarioBadge() {
    const badge = $('scenario-status-badge');
    if (!badge) return;
    const count = state.selectedScenarios.size;
    badge.textContent = count > 0
      ? t('scope.scenario_selected_badge', { n: count })
      : t('scope.scenario_auto_badge');
  }

  function syncScenarioChipsUI() {
    document.querySelectorAll('.scenario-chip').forEach((btn) => {
      const id = btn.getAttribute('data-sc-id');
      btn.classList.toggle('active', state.selectedScenarios.has(id));
    });
    updateScenarioBadge();
  }

  async function init() {
    try {
      const savedTheme = localStorage.getItem('archsim.theme');
      if (savedTheme === 'dark' || savedTheme === 'light') {
        applyTheme(savedTheme, false);
      }
      const savedLang = localStorage.getItem('archsim.lang');
      if (savedLang && I18N[savedLang]) {
        state.lang = savedLang;
      } else {
        const navLang = (navigator.language || 'en').toLowerCase();
        if (navLang.startsWith('ko')) state.lang = 'ko';
        else if (navLang.startsWith('ja')) state.lang = 'ja';
        else state.lang = 'en';
      }
    } catch (_) {
      // ignore storage errors
    }
    wireEvents();
    applyLanguage(state.lang, false);
    try {
      const [health, catalog, examplesResp] = await Promise.all([
        apiJson('/health'),
        apiJson('/api/v1/catalog'),
        apiJson('/api/v1/examples'),
      ]);

      state.health = health;
      const pill = $('health-pill');
      pill.classList.remove('status-checking');
      pill.classList.add('status-ok');
      renderHealthPill();
      $('use-llm').checked = Boolean(health.llm_enabled);

      state.catalog = catalog;
      const presetSel = $('scale-preset');
      presetSel.innerHTML = Object.entries(catalog.scale_presets || {})
        .map(([k, v]) => `<option value="${escapeHtml(k)}" ${k === 'tiny' ? 'selected' : ''}>${escapeHtml(k)} (${v})</option>`)
        .join('');

      const chipGrid = $('scenario-chips');
      chipGrid.innerHTML = Object.entries(catalog.attack_scenarios || {})
        .map(
          ([scId, sc]) =>
            `<button type="button" class="scenario-chip" data-sc-id="${escapeHtml(scId)}" title="${escapeHtml(sc.description)}">${escapeHtml(scId)}</button>`
        )
        .join('');
      chipGrid.querySelectorAll('.scenario-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          const id = btn.getAttribute('data-sc-id');
          if (state.selectedScenarios.has(id)) {
            state.selectedScenarios.delete(id);
          } else {
            state.selectedScenarios.add(id);
          }
          syncScenarioChipsUI();
        });
      });
      updateScenarioBadge();

      state.examples = examplesResp.examples || [];
      $('example-select').innerHTML = state.examples
        .map((ex) => `<option value="${escapeHtml(ex.id)}">${escapeHtml(ex.label)}</option>`)
        .join('');
      if (state.examples.length > 0) {
        $('input-format').value = state.examples[0].format;
        $('arch-input').value = state.examples[0].content;
      }

      await runSimulation({ animate: false });
      try {
        if (!localStorage.getItem('archsim.tour_seen')) {
          setTimeout(() => startTour(0), 420);
        }
      } catch (_) {
        // ignore storage errors
      }
    } catch (err) {
      $('health-pill').classList.remove('status-checking');
      $('health-pill').classList.add('status-err');
      $('health-text').textContent = t('health.offline');
      showError(`Dashboard initialization failed: ${err.message}`);
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
