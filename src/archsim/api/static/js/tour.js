/* ArchSim interactive spotlight Help Tour step definitions (ko / en / ja). */
(function (global) {
  'use strict';

  function getTourSteps(lang) {
    if (lang === 'ko') {
      return [
        {
          view: 'dashboard',
          selector: '.sidebar',
          title: 'ARCHSIM 보안 로그 시나리오 스튜디오에 오신 것을 환영합니다!',
          body: '인프라 구성도(YAML, Terraform, K8s, Docker Compose, 자연어)를 넣으면 실제 같은 정상·공격 보안 로그를 생성해주는 도구입니다. 왼쪽 메뉴로 6개 화면을 오갈 수 있습니다.',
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
            '시나리오 실행: 전체 공격 체인과 정상 트래픽 로그를 새로 생성합니다.',
            '내보내기 / SIEM Replay: JSON/OCSF/Syslog/CloudTrail 파일 다운로드 또는 Splunk/OpenSearch/Syslog로 직접 전송합니다.',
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
          view: 'simulation',
          selector: '#view-simulation',
          title: '시나리오 (시간순 공격 킬체인 스토리보드)',
          body: '생성된 공격 캠페인을 단계별 카드와 점수표(정량 50% + LLM 심사 50%)로 재생·분석하는 화면입니다.',
          bullets: [
            '상단 칩에서 각 공격 캠페인(액터·시각 태그 포함)을 전환하고 단계별 포렌식 스니펫을 확인할 수 있습니다.',
            '재생 버튼(▶)으로 공격 흐름을 시간순으로 따라가며 우측 인스펙터에서 상세 로그를 봅니다.',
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
          title: '3단계: 시나리오 파라미터 & ? 도움말',
          body: '토폴로지 규모(액터 수)와 시나리오 파라미터(위협 비율, 시간 범위, 시드, 출력 포맷)를 조절한 뒤 "시나리오 실행"을 누릅니다.',
          bullets: [
            '각 옵션 옆의 (?) 아이콘에 마우스를 올리면 정확한 뜻이 바로 표시됩니다.',
            '정답 라벨 제거를 체크하면 실제 운영 환경처럼 공격자 표시가 없는 로그가 생성되며, ⌘K로 빠르게 이동할 수 있습니다.',
          ],
        },
      ];
    }
    if (lang === 'ja') {
      return [
        { view: 'dashboard', selector: '.sidebar', title: 'ARCHSIM へようこそ！', body: 'インフラ構成(YAML/Terraform/K8s/自然言語)からリアルな正常・攻撃セキュリティログを生成するシミュレーターです。', bullets: ['初期表示は体験用サンプル(Enterprise SaaS)です。', '下部で言語(한국어/EN/日本語)とテーマを切り替えられます。'] },
        { view: 'dashboard', selector: '#cmdbar-actions', title: '上部アクションボタン', body: 'どの画面からでもシミュレーション実行やログのエクスポートが可能です。', bullets: ['アクター予測: ログを生成せずアクター数のみ高速予測。', 'シミュレーション実行: 攻撃チェーンと通常ログを生成。', 'エクスポート: 全ログをファイル出力します。'] },
        { view: 'dashboard', selector: '#view-dashboard .kpi-strip', title: 'ダッシュボード概要', body: '予測アクター数、生成イベント数、深刻度分布、ライブフィードを一目で確認できます。', bullets: ['フィードの行をクリックするとログ詳細画面へ移動します。'] },
        { view: 'simulation', selector: '#view-simulation', title: 'シナリオ (時系列キルチェーン)', body: '攻撃キャンペーンをステップ別カードとスコア(定量50%+LLM審査50%)で再生・分析します。', bullets: ['上部のチップでキャンペーンを切り替え、各ステップの詳細ログを確認できます。'] },
        { view: 'graph', selector: '#topology-container', title: '資産グラフ (外部 → DMZ → 内部)', body: '左から右へ 外部公開 → DMZ → 内部アプリ/データ の順に自動配置されます。', bullets: ['赤枠は攻撃検知資産、ドラッグ移動・ズーム・「▶ フロー再生」に対応しています。'] },
        { view: 'events', selector: '#view-events', title: 'イベント・通信ログ探索', body: '生成された全イベントを時間帯・ソース・深刻度で絞り込み、生ペイロードを確認できます。', bullets: ['タイムライン棒グラフをクリックすると時間帯フィルタが掛かります。'] },
        { view: 'mitre', selector: '#view-mitre', title: 'MITRE ATT&CK マトリクス', body: '攻撃者の戦術(列)と具体的手法(カード)をヒートマップ表示します。', bullets: ['カードをクリックすると解説と該当攻撃ログへのショートカットが表示されます。'] },
        { view: 'scope', selector: '#scope-arch-card', title: 'ステップ1: トポロジ作成 (直接入力 · ✨ AI生成)', body: 'インフラ仕様を貼り付けるか、「✨ 新規トポロジ作成 (AI)」で自然言語から検証済みYAMLを自動生成します。', bullets: ['左下の「ルールモード ⚙」からローカルOllamaやGemini/OpenAI APIを即時切替できます。', '生成後は画面遷移せず、次のステップ（AIシナリオ・内蔵シナリオ・即実行）を選べます。'] },
        { view: 'scope', selector: '#scope-scenarios-card', title: 'ステップ2: 攻撃シナリオ選択 (内蔵10種 · ✨ AI生成)', body: '作成したトポロジに対して実行する攻撃チェーンを選びます。', bullets: ['内蔵シナリオの「自動選択」や手動選択のほか、「✨ AI シナリオ」で新しい攻撃チェーンを作成・検証できます。'] },
        { view: 'scope', selector: '#scope-params-card', title: 'ステップ3: シナリオ設定・SIEM Replay', body: '規模、脅威比率(%)、期間、シード値、出力形式を調整して実行します。', bullets: ['各項目の (?) でヒントを確認でき、⌘K でコマンドパレットが開きます。'] },
      ];
    }
    return [
      { view: 'dashboard', selector: '.sidebar', title: 'Welcome to ARCHSIM!', body: 'Generate realistic benign & attack security logs from any infrastructure spec (YAML, Terraform, K8s, Docker Compose, or natural language).', bullets: ['The initial screen shows a pre-loaded Enterprise SaaS demo.', 'Switch language (한국어/EN/日本語) and Light/Dark theme at the bottom of the sidebar.'] },
      { view: 'dashboard', selector: '#cmdbar-actions', title: 'Top Command Actions', body: 'Control simulations and export full datasets from any view.', bullets: ['Predict: Quickly estimate human, machine, and threat actors without generating logs.', 'Run Simulation: Execute full attack chains & baseline traffic.', 'Export: Download all generated logs in your chosen format.'] },
      { view: 'dashboard', selector: '#view-dashboard .kpi-strip', title: 'Dashboard Overview', body: 'Monitor predicted actors, total/malicious events, severity breakdown, and the live attack feed.', bullets: ['Click any row in the live feed to jump directly to its full raw payload.'] },
      { view: 'simulation', selector: '#view-simulation', title: 'Scenario (Kill-Chain Storyboard)', body: 'Replay and inspect attack campaigns step-by-step with 50/50 Rubric + LLM-as-a-Judge scoring.', bullets: ['Switch campaigns via top chips (tagged with actor & timestamp) and inspect forensic snippets.'] },
      { view: 'graph', selector: '#topology-container', title: 'Asset Graph (External → DMZ → Internal)', body: 'Assets flow left-to-right from External/Outbound → DMZ/Boundary → Internal App & Data tiers.', bullets: ['Red outlines/edges indicate observed attacks; amber indicates internet-exposed assets.', 'Drag nodes, pan/zoom canvas, or click "▶ Replay Flow" to watch live packet paths.'] },
      { view: 'events', selector: '#view-events', title: 'Events & Traffic Explorer', body: 'Filter simulated security logs by time bucket, log source, severity, or keyword search.', bullets: ['Click any bar in the timeline to filter that time window, and click rows to inspect raw payloads.'] },
      { view: 'mitre', selector: '#view-mitre', title: 'MITRE ATT&CK Matrix', body: 'Columns represent attacker goals (Tactics) and cards represent concrete methods (Techniques).', bullets: ['Darker heat colors mean more attack events.', 'Click any technique card to read its plain-language explanation and jump to its attack logs.'] },
      { view: 'scope', selector: '#scope-arch-card', title: 'Step 1: Create Topology (Paste or ✨ AI)', body: 'Paste YAML/Terraform/K8s/Docker Compose, or click "✨ New Topology (AI)" to generate verified YAML from plain language.', bullets: ['Click the bottom-left "Rule Mode ⚙" pill anytime to switch to local Ollama or Gemini/OpenAI API.', 'After generation, you stay here to pick Step 2 (AI Scenario, Auto-Select Built-in, or Run Simulation).'] },
      { view: 'scope', selector: '#scope-scenarios-card', title: 'Step 2: Choose Attack Scenarios (Built-in or ✨ AI)', body: 'Select which attack chains to run against your topology.', bullets: ['Use "Auto Select" or pick from 10 built-in MITRE ATT&CK scenarios.', 'Or click "✨ AI Scenario" to generate & verify a custom attack chain tailored to your new topology.'] },
      { view: 'scope', selector: '#scope-params-card', title: 'Step 3: Parameters, Export & SIEM Replay', body: 'Tune topology scale, threat ratio, time window, seed, and export format, then run or stream directly via SIEM Replay.', bullets: ['Hover any (?) icon for details. Press ⌘K (Ctrl+K) to jump to views, assets, or languages anytime.'] },
    ];
  }

  global.ARCHSIM_TOUR_STEPS = getTourSteps;
})(window);
