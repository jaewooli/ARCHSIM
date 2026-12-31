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
    simulation: 'Operations / <strong>Scenario</strong>',
    live: 'Operations / <strong>Live SIEM Lab</strong>',
    graph: 'Operations / <strong>Asset Graph</strong>',
    events: 'Operations / <strong>Events &amp; Traffic</strong>',
    mitre: 'Operations / <strong>MITRE Matrix</strong>',
    audit: 'Operations / <strong>Security Audit</strong>',
    scope: 'Workspace / <strong>Topology &amp; Scope</strong>',
  };

  const { I18N, MITRE_TACTIC_LABELS, MITRE_TECHNIQUE_INFO, TOPO_GEN_TEMPLATES, ASSET_TYPE_INFO } =
    window.ARCHSIM_DATA || { I18N: { en: {} }, MITRE_TACTIC_LABELS: {}, MITRE_TECHNIQUE_INFO: {}, TOPO_GEN_TEMPLATES: {}, ASSET_TYPE_INFO: {} };

  function getAssetTypeInfo(assetType) {
    const key = String(assetType || '').toLowerCase();
    const entry = ASSET_TYPE_INFO[key];
    if (entry) {
      const pair = entry[state.lang] || entry.en || entry.ko;
      if (Array.isArray(pair)) return { label: pair[0], desc: pair[1] || '' };
    }
    return { label: assetType || '-', desc: '' };
  }

  function formatComponentLabel(compOrId, includeId = true) {
    if (!compOrId) return '-';
    if (typeof compOrId === 'string') {
      if (compOrId === 'external') return getAssetTypeInfo('external').label;
      const comps = (state.architecture && state.architecture.components) || [];
      const found = comps.find((c) => c.id === compOrId);
      if (!found) return compOrId;
      const info = getAssetTypeInfo(found.type);
      return includeId ? `${info.label} (${found.id})` : info.label;
    }
    const info = getAssetTypeInfo(compOrId.type);
    return includeId ? `${info.label} (${compOrId.id})` : info.label;
  }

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
    wazuh: '.wazuh.ndjson',
    windows_event: '.winevent.ndjson',
    nginx: '.nginx.log',
    firewall: '.firewall.log',
    suricata: '.suricata.ndjson',
    zeek: '.zeek.ndjson',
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
    lastSelectedSeed: null,
    lastTelemetryPlanSource: 'fallback',
    lastDomainProfile: null,
    runSeq: 0,
    activeAbort: null,
    selectedNodeId: null,
    selectedZoneFilter: 'all',
    selectedBucketIdx: null,
    selectedEventIdx: null,
    selectedMitreTech: null,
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
    topoUndoStack: [],
    scenarioUndoStack: [],
    queuedCustomScenarios: [],
    plannedPathHops: [],
    showPlannedPath: true,
    liveOverlay: null,
    pendingAutoRemappedYaml: null,
    compatSeq: 0,
    lastSimVerify: null,
    lastSimScore: null,
    lastSimRanking: [],
    lastTopoVerify: null,
    lastScVerify: null,
    lastScenarioCandidates: [],
    lastScenarioObj: null,
    telemetryPlan: null,
    telemetryPlanArchName: null,
    llmModalMode: 'rule',
  };

  let liveLab = null;
  let auditView = null;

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
    renderWorkspaceSelectors();
    renderSimVerifyPill(state.lastSimVerify);
    if (liveLab && liveLab.refreshLanguage) liveLab.refreshLanguage();
    if (auditView && auditView.refreshLanguage) auditView.refreshLanguage();
    if (state.selectedEventIdx === null) {
      $('event-detail-pre').textContent = t('events.select_row');
    }
    if (persist) {
      try {
        localStorage.setItem('archsim.lang', state.lang);
      } catch (_) {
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
      }
      throw new Error(detail);
    }
    return res.json();
  }

  function setBusy(busy, isSimulating = false) {
    ['btn-simulate', 'btn-download'].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = busy;
    });
    const spinner = $('btn-simulate-spinner');
    const simLabel = $('btn-simulate-label');
    if (spinner) spinner.classList.toggle('hidden', !(busy && isSimulating));
    if (simLabel) simLabel.textContent = busy && isSimulating ? t('action.simulating') : t('action.simulate');
  }

  let graphLivePollTimer = null;
  let graphLivePollInFlight = false;

  function stopGraphLivePolling() {
    if (graphLivePollTimer !== null) {
      clearInterval(graphLivePollTimer);
      graphLivePollTimer = null;
    }
  }

  async function pollGraphLiveOverlay() {
    if (graphLivePollInFlight) return;
    graphLivePollInFlight = true;
    try {
      const st = await apiJson('/api/v1/live/status');
      applyLiveOverlay(st && st.live_overlay ? st.live_overlay : null);
      if (st && st.running && state.activeView === 'graph' && graphLivePollTimer === null) {
        graphLivePollTimer = setInterval(() => {
          if (state.activeView !== 'graph') {
            stopGraphLivePolling();
            return;
          }
          pollGraphLiveOverlay();
        }, 2000);
      } else if (!st || !st.running) {
        stopGraphLivePolling();
      }
    } catch (_) {
      stopGraphLivePolling();
    } finally {
      graphLivePollInFlight = false;
    }
  }

  function switchView(viewName) {
    if (!VIEW_BREADCRUMBS[viewName]) return;
    if (state.activeView !== viewName) {
      try { if (typeof stopSimReplay === 'function') stopSimReplay(); } catch (_) { /* init */ }
      try { if (typeof stopTopologyFlowAnimation === 'function') stopTopologyFlowAnimation(false); } catch (_) { /* init */ }
      if (state.activeView === 'live' && liveLab) liveLab.onViewDeactivated();
      if (state.activeView === 'graph') stopGraphLivePolling();
    }
    state.activeView = viewName;
    renderBreadcrumb(viewName);
    try {
      if (typeof saveDraft === 'function') saveDraft();
    } catch (_) {
    }

    document.body.classList.remove('sidebar-open');
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
    document.querySelectorAll('.view-pane').forEach((pane) => {
      pane.classList.toggle('active', pane.id === `view-${viewName}`);
    });
    if (viewName === 'live' && liveLab) {
      liveLab.onViewActivated();
    }
    if (viewName === 'audit' && auditView) {
      auditView.onViewActivated();
    }
    if (viewName === 'graph') {
      pollGraphLiveOverlay();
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
      volume_profile: ($('volume-profile') && $('volume-profile').value) || 'realistic',
      seed,
    };
  }

  const {
    extractEventMeta,
    updateEventsStatusNote,
    normalizeEventsPayload,
    renderTimeline,
    populateSourceFilter,
    renderEventTable,
  } = window.createArchSimEvents({ state, $, t, escapeHtml });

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
      if ($('ctx-topo-name')) {
        $('ctx-topo-name').textContent = arch.name || 'Target';
      }
      if ($('ctx-topo-meta')) {
        $('ctx-topo-meta').textContent = state.lang === 'ko'
          ? `${scaleLabel} · ${comps.length}종 · ${totalInstances}대`
          : `${scaleLabel} · ${comps.length} types · ${totalInstances} hosts`;
      }
    }

    if ($('ctx-scenario-name')) {
      const camps = state.campaigns || [];
      let scText = '';
      let scMeta = '';
      if (state.customScenarioYaml) {
        const customTitle = state.customScenarioId || (camps[0] && camps[0].scenario_name) || 'Custom Scenario';
        const qCount = Array.isArray(state.queuedCustomScenarios) ? state.queuedCustomScenarios.filter((it) => it && it.yaml && it.yaml.trim() !== (state.customScenarioYaml || '').trim()).length : 0;
        const qSuffix = qCount > 0 ? ` +${qCount}` : '';
        scText = state.lang === 'ko' ? `[커스텀] ${customTitle}${qSuffix}` : `[Custom] ${customTitle}${qSuffix}`;
      } else if (state.selectedScenarios && state.selectedScenarios.size > 0) {
        const ids = Array.from(state.selectedScenarios);
        const cat = (state.catalog && state.catalog.attack_scenarios) || [];
        const names = ids.map((id) => {
          const found = cat.find((s) => s.id === id);
          return found ? (found.name || id) : id;
        });
        scText = names.length === 1
          ? names[0]
          : (state.lang === 'ko' ? `${names[0]} 외 ${names.length - 1}건` : `${names[0]} +${names.length - 1}`);
      } else if (camps.length > 0) {
        const uniq = Array.from(new Set(camps.map((c) => c.scenario_name || c.scenario_id).filter(Boolean)));
        const firstName = uniq[0] || 'Auto';
        const suffix = uniq.length > 1
          ? (state.lang === 'ko' ? ` 외 ${uniq.length - 1}건 (자동)` : ` +${uniq.length - 1} (Auto)`)
          : (state.lang === 'ko' ? ' (자동 배정)' : ' (Auto)');
        scText = `${firstName}${suffix}`;
      } else {
        scText = state.lang === 'ko' ? '자동 배정 (시나리오 실행 전)' : 'Auto-assigned (not run yet)';
      }
      const mitreCount = sum ? Object.keys(sum.mitre_technique_counts || {}).length : 0;
      const malCount = sum ? (sum.malicious_events || 0) : 0;
      scMeta = camps.length > 0
        ? (state.lang === 'ko' ? `캠페인 ${camps.length} · MITRE ${mitreCount} · 악성 ${malCount}건` : `${camps.length} camp · ${mitreCount} MITRE · ${malCount} mal`)
        : (state.lang === 'ko' ? `위협 비율 ${$('threat-ratio').value}%` : `Threat ${$('threat-ratio').value}%`);
      $('ctx-scenario-name').textContent = scText;
      if ($('ctx-scenario-meta')) $('ctx-scenario-meta').textContent = scMeta;
    }

    const wfTopo = $('wf-step-topo');
    const wfSim = $('wf-step-sim');
    const wfLive = $('wf-step-live');
    if (wfTopo) {
      const hasArch = Boolean(arch && (arch.components || []).length > 0);
      wfTopo.classList.toggle('is-done', hasArch);
      const subEl = $('wf-topo-sub');
      if (subEl) subEl.textContent = hasArch ? `${arch.name || 'Ready'} (${(arch.components || []).length})` : '—';
    }
    if (wfSim) {
      const hasSim = Boolean(sum && sum.total_events > 0);
      wfSim.classList.toggle('is-done', hasSim);
      const subEl = $('wf-sim-sub');
      if (subEl) subEl.textContent = hasSim ? `${sum.total_events} events` : '—';
    }
    if (wfLive) {
      const badgeTxt = ($('nav-badge-live') && $('nav-badge-live').textContent) || 'OFF';
      const isLive = badgeTxt !== 'OFF';
      wfLive.classList.toggle('is-done', isLive);
      const subEl = $('wf-live-sub');
      if (subEl) subEl.textContent = badgeTxt;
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

  const {
    DEVICE_ROLE_STYLE,
    getDeviceRole,
    getComponentFleetCount,
    renderZoneFilters,
    renderTopology,
    renderPlannedPathOverlay,
    applyLiveOverlay,
    renderNodeInspector,
    updateConnectedEdges,
    renderMiniMap,
    applyTopologyTransform,
    fitTopologyView,
    zoomTopologyAt,
    focusTopologyNode,
    stopTopologyFlowAnimation,
    renderPlaybackUpToStep,
    scheduleNextPlaybackStep,
    playTopologyFlowAnimation,
  } = window.createArchSimTopology({
    state, $, t, escapeHtml, apiJson, ZONE_ORDER, ZONE_LABELS,
    getTechniqueInfo: (...a) => getTechniqueInfo(...a),
    getTacticLabel: (...a) => getTacticLabel(...a),
    getAssetTypeInfo,
    formatComponentLabel,
  });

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

  const {
    getTacticLabel,
    getTechniqueInfo,
    renderMitreDetail,
    renderMitreHeatmap,
  } = window.createArchSimMitre({ state, $, t, escapeHtml, TACTIC_ORDER, MITRE_TACTIC_LABELS, MITRE_TECHNIQUE_INFO });

  const {
    stopSimReplay,
    getActiveSimCampaign,
    renderSimStepInspector,
    renderSimActiveState,
    renderSimulationStudio,
    scheduleSimReplayTick,
    toggleSimReplay,
  } = window.createArchSimSimulation({
    state, $, t, escapeHtml, MITRE_TACTIC_LABELS, MITRE_TECHNIQUE_INFO,
    getDeviceRoleStyle: () => DEVICE_ROLE_STYLE,
    getAssetTypeInfo,
    formatComponentLabel,
  });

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
      }
    }
  }

  function toggleTheme() {
    applyTheme(state.theme === 'light' ? 'dark' : 'light', true);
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
        body: JSON.stringify({
          architecture: parsedSpec,
          scale,
          custom_scenarios_yaml: state.customScenarioYaml || null,
          custom_scenarios_yaml_list: scenarioStudio ? scenarioStudio.getCustomScenarioYamlList() : [],
          include_actors: false,
          use_llm: useLlm,
        }),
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
      state.lastSimVerify = null;
      state.lastSimScore = null;
      state.lastSimRanking = [];
      state.lastSelectedSeed = null;
      state.lastDomainProfile = null;
      renderSimVerifyPill(null);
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
    const fastInit = Boolean(options && options.fastInit);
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
      const useLlm = fastInit ? false : $('use-llm').checked;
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
          custom_scenarios_yaml_list: scenarioStudio ? scenarioStudio.getCustomScenarioYamlList() : [],
          export_format: exportFormat,
          strip_labels: stripLabels,
          max_events_returned: maxReturned,
          include_architecture: true,
          candidates: fastInit ? 1 : 3,
          use_llm: useLlm,
          lang: state.lang,
        }),
      });
      fetchPromise.catch(() => {});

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
      state.lastSimScore = resp.score || null;
      state.lastSimRanking = resp.candidate_ranking || [];
      state.lastSelectedSeed = resp.selected_seed !== undefined ? resp.selected_seed : null;
      state.lastTelemetryPlanSource = resp.telemetry_plan_source || 'fallback';
      state.lastDomainProfile = resp.domain_profile || null;
      if (resp.telemetry_plan) {
        state.telemetryPlan = resp.telemetry_plan;
        state.telemetryPlanArchName = (resp.architecture && resp.architecture.name) || (state.architecture && state.architecture.name) || null;
      }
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

      if (animate && !options.stayOnCurrentView && state.activeView === 'scope') {
        switchView('simulation');
      }

      renderAllViews(animate);
      saveDraft();
      saveLastSimulation(runConfig, resp);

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
      if (animate && state.runSeq === run.seq) hideSimHud();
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
    const dlBtn = $('btn-download');
    if (dlBtn) dlBtn.disabled = true;
    try {
      const fmt = $('export-format').value;
      const exportScale = buildScalePayload();
      if (state.lastSelectedSeed !== null && state.lastSelectedSeed !== undefined) {
        exportScale.seed = state.lastSelectedSeed;
      }
      const res = await fetch('/api/v1/simulate/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: exportScale,
          custom_scenarios_yaml: state.customScenarioYaml || null,
          custom_scenarios_yaml_list: scenarioStudio ? scenarioStudio.getCustomScenarioYamlList() : [],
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
      if (dlBtn) dlBtn.disabled = false;
    }
  }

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
      ...(tv.errors || []).map((e) => `[${e.code}] ${e.message}`),
      ...(tv.warnings || []).map((w) => `[${w.code}] ${w.message}`),
      ...(av.errors || []).map((e) => `[${e.code}] ${e.message}`),
      ...(av.warnings || []).map((w) => `[${w.code}] ${w.message}`),
    ];
    pill.title = notes.length > 0 ? notes.join('\n') : 'All architectural and attack-chain invariants passed.';
  }

  function renderCustomScenarioBar() {
    const bar = $('custom-sc-active-bar');
    const lbl = $('custom-sc-active-label');
    const refineBar = $('sc-refine-bar');
    const compatBanner = $('sc-compat-banner');
    const refineStatus = $('sc-refine-status');
    const hasCustom = Boolean(state.customScenarioYaml && state.customScenarioId);
    if (!bar || !lbl) return;
    if (hasCustom) {
      lbl.textContent = t('scope.sc_active', { id: state.customScenarioId, steps: state.customScenarioSteps });
      bar.classList.remove('hidden');
      if (refineBar) refineBar.classList.remove('hidden');
    } else {
      bar.classList.add('hidden');
      lbl.textContent = '';
      if (refineBar) refineBar.classList.add('hidden');
      if (compatBanner) compatBanner.classList.add('hidden');
      if (refineStatus) refineStatus.classList.add('hidden');
      state.pendingAutoRemappedYaml = null;
    }
  }

  async function checkScenarioCompatibility() {
    const banner = $('sc-compat-banner');
    const msgEl = $('sc-compat-msg');
    const adaptBtn = $('btn-sc-auto-adapt');
    if (!banner || !msgEl || !adaptBtn) return;
    const seq = ++state.compatSeq;
    const archContent = ($('arch-input') && $('arch-input').value.trim()) || '';
    if (!state.customScenarioYaml || !archContent) {
      banner.classList.add('hidden');
      state.pendingAutoRemappedYaml = null;
      return;
    }
    try {
      const resp = await apiJson('/api/v1/scenarios/compatibility', {
        method: 'POST',
        body: JSON.stringify({
          yaml_content: state.customScenarioYaml,
          content: archContent,
          format: $('input-format').value,
          lang: state.lang,
        }),
      });
      if (seq !== state.compatSeq) return;
      if (resp.compatible) {
        banner.classList.add('hidden');
        state.pendingAutoRemappedYaml = null;
        return;
      }
      state.pendingAutoRemappedYaml = resp.auto_remapped_yaml || null;
      const issues = Array.isArray(resp.issues) ? resp.issues : [];
      const itemsHtml = issues.slice(0, 6).map((it) => `<li>${escapeHtml(it.message)}</li>`).join('');
      msgEl.innerHTML =
        `<strong>${escapeHtml(t('compat.warn_title', { score: resp.score }))}</strong>` +
        (itemsHtml ? `<ul style="margin-top:4px">${itemsHtml}</ul>` : '');
      adaptBtn.classList.toggle('hidden', !state.pendingAutoRemappedYaml);
      banner.classList.remove('hidden', 'is-err');
      banner.classList.add('is-warn');
    } catch (_) {
      if (seq === state.compatSeq) banner.classList.add('hidden');
    }
  }

  async function applyAutoAdaptedScenario() {
    if (!state.pendingAutoRemappedYaml) return;
    state.customScenarioYaml = state.pendingAutoRemappedYaml;
    state.pendingAutoRemappedYaml = null;
    saveDraft();
    const statusEl = $('sc-refine-status');
    if (statusEl) {
      statusEl.classList.remove('hidden', 'is-warn', 'is-err');
      statusEl.textContent = state.lang === 'ko'
        ? '✓ 현재 토폴로지에 맞춰 시나리오 컴포넌트·로그 소스를 자동 변환했습니다.'
        : '✓ Scenario automatically adapted to the active topology.';
    }
    await checkScenarioCompatibility();
  }

  async function refineTopology() {
    clearError();
    const content = $('arch-input').value.trim();
    const instruction = ($('topo-refine-input') && $('topo-refine-input').value.trim()) || '';
    const statusEl = $('topo-refine-status');
    if (!content) {
      showError(t('err.no_arch'));
      return;
    }
    if (!instruction) return;
    const btn = $('btn-refine-topo');
    btn.disabled = true;
    btn.textContent = t('refine.running');
    try {
      const useLlm = $('use-llm').checked;
      const isLlmActive = Boolean(useLlm && state.health && state.health.llm_enabled);
      const resp = await apiJson('/api/v1/topology/refine', {
        method: 'POST',
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          instruction,
          use_llm: useLlm,
          strict_llm: isLlmActive,
          lang: state.lang,
        }),
      });
      if (scenarioStudio) {
        scenarioStudio.pushTopoUndo({
          content,
          format: $('input-format').value,
          architecture: state.architecture,
        });
      }
      $('input-format').value = 'topology';
      $('arch-input').value = resp.yaml || content;
      if (resp.architecture) {
        state.architecture = resp.architecture;
        state.fleet = null;
        state.selectedNodeId = null;
        state.selectedZoneFilter = 'all';
        const insp = $('node-inspector');
        if (insp) insp.innerHTML = `<p class="muted">${escapeHtml(t('graph.inspector_empty'))}</p>`;
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: false });
        state.topoNeedsFit = true;
        if (typeof updateKPIs === 'function') updateKPIs();
      }
      state.lastTopoVerify = resp.verification || null;
      renderVerifyStrip($('topo-verify-badge'), state.lastTopoVerify);
      renderTopologyThreatModel(resp.threat_model || null);
      populateAttackPathDropdown(resp.attack_paths || []);
      refreshAttackTreePanel();
      if (statusEl) {
        statusEl.classList.remove('hidden', 'is-warn', 'is-err');
        statusEl.innerHTML = scenarioStudio
          ? scenarioStudio.formatTopologyDiffHtml(resp.diff, resp.diff_summary, resp.used_llm)
          : `[${resp.used_llm ? 'LLM' : 'Rule'}] ${escapeHtml(resp.diff_summary || '')}`;
      }
      $('topo-refine-input').value = '';
      saveDraft();
      renderWorkspaceSelectors();
      await checkScenarioCompatibility();
    } catch (err) {
      if (statusEl) {
        statusEl.classList.remove('hidden');
        statusEl.classList.add('is-err');
        statusEl.textContent = err.message || String(err);
      } else {
        showError(`Topology refine failed: ${err.message}`);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = t('refine.btn');
    }
  }

  async function refineCustomScenario() {
    clearError();
    if (!state.customScenarioYaml) return;
    const instruction = ($('sc-refine-input') && $('sc-refine-input').value.trim()) || '';
    const statusEl = $('sc-refine-status');
    if (!instruction) return;
    const btn = $('btn-refine-sc');
    btn.disabled = true;
    btn.textContent = t('refine.running');
    try {
      const archContent = $('arch-input').value.trim();
      const useLlm = $('use-llm').checked;
      const isLlmActive = Boolean(useLlm && state.health && state.health.llm_enabled);
      const resp = await apiJson('/api/v1/scenarios/refine', {
        method: 'POST',
        body: JSON.stringify({
          yaml_content: state.customScenarioYaml,
          instruction,
          content: archContent || null,
          format: $('input-format').value,
          architecture: archContent ? null : state.architecture,
          use_llm: useLlm,
          strict_llm: isLlmActive,
          lang: state.lang,
        }),
      });
      if (scenarioStudio) {
        scenarioStudio.pushScenarioUndo({
          yaml: state.customScenarioYaml,
          id: state.customScenarioId,
          steps: state.customScenarioSteps,
        });
      }
      const firstSc = (resp.scenarios && resp.scenarios[0]) || null;
      state.customScenarioYaml = resp.yaml || state.customScenarioYaml;
      state.customScenarioId = firstSc ? firstSc.id : state.customScenarioId;
      state.customScenarioSteps = firstSc && Array.isArray(firstSc.steps) ? firstSc.steps.length : state.customScenarioSteps;
      state.lastScVerify = resp.verification || null;
      renderVerifyStrip($('sc-verify-badge'), state.lastScVerify);
      renderScenarioDetectionCoverage(resp.detection_coverage || null);
      renderScenarioThreatFrameworks(resp.threat_frameworks || null);
      renderScenarioKillChainEditor(firstSc, [], state.customScenarioYaml);
      renderCustomScenarioBar();
      if (statusEl) {
        statusEl.classList.remove('hidden', 'is-warn', 'is-err');
        const tag = resp.used_llm ? 'LLM' : 'Rule';
        const delta = (typeof resp.step_count_before === 'number' && typeof resp.step_count_after === 'number')
          ? ` (${resp.step_count_before} → ${resp.step_count_after} steps)`
          : '';
        statusEl.textContent = `[${tag}] ${resp.diff_summary || ''}${delta}`;
      }
      $('sc-refine-input').value = '';
      saveDraft();
      renderWorkspaceSelectors();
      await checkScenarioCompatibility();
    } catch (err) {
      if (statusEl) {
        statusEl.classList.remove('hidden');
        statusEl.classList.add('is-err');
        statusEl.textContent = err.message || String(err);
      } else {
        showError(`Scenario refine failed: ${err.message}`);
      }
    } finally {
      btn.disabled = false;
      btn.textContent = t('refine.btn');
    }
  }

  async function previewExportFormat() {
    const box = $('export-preview-box');
    const content = $('arch-input').value.trim();
    if (!box) return;
    if (!content) {
      box.classList.remove('hidden');
      box.textContent = t('err.no_arch');
      return;
    }
    const btn = $('btn-preview-export');
    if (btn) btn.disabled = true;
    box.classList.remove('hidden');
    box.textContent = t('preview.loading');
    try {
      const resp = await apiJson('/api/v1/export/preview', {
        method: 'POST',
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: buildScalePayload(),
          custom_scenarios_yaml: state.customScenarioYaml || null,
          export_format: $('export-format').value,
          strip_labels: $('strip-labels').checked,
          sample_count: 3,
          use_llm: false,
        }),
      });
      const header = `# ${resp.format} (${resp.extension}) · ${resp.sample_count} samples · strip_labels=${resp.strip_labels}\n`;
      box.textContent = header + (resp.preview_text || '');
    } catch (err) {
      box.textContent = err.message || String(err);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function renderScenarioJudgeBox(bestScScore, cands) {
    const judgeBox = $('sc-llm-judge-box');
    if (!judgeBox) return;
    if (!bestScScore) {
      judgeBox.classList.add('hidden');
      judgeBox.classList.remove('is-warn', 'is-err');
      judgeBox.innerHTML = '';
      return;
    }
    const isKo = state.lang === 'ko';
    const modeLbl = bestScScore.mode === 'hybrid_rubric_llm'
      ? (isKo ? `정량 30%(${bestScScore.rubric_score}) + LLM 심사관 70%(${bestScScore.llm_judge_score})` : `Rubric 30%(${bestScScore.rubric_score}) + LLM Judge 70%(${bestScScore.llm_judge_score})`)
      : (isKo ? '정량 루브릭 100% (LLM 미연결)' : 'Normalized Rubric 100% (no LLM)');
    const metricLabels = {
      path_realism: isKo ? '자산 간 이동·정체 방지' : 'Cross-Node Hops',
      movement_and_causality: isKo ? '수직/수평·인과 연쇄' : 'Movement & Facts',
      vector_specificity: isKo ? '이동 수단 명시성' : 'Vector Clarity',
      triage_and_correlation: isKo ? '60초 트리아지·버스트' : 'Triage & Burst',
      objective_and_crown_jewel: isKo ? '핵심 자산 도달' : 'Crown Jewel',
      kill_chain_progression: isKo ? '킬체인 전개' : 'Kill-Chain',
      telemetry_visibility: isKo ? '로그 가시성' : 'Telemetry',
      signal_realism: isKo ? '배경 현실성' : 'Signal',
    };
    const mHtml = (bestScScore.metrics || []).map((m) => (
      `<span class="badge mono">${escapeHtml(metricLabels[m.key] || m.key)} ${Math.round((m.raw_ratio || 0) * 100)}%</span>`
    )).join(' ');
    const listCands = Array.isArray(cands) ? cands : [];
    const candListHtml = listCands.length > 1
      ? `<div style="margin-top:4px; font-size:11.5px;" class="muted">` +
        listCands.map((c, idx) => `#${idx + 1} ${escapeHtml(c.id)}: ${c.score && c.score.disqualified ? 'DISQ' : `${escapeHtml(c.score ? c.score.total : '-')}${isKo ? '점' : ''}`}`).join(' · ') +
        `</div>`
      : '';
    const rationaleHtml = bestScScore.llm_rationale
      ? `<div style="margin-top:5px;"><strong>${isKo ? '심사관(Purple-Team LLM) 총평:' : 'LLM Judge:'}</strong> ${escapeHtml(bestScScore.llm_rationale)}</div>`
      : '';
    const critiquesHtml = Array.isArray(bestScScore.llm_critiques) && bestScScore.llm_critiques.length > 0
      ? `<ul style="margin:4px 0 0 16px; padding:0; font-size:11.5px;" class="muted">${bestScScore.llm_critiques.map((cr) => `<li>${escapeHtml(cr)}</li>`).join('')}</ul>`
      : '';
    judgeBox.classList.remove('hidden', 'is-warn', 'is-err');
    if (!bestScScore.gate_passed) judgeBox.classList.add('is-err');
    else if (bestScScore.total < 60) judgeBox.classList.add('is-warn');
    judgeBox.innerHTML =
      `<strong>${escapeHtml(bestScScore.total)}/100 · ${escapeHtml(modeLbl)}</strong>` +
      (mHtml ? `<div style="margin-top:4px; display:flex; flex-wrap:wrap; gap:4px;">${mHtml}</div>` : '') +
      candListHtml +
      rationaleHtml +
      critiquesHtml;
  }

  function clearActiveCustomScenarioUI() {
    state.customScenarioYaml = null;
    state.customScenarioId = null;
    state.customScenarioSteps = 0;
    state.lastScVerify = null;
    renderCustomScenarioBar();
    renderWorkspaceSelectors();
    renderVerifyStrip($('sc-verify-badge'), null);
    renderScenarioJudgeBox(null, []);
    renderScenarioDetectionCoverage(null);
    renderScenarioThreatFrameworks(null);
    renderScenarioKillChainEditor(null, [], '');
    if ($('sc-gen-status')) $('sc-gen-status').textContent = '';
    if ($('sc-refine-status')) {
      $('sc-refine-status').textContent = '';
      $('sc-refine-status').classList.add('hidden');
    }
    if (scenarioStudio) scenarioStudio.syncPlannedPathFromUI();
    saveDraft();
  }

  async function syncArchitectureFromEditor() {
    const content = $('arch-input') ? $('arch-input').value.trim() : '';
    if (!content) return;
    const fmt = $('input-format') ? $('input-format').value : 'auto';
    try {
      const arch = await apiJson('/api/v1/parse', {
        method: 'POST',
        body: JSON.stringify({ content, format: fmt, use_llm: false }),
      });
      if (arch && arch.components) {
        state.architecture = arch;
        state.fleet = null;
        state.selectedNodeId = null;
        state.selectedZoneFilter = 'all';
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: false });
        state.topoNeedsFit = true;
        if (typeof updateKPIs === 'function') updateKPIs();
      }
      const [tmResp, pathResp] = await Promise.all([
        apiJson('/api/v1/threat-model/analyze', {
          method: 'POST',
          body: JSON.stringify({
            architecture: arch || null,
            content: arch ? null : content,
            format: fmt,
            lang: state.lang,
          }),
        }).catch(() => null),
        apiJson('/api/v1/topology/attack-paths', {
          method: 'POST',
          body: JSON.stringify({
            architecture: arch || null,
            content: arch ? null : content,
            format: fmt,
            lang: state.lang,
          }),
        }).catch(() => null),
      ]);
      if (tmResp && tmResp.threat_model) renderTopologyThreatModel(tmResp.threat_model);
      if (tmResp && tmResp.attack_tree) renderAttackTreeBox(tmResp.attack_tree);
      if (pathResp && pathResp.attack_paths) populateAttackPathDropdown(pathResp.attack_paths);
    } catch (_err) {
      refreshAttackTreePanel();
    }
  }

  async function hydrateActiveCustomScenario(rawYaml) {
    const targetYaml = String(rawYaml || state.customScenarioYaml || '').trim();
    if (!targetYaml) return;
    await applyScenarioYamlReverify(targetYaml, [], { keepStatus: true });
  }

  const {
    saveDraft,
    restoreDraft,
    saveLastSimulation,
    restoreLastSimulation,
    renderWorkspaceSelectors,
    loadWorkspaceLibrary,
    saveTopologyToWorkspace,
    saveScenarioToWorkspace,
    saveCurrentScenarioWithPrompt,
    renameSelectedSavedTopology,
    renameSelectedSavedScenario,
    loadSelectedSavedTopology,
    loadSelectedSavedScenario,
    deleteSelectedSavedTopology,
    deleteSelectedSavedScenario,
  } = window.createArchSimWorkspace({
    state, $, t, escapeHtml, apiJson, renderCustomScenarioBar, showError,
    syncThreatRatioUI: (...a) => syncThreatRatioUI(...a),
    syncScenarioChipsUI: (...a) => syncScenarioChipsUI(...a),
    onTopologyOrScenarioChanged: () => checkScenarioCompatibility(),
    onScenarioLoaded: (yml) => { hydrateActiveCustomScenario(yml); },
    onTopologyLoaded: () => { syncArchitectureFromEditor(); },
    onActiveScenarioDeleted: () => { clearActiveCustomScenarioUI(); },
    onQueueChanged: () => { if (scenarioStudio) scenarioStudio.renderQueuedCustomScenarios(); },
  });

  const scenarioStudio = window.createArchSimScenarioStudio({
    state,
    $,
    t,
    escapeHtml,
    renderCustomScenarioBar,
    saveDraft,
    syncContextPill: () => updateKPIs(),
    renderPlannedPathOverlay: () => renderPlannedPathOverlay(),
    syncArchitectureFromEditor: () => syncArchitectureFromEditor(),
    onTopologyRestored: (arch) => {
      state.architecture = arch;
      state.fleet = null;
      state.selectedNodeId = null;
      state.selectedZoneFilter = 'all';
      renderZoneFilters();
      renderTopology({ resetLayout: true, fit: false });
      state.topoNeedsFit = true;
      updateKPIs();
      refreshAttackTreePanel();
      checkScenarioCompatibility();
    },
    onScenarioRestored: async (yml) => {
      await applyScenarioYamlReverify(yml, [], { keepStatus: true, skipUndoPush: true });
    },
  });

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
      const customTopoName = ($('topo-gen-name') && $('topo-gen-name').value.trim()) || null;
      const genScaleVal = ($('topo-gen-scale') && $('topo-gen-scale').value) || ($('scale-preset') && $('scale-preset').value) || 'tiny';
      const genPatternVal = ($('topo-gen-pattern') && $('topo-gen-pattern').value) || 'auto';
      const blueprintIds = new Set(['aws_eks_saas', 'onprem_ad_dmz', 'fintech_segmented', 'cloud_data_platform', 'healthcare_emr_hybrid', 'ecommerce_high_traffic', 'ai_rag_platform']);
      const genBlueprintVal = blueprintIds.has(genPatternVal) ? genPatternVal : null;
      const genPostureVal = ($('topo-gen-posture') && $('topo-gen-posture').value) || 'realistic';
      const genCloudVal = ($('topo-gen-cloud') && $('topo-gen-cloud').value) || 'auto';
      const genDetailVal = ($('topo-gen-detail') && $('topo-gen-detail').value) || 'standard';
      const genSolutionsVal = ($('topo-gen-solutions') && $('topo-gen-solutions').value.trim()) || null;
      const genBusinessVal = ($('topo-gen-business') && $('topo-gen-business').value.trim()) || null;
      if ($('scale-preset')) $('scale-preset').value = genScaleVal;
      const useLlm = $('use-llm').checked;
      const isLlmActive = Boolean(useLlm && state.health && state.health.llm_enabled);
      const resp = await apiJson('/api/v1/topology/generate', {
        method: 'POST',
        body: JSON.stringify({
          prompt,
          name: customTopoName,
          scale_preset: genScaleVal,
          arch_pattern: !genBlueprintVal && genPatternVal !== 'auto' ? genPatternVal : null,
          blueprint: genBlueprintVal,
          security_posture: genPostureVal,
          cloud_env: genCloudVal !== 'auto' ? genCloudVal : null,
          detail_level: genDetailVal,
          solutions: genSolutionsVal,
          business_context: genBusinessVal,
          use_llm: useLlm,
          strict_llm: isLlmActive,
          lang: state.lang,
        }),
      });
      if (scenarioStudio && $('arch-input').value.trim()) {
        scenarioStudio.pushTopoUndo({
          content: $('arch-input').value,
          format: $('input-format').value,
          architecture: state.architecture,
        });
      }
      $('input-format').value = 'topology';
      $('arch-input').value = resp.yaml || '';
      if (resp.architecture) {
        state.architecture = resp.architecture;
        state.fleet = null;
        state.selectedNodeId = null;
        state.selectedZoneFilter = 'all';
        const insp = $('node-inspector');
        if (insp) insp.innerHTML = `<p class="muted">${escapeHtml(t('graph.inspector_empty'))}</p>`;
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: false });
        state.topoNeedsFit = true;
        if (typeof updateKPIs === 'function') updateKPIs();
      }
      state.lastTopoVerify = resp.verification || null;
      renderVerifyStrip($('topo-verify-badge'), state.lastTopoVerify);
      renderTopologyThreatModel(resp.threat_model || null);
      refreshAttackTreePanel();
      statusEl.textContent = resp.used_llm
        ? t('scope.gen_done_llm', { comps: resp.component_count, edges: resp.edge_count })
        : t('scope.gen_done_rule', { comps: resp.component_count, edges: resp.edge_count });
      if (!resp.used_llm && $('use-llm').checked) {
        if (resp.llm_configured === false) {
          if (state.health) {
            state.health.llm_enabled = false;
            state.health.llm_model = null;
            renderHealthPill();
          }
          const msg = state.lang === 'ko'
            ? '서버 재시작으로 인메모리 LLM 설정이 초기화되어 규칙 엔진으로 생성되었습니다. 좌측 하단 ⚙ 버튼에서 LLM을 다시 연결해 주세요.'
            : 'In-memory LLM config was reset (e.g. after server restart), so Rule Engine was used. Reconnect your LLM via the bottom-left ⚙ button.';
          showError(msg);
        } else if (resp.llm_warnings && resp.llm_warnings.length > 0) {
          showError(`LLM fallback → Rule Engine: ${resp.llm_warnings.join(' | ')}`);
        }
      }
      if (nextBar) nextBar.classList.remove('hidden');
      const autoName = customTopoName || (resp.architecture && resp.architecture.name) || prompt.slice(0, 40);
      await saveTopologyToWorkspace(autoName);
      await checkScenarioCompatibility();
      populateAttackPathDropdown(resp.attack_paths || []);
    } catch (err) {
      statusEl.textContent = '';
      if (nextBar) nextBar.classList.add('hidden');
      showError(`Topology generation failed: ${err.message}`);
    } finally {
      genBtn.disabled = false;
      genBtn.textContent = t('scope.gen_run');
    }
  }

  function populateAttackPathDropdown(paths) {
    const sel = $('sc-gen-attack-path');
    if (!sel) return;
    const prev = sel.value;
    const autoLabel = t('sc.path_auto');
    const opts = [`<option value="">${escapeHtml(autoLabel)}</option>`];
    (paths || []).forEach((p) => {
      const hops = Array.isArray(p.hops) ? p.hops : [];
      if (hops.length < 2) return;
      const val = hops.join('|');
      const chokeTag = p.choke_point ? ` [choke: ${p.choke_point}]` : '';
      opts.push(`<option value="${escapeHtml(val)}">${escapeHtml(hops.join(' → ') + chokeTag)}</option>`);
    });
    sel.innerHTML = opts.join('');
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
  }

  function renderTopologyThreatModel(tm) {
    const box = $('topo-threat-model-box');
    if (!box) return;
    if (!tm || typeof tm.zero_trust_score !== 'number') {
      box.classList.add('hidden');
      box.innerHTML = '';
      return;
    }
    const isKo = state.lang === 'ko';
    const strideObj = tm.stride || {};
    const strideBadges = ['S', 'T', 'R', 'I', 'D', 'E'].map((code) => {
      const s = strideObj[code] || {};
      const ok = Boolean(s.covered);
      const lbl = isKo ? (s.label_ko || code) : (s.label || code);
      return `<span class="badge mono" title="${escapeHtml(`${lbl}: ${s.note || ''}`)}">${ok ? '✓' : '△'} ${escapeHtml(code)}</span>`;
    }).join(' ');
    const dfd = tm.dfd_summary || {};
    const dfdLine = isKo
      ? `DFD: PEP ${dfd.pep_controls || 0} · PDP ${dfd.pdp_identity_siem || 0} · Process ${dfd.processes || 0} · DataStore ${dfd.data_stores || 0} · 신뢰경계 교차 ${tm.trust_boundary_crossings_count || 0}건`
      : `DFD: PEP ${dfd.pep_controls || 0} · PDP ${dfd.pdp_identity_siem || 0} · Process ${dfd.processes || 0} · DataStore ${dfd.data_stores || 0} · Boundary Crossings ${tm.trust_boundary_crossings_count || 0}`;
    const blastTop = Array.isArray(tm.blast_radius_top) ? tm.blast_radius_top.slice(0, 3) : [];
    const blastLine = blastTop.length > 0
      ? `${t('tm.blast_label')}: ` + blastTop.map((b) => `${b.component_id} (${b.blast_radius_pct}%, CJ ${b.crown_jewel_count})`).join(' · ')
      : '';
    const cjDepth = tm.crown_jewel_min_hops && typeof tm.crown_jewel_min_hops === 'object'
      ? Object.entries(tm.crown_jewel_min_hops)
      : [];
    const depthLine = cjDepth.length > 0
      ? `${t('tm.depth_label')}: ` + cjDepth.map(([cid, h]) => `${cid} ${h}h`).join(' · ')
      : '';
    box.classList.remove('hidden', 'is-warn', 'is-err');
    if (tm.unmediated_crossings_count > 0 || tm.zero_trust_score < 60) box.classList.add('is-warn');
    box.innerHTML =
      `<div><strong>${escapeHtml(t('tm.zt_label'))}: ${escapeHtml(tm.zero_trust_score)}/100 · STRIDE ${escapeHtml(tm.stride_covered)}/${escapeHtml(tm.stride_total)}</strong></div>` +
      `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;">${strideBadges}</div>` +
      `<div class="muted mono" style="margin-top:4px;font-size:11px;">${escapeHtml(dfdLine)}</div>` +
      (blastLine ? `<div class="muted mono" style="margin-top:2px;font-size:11px;">${escapeHtml(blastLine)}</div>` : '') +
      (depthLine ? `<div class="muted mono" style="margin-top:2px;font-size:11px;">${escapeHtml(depthLine)}</div>` : '');
  }

  let activeHardenedCutNodes = new Set();
  let lastAttackTreeRef = null;
  let latestWhatIfResult = null;
  let whatIfRequestSeq = 0;

  async function refreshWhatIfFromServer(tree) {
    if (activeHardenedCutNodes.size === 0) {
      latestWhatIfResult = null;
      return;
    }
    const reqSeq = ++whatIfRequestSeq;
    const requestedNodes = Array.from(activeHardenedCutNodes).sort();
    try {
      const payload = {
        architecture: state.architecture || null,
        content: state.architecture ? null : ($('arch-input') ? $('arch-input').value.trim() : null),
        format: $('input-format') ? $('input-format').value : 'auto',
        objective: (tree && tree.root_goal) || undefined,
        hardened_components: requestedNodes,
        lang: state.lang || 'en',
      };
      const res = await apiJson('/api/v1/threat-model/what-if', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (reqSeq !== whatIfRequestSeq || !res || !res.what_if) return;
      latestWhatIfResult = res.what_if;
      renderAttackTreeBox(tree, { skipServerSync: true });
    } catch (_) {
      // Keep optimistic client-side calculation on offline/transient error
    }
  }

  function renderAttackTreeBox(tree, opts) {
    const box = $('sc-attack-tree-box');
    const meta = $('sc-attack-tree-meta');
    if (!box) return;
    if (!tree || !Array.isArray(tree.branches) || tree.branches.length === 0) {
      if (meta) meta.textContent = '';
      latestWhatIfResult = null;
      lastAttackTreeRef = null;
      box.innerHTML = `<p class="muted" style="font-size:12px;">${escapeHtml(t('tm.empty'))}</p>`;
      return;
    }
    if (tree !== lastAttackTreeRef && !(opts && opts.skipServerSync)) {
      lastAttackTreeRef = tree;
      latestWhatIfResult = null;
    }
    const isKo = state.lang === 'ko';
    const validCuts = new Set((tree.minimal_cut_sets || []).map((c) => c.component_id));
    activeHardenedCutNodes = new Set(Array.from(activeHardenedCutNodes).filter((id) => validCuts.has(id)));
    if (meta) {
      meta.textContent = `${tree.root_goal} · OR ${tree.branch_count} branches`;
    }

    const activeKey = Array.from(activeHardenedCutNodes).sort().join('|');
    const serverKey = (latestWhatIfResult && Array.isArray(latestWhatIfResult.hardened_components))
      ? [...latestWhatIfResult.hardened_components].sort().join('|')
      : null;
    const useServer = Boolean(latestWhatIfResult && activeHardenedCutNodes.size > 0 && serverKey === activeKey);

    const totalBr = useServer ? latestWhatIfResult.total_branches : tree.branches.length;
    const mitigatedSet = new Set();
    const d3Applied = new Map();
    if (useServer) {
      (latestWhatIfResult.mitigated_branch_ids || []).forEach((id) => mitigatedSet.add(id));
      (latestWhatIfResult.applied_d3fend_controls || []).forEach((d3) => {
        if (d3 && d3.id) d3Applied.set(d3.id, d3.name || d3.id);
      });
    } else if (activeHardenedCutNodes.size > 0) {
      tree.branches.forEach((b) => {
        const hops = b.hops || [];
        if (hops.some((h) => activeHardenedCutNodes.has(h))) {
          mitigatedSet.add(b.branch_id);
          (b.subgoals || []).forEach((sg) => {
            if (activeHardenedCutNodes.has(sg.component_id)) {
              (sg.d3fend || []).forEach((d3) => d3Applied.set(d3.id, d3.name));
            }
          });
        }
      });
    }
    const residualPct = useServer
      ? latestWhatIfResult.residual_risk_pct
      : (totalBr > 0 ? Math.round((100 * (totalBr - mitigatedSet.size)) / totalBr) : 0);
    const reductionPct = useServer ? latestWhatIfResult.risk_reduction_pct : (100 - residualPct);

    const cuts = Array.isArray(tree.minimal_cut_sets) ? tree.minimal_cut_sets : [];
    const cutHtml = cuts.length > 0
      ? `<div style="margin-bottom:6px;font-size:11.5px;display:flex;flex-wrap:wrap;align-items:center;gap:4px;"><strong>${escapeHtml(t('tm.cut_sets'))}:</strong> ` +
        cuts.slice(0, 4).map((c) => {
          const isOn = activeHardenedCutNodes.has(c.component_id);
          const d3Tag = c.d3fend_control ? ` · ${c.d3fend_control.id}` : '';
          const styleStr = isOn
            ? 'background:var(--accent);color:#fff;border-color:var(--accent);cursor:pointer;'
            : 'cursor:pointer;';
          return `<button type="button" class="badge mono" style="${styleStr}" data-cut-toggle="${escapeHtml(c.component_id)}" title="${escapeHtml((c.d3fend_control && c.d3fend_control.name) || '')}">${isOn ? '✓ ' : ''}${escapeHtml(c.component_id)} (${escapeHtml(c.coverage_pct)}%${escapeHtml(d3Tag)})</button>`;
        }).join('') +
        `</div>`
      : '';
    const optCut = tree.optimal_cut_set;
    const optCutHtml = optCut && Array.isArray(optCut.components) && optCut.components.length > 0
      ? `<div class="muted mono" style="margin-bottom:6px;font-size:11px;display:flex;align-items:center;flex-wrap:wrap;gap:6px;">` +
          `<span><strong>${isKo ? '최소 컷셋(Minimum Hitting Set)' : 'Optimal Cut Set'}:</strong> ` +
          `{${optCut.components.map((id) => escapeHtml(id)).join(', ')}} ` +
          `(${escapeHtml(optCut.coverage_pct)}% · ${escapeHtml(optCut.branches_disrupted)}/${escapeHtml(optCut.total_branches)})</span>` +
          `<button type="button" class="btn btn-mini btn-secondary" data-apply-opt-cut="1">${isKo ? '100% 차단 적용' : 'Apply 100% Cut'}</button>` +
        `</div>`
      : '';
    const whatIfHtml = activeHardenedCutNodes.size > 0
      ? `<div class="verify-strip" style="margin-bottom:6px;font-size:11px;padding:5px 8px;">` +
          `<strong>${escapeHtml(t('tm.what_if_title'))}:</strong> ` +
          `${isKo ? `차단 ${mitigatedSet.size}/${totalBr} · 위험 감소 ${reductionPct}% · 잔여 ${residualPct}%` : `Mitigated ${mitigatedSet.size}/${totalBr} · Reduction ${reductionPct}% · Residual ${residualPct}%`}` +
          (d3Applied.size > 0 ? `<div class="muted mono" style="margin-top:2px;">D3FEND: ${escapeHtml(Array.from(d3Applied.keys()).join(', '))}</div>` : '') +
        `</div>`
      : '';
    const branchHtml = tree.branches.map((b, idx) => {
      const isMit = mitigatedSet.has(b.branch_id);
      const hopsStr = (b.hops || []).join(' → ');
      const subSummary = (b.subgoals || []).map((s) => `${s.mitre_technique}[${s.stride}]`).join(' ∧ ');
      const cardStyle = isMit
        ? 'border:1px dashed var(--border);border-radius:6px;padding:6px 8px;margin-bottom:5px;font-size:11.5px;opacity:0.55;'
        : 'border:1px solid var(--border);border-radius:6px;padding:6px 8px;margin-bottom:5px;font-size:11.5px;';
      return (
        `<div style="${cardStyle}">` +
          `<div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">` +
            `<strong>[${escapeHtml(b.branch_id)} · ${escapeHtml(b.surface)}]${isMit ? ` · ${escapeHtml(t('tm.mitigated'))}` : ''}</strong>` +
            `<div style="display:flex;align-items:center;gap:4px;">` +
              `<span class="badge mono">${isKo ? '경계' : 'Bounds'} ${escapeHtml(b.trust_boundaries_crossed)} · ${escapeHtml(b.overall_difficulty)}</span>` +
              `<button type="button" class="btn btn-mini btn-secondary" data-tree-branch="${idx}">${escapeHtml(t('tm.apply_branch'))}</button>` +
            `</div>` +
          `</div>` +
          `<div class="mono" style="margin-top:3px;font-size:11px;${isMit ? 'text-decoration:line-through;' : ''}">${escapeHtml(hopsStr)}</div>` +
          `<div class="muted mono" style="margin-top:2px;font-size:10.5px;">AND: ${escapeHtml(subSummary)}</div>` +
        `</div>`
      );
    }).join('');
    box.innerHTML = cutHtml + optCutHtml + whatIfHtml + branchHtml;
    box.querySelectorAll('[data-cut-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const cid = btn.getAttribute('data-cut-toggle');
        if (!cid) return;
        if (activeHardenedCutNodes.has(cid)) activeHardenedCutNodes.delete(cid);
        else activeHardenedCutNodes.add(cid);
        renderAttackTreeBox(tree, { skipServerSync: true });
        refreshWhatIfFromServer(tree);
      });
    });
    const applyOptBtn = box.querySelector('[data-apply-opt-cut]');
    if (applyOptBtn && optCut && Array.isArray(optCut.components)) {
      applyOptBtn.addEventListener('click', () => {
        activeHardenedCutNodes = new Set(optCut.components);
        renderAttackTreeBox(tree, { skipServerSync: true });
        refreshWhatIfFromServer(tree);
      });
    }
    box.querySelectorAll('[data-tree-branch]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-tree-branch'));
        const br = tree.branches[idx];
        if (!br) return;
        if ($('sc-gen-prompt')) $('sc-gen-prompt').value = br.prompt_hint || '';
        if ($('sc-gen-attack-path') && Array.isArray(br.hops) && br.hops.length >= 2) {
          const pSel = $('sc-gen-attack-path');
          const val = br.hops.join('|');
          if (!Array.from(pSel.options).some((o) => o.value === val)) {
            const opt = document.createElement('option');
            opt.value = val;
            opt.textContent = br.hops.join(' → ');
            pSel.appendChild(opt);
          }
          pSel.value = val;
          if (scenarioStudio) scenarioStudio.syncPlannedPathFromUI();
        }
      });
    });
  }

  async function refreshAttackTreePanel() {
    try {
      const archContent = $('arch-input') ? $('arch-input').value.trim() : '';
      if (!archContent && !state.architecture) return;
      const resp = await apiJson('/api/v1/threat-model/analyze', {
        method: 'POST',
        body: JSON.stringify({
          content: archContent || null,
          format: $('input-format') ? $('input-format').value : 'auto',
          architecture: archContent ? null : state.architecture,
          objective: ($('sc-gen-prompt') && $('sc-gen-prompt').value.trim()) || null,
          lang: state.lang,
        }),
      });
      if (resp.topology_threat_model) renderTopologyThreatModel(resp.topology_threat_model);
      if (resp.attack_tree) renderAttackTreeBox(resp.attack_tree);
    } catch (_) {
    }
  }

  async function refreshAttackPathOptions() {
    try {
      const archContent = $('arch-input') ? $('arch-input').value.trim() : '';
      if (!archContent && !state.architecture) return;
      const resp = await apiJson('/api/v1/topology/attack-paths', {
        method: 'POST',
        body: JSON.stringify({
          content: archContent || null,
          format: $('input-format') ? $('input-format').value : 'auto',
          architecture: archContent ? null : state.architecture,
          lang: state.lang,
        }),
      });
      populateAttackPathDropdown(resp.attack_paths || []);
    } catch (_) {
    }
  }

  async function analyzeCtiAdvisory() {
    clearError();
    const ctiText = ($('cti-input') && $('cti-input').value.trim()) || '';
    const statusEl = $('cti-status');
    const resultBox = $('cti-result-box');
    if (ctiText.length < 10) {
      if (resultBox) {
        resultBox.classList.remove('hidden');
        resultBox.classList.add('is-warn');
        resultBox.textContent = t('cti.empty_err');
      }
      return;
    }
    const btn = $('btn-cti-analyze');
    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = t('cti.analyzing');
    try {
      const archContent = ($('arch-input') && $('arch-input').value.trim()) || '';
      const resp = await apiJson('/api/v1/cti/analyze', {
        method: 'POST',
        body: JSON.stringify({
          cti_text: ctiText,
          content: archContent || null,
          format: $('input-format') ? $('input-format').value : 'auto',
          architecture: archContent ? null : state.architecture,
          use_llm: $('use-llm') ? $('use-llm').checked : true,
          lang: state.lang,
        }),
      });
      const cves = Array.isArray(resp.cves) ? resp.cves : [];
      const ttps = Array.isArray(resp.mitre_techniques) ? resp.mitre_techniques : [];
      const matched = Array.isArray(resp.matched_components) ? resp.matched_components : [];
      const recPath = Array.isArray(resp.recommended_attack_path) ? resp.recommended_attack_path : [];
      const tag = resp.used_llm ? 'LLM' : 'Rule';
      if (statusEl) statusEl.textContent = `[${tag}] CVE ${cves.length} · TTP ${ttps.length} · Match ${matched.length}`;
      if (resultBox) {
        resultBox.classList.remove('hidden', 'is-warn', 'is-err');
        const badges = [
          ...cves.map((c) => `<span class="badge mono">${escapeHtml(c)}</span>`),
          ...ttps.map((tp) => `<span class="badge mono">${escapeHtml(tp)}</span>`),
        ].join(' ');
        const matchedHtml = matched.length > 0
          ? `<div style="margin-top:4px;font-size:11.5px;"><strong>${escapeHtml(t('cti.matched_assets'))}:</strong> ` +
            matched.map((m) => `<span class="badge mono" title="${escapeHtml(m.match_reason || '')}">${escapeHtml(m.id)}</span>`).join(' ') +
            `</div>`
          : `<div class="muted" style="margin-top:4px;font-size:11.5px;">${escapeHtml(t('cti.no_match'))}</div>`;
        const pathHtml = recPath.length >= 2
          ? `<div class="muted mono" style="margin-top:4px;font-size:11px;">Path: ${escapeHtml(recPath.join(' → '))}</div>`
          : '';
        resultBox.innerHTML =
          `<div><strong>${escapeHtml(resp.title || 'CTI Analysis')}</strong></div>` +
          `<div class="muted" style="margin-top:3px;font-size:11.5px;">${escapeHtml(resp.impact_summary || '')}</div>` +
          (badges ? `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;">${badges}</div>` : '') +
          matchedHtml +
          pathHtml +
          `<div style="margin-top:6px;">` +
            `<button type="button" class="btn btn-mini btn-primary" data-cti-apply="1">${escapeHtml(t('cti.apply_btn'))}</button>` +
          `</div>`;
        const applyBtn = resultBox.querySelector('[data-cti-apply]');
        if (applyBtn) {
          applyBtn.addEventListener('click', () => {
            if ($('sc-gen-prompt')) $('sc-gen-prompt').value = resp.synthesized_prompt || '';
            if ($('sc-gen-name') && resp.title) $('sc-gen-name').value = resp.title;
            if ($('sc-gen-threat-group') && resp.recommended_threat_group) {
              const tgSel = $('sc-gen-threat-group');
              if (Array.from(tgSel.options).some((o) => o.value === resp.recommended_threat_group)) {
                tgSel.value = resp.recommended_threat_group;
              }
            }
            if ($('sc-gen-attack-path') && recPath.length >= 2) {
              const pSel = $('sc-gen-attack-path');
              const val = recPath.join('|');
              if (!Array.from(pSel.options).some((o) => o.value === val)) {
                const opt = document.createElement('option');
                opt.value = val;
                opt.textContent = recPath.join(' → ');
                pSel.appendChild(opt);
              }
              pSel.value = val;
              if (scenarioStudio) scenarioStudio.syncPlannedPathFromUI();
            }
          });
        }
      }
    } catch (err) {
      if (statusEl) statusEl.textContent = '';
      if (resultBox) {
        resultBox.classList.remove('hidden', 'is-warn');
        resultBox.classList.add('is-err');
        resultBox.textContent = err.message || String(err);
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function renderScenarioDetectionCoverage(cov) {
    const box = $('sc-coverage-box');
    const previewEl = $('sc-wazuh-rules-preview');
    if (!box) return;
    if (!cov || !Array.isArray(cov.steps)) {
      box.classList.add('hidden');
      box.innerHTML = '';
      if (previewEl) {
        previewEl.classList.add('hidden');
        previewEl.textContent = '';
      }
      return;
    }
    const isKo = state.lang === 'ko';
    const stepPills = cov.steps.map((s) => {
      const icon = s.status === 'covered' ? '✓' : (s.status === 'partial' ? '△' : '✕');
      const tip = `#${s.step} ${s.target_component || s.log_source} (${s.decoder}) · triage ${s.triage_score}/4${s.recommendation ? ` — ${s.recommendation}` : ''}`;
      return `<span class="badge mono" title="${escapeHtml(tip)}">${icon} S${escapeHtml(s.step)} ${escapeHtml(s.mitre_technique)}</span>`;
    }).join(' ');
    const blindHtml = Array.isArray(cov.blind_spots) && cov.blind_spots.length > 0
      ? `<ul style="margin:4px 0 0 16px;padding:0;font-size:11.5px;" class="muted">${cov.blind_spots.map((b) => `<li>${escapeHtml(b)}</li>`).join('')}</ul>`
      : '';
    box.classList.remove('hidden', 'is-warn', 'is-err');
    if (cov.blind_spot_steps > 0) box.classList.add('is-warn');
    box.innerHTML =
      `<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;">` +
        `<strong>${escapeHtml(t('cov.title'))}: ${escapeHtml(cov.coverage_pct)}% · ${isKo ? '트리아지' : 'Triage'} ${escapeHtml(cov.triage_readiness_pct)}%</strong>` +
        `<div style="display:flex;gap:4px;">` +
          `<button type="button" class="btn btn-mini btn-secondary" data-gen-sc-wazuh-rules="1">${escapeHtml(t('cov.gen_rules_btn'))}</button>` +
          `<button type="button" class="btn btn-mini btn-secondary hidden" data-copy-sc-wazuh-rules="1">${escapeHtml(t('cov.copy_rules_btn'))}</button>` +
        `</div>` +
      `</div>` +
      `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;">${stepPills}</div>` +
      blindHtml;

    const genBtn = box.querySelector('[data-gen-sc-wazuh-rules]');
    const copyBtn = box.querySelector('[data-copy-sc-wazuh-rules]');
    if (genBtn) {
      genBtn.addEventListener('click', async () => {
        if (!state.customScenarioYaml || !state.customScenarioId) return;
        genBtn.disabled = true;
        try {
          const archContent = ($('arch-input') && $('arch-input').value.trim()) || '';
          const resp = await apiJson('/api/v1/rules/generate', {
            method: 'POST',
            body: JSON.stringify({
              content: archContent || null,
              format: $('input-format') ? $('input-format').value : 'auto',
              architecture: archContent ? null : state.architecture,
              scenario_ids: [state.customScenarioId],
              custom_scenarios_yaml: state.customScenarioYaml,
              rule_format: 'wazuh',
            }),
          });
          if (previewEl) {
            previewEl.textContent = resp.wazuh_xml || '';
            previewEl.classList.remove('hidden');
          }
          if (copyBtn) copyBtn.classList.remove('hidden');
        } catch (err) {
          showError(`Wazuh rule generation failed: ${err.message}`);
        } finally {
          genBtn.disabled = false;
        }
      });
    }
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        try {
          if (previewEl && previewEl.textContent && navigator.clipboard) {
            await navigator.clipboard.writeText(previewEl.textContent);
            const orig = copyBtn.textContent;
            copyBtn.textContent = t('cov.copied');
            setTimeout(() => { copyBtn.textContent = orig; }, 1200);
          }
        } catch (_) {
        }
      });
    }
  }

  function renderScenarioThreatFrameworks(fw) {
    const box = $('sc-frameworks-box');
    const previewEl = $('sc-wazuh-rules-preview');
    if (!box) return;
    if (!fw || !fw.diamond_model || !fw.cyber_kill_chain) {
      box.classList.add('hidden');
      box.innerHTML = '';
      return;
    }
    const isKo = state.lang === 'ko';
    const dm = fw.diamond_model;
    const kc = fw.cyber_kill_chain;
    const d3 = Array.isArray(fw.d3fend_countermeasures) ? fw.d3fend_countermeasures : [];
    const kcPills = (kc.stages || []).map((st) => {
      const lbl = isKo ? (st.stage_ko || st.stage) : st.stage;
      return `<span class="badge mono">${st.covered ? '✓' : '·'} ${escapeHtml(lbl)}</span>`;
    }).join(' ');
    const d3Pills = d3.slice(0, 6).map((c) => (
      `<span class="badge mono" title="${escapeHtml(c.name || '')}">${escapeHtml(c.id)}</span>`
    )).join(' ');
    const cjStr = (dm.victim && Array.isArray(dm.victim.crown_jewels_reached) && dm.victim.crown_jewels_reached.length > 0)
      ? dm.victim.crown_jewels_reached.join(', ')
      : ((dm.victim && dm.victim.final_target) || '-');
    box.classList.remove('hidden', 'is-warn', 'is-err');
    box.innerHTML =
      `<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;">` +
        `<strong>${escapeHtml(t('tm.fw_title'))}</strong>` +
        `<button type="button" class="btn btn-mini btn-secondary" data-toggle-attack-flow="1">${escapeHtml(t('tm.flow_btn'))}</button>` +
      `</div>` +
      `<div class="muted mono" style="margin-top:4px;font-size:11px;">` +
        `${escapeHtml(t('tm.diamond'))}: ${escapeHtml(dm.adversary)} → ${escapeHtml(cjStr)} (${(dm.capability && dm.capability.mitre_techniques ? dm.capability.mitre_techniques.length : 0)} TTPs)` +
      `</div>` +
      `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;"><strong>${escapeHtml(t('tm.kill_chain'))} ${escapeHtml(kc.stages_covered)}/${escapeHtml(kc.stages_total)}:</strong> ${kcPills}</div>` +
      (d3Pills ? `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;"><strong>${escapeHtml(t('tm.d3fend'))}:</strong> ${d3Pills}</div>` : '');
    const flowBtn = box.querySelector('[data-toggle-attack-flow]');
    if (flowBtn && previewEl) {
      flowBtn.addEventListener('click', () => {
        previewEl.textContent = JSON.stringify(fw.attack_flow_v2 || {}, null, 2);
        previewEl.classList.remove('hidden');
      });
    }
  }

  async function applyScenarioYamlReverify(rawYaml, keepCandidates, opts = {}) {
    const trimmed = String(rawYaml || '').trim();
    if (!trimmed) return;
    clearError();
    const statusEl = $('sc-gen-status');
    try {
      const archContent = $('arch-input') ? $('arch-input').value.trim() : '';
      const resp = await apiJson('/api/v1/scenarios/compile', {
        method: 'POST',
        body: JSON.stringify({
          yaml_content: trimmed,
          content: archContent || null,
          format: $('input-format') ? $('input-format').value : 'auto',
          architecture: archContent ? null : state.architecture,
          normalize_steps: Boolean(opts && opts.normalizeSteps),
          use_llm: false,
          lang: state.lang,
        }),
      });
      const scItem = (resp.scenarios && resp.scenarios[0]) || null;
      if (scenarioStudio && !(opts && opts.skipUndoPush) && state.customScenarioYaml && state.customScenarioYaml !== (resp.yaml || trimmed)) {
        scenarioStudio.pushScenarioUndo({
          yaml: state.customScenarioYaml,
          id: state.customScenarioId,
          steps: state.customScenarioSteps,
        });
      }
      state.customScenarioYaml = resp.yaml || trimmed;
      state.customScenarioId = scItem ? scItem.id : state.customScenarioId;
      state.customScenarioSteps = scItem && Array.isArray(scItem.steps) ? scItem.steps.length : 0;
      state.lastScVerify = resp.verification || null;
      renderVerifyStrip($('sc-verify-badge'), state.lastScVerify);
      const nextCands = Array.isArray(keepCandidates) ? keepCandidates : state.lastScenarioCandidates;
      const matchedCand = nextCands.find((c) => scItem && c.id === scItem.id);
      renderScenarioJudgeBox(
        (matchedCand && matchedCand.score) || resp.best_score || null,
        nextCands
      );
      renderScenarioDetectionCoverage(resp.detection_coverage || null);
      renderScenarioThreatFrameworks(resp.threat_frameworks || null);
      renderScenarioKillChainEditor(scItem, nextCands, state.customScenarioYaml);
      renderCustomScenarioBar();
      renderWorkspaceSelectors();
      if (statusEl && !(opts && opts.keepStatus)) {
        statusEl.textContent = scItem
          ? `${t('sc.yaml_applied')}: ${scItem.id} (${state.customScenarioSteps} steps)`
          : t('sc.yaml_applied');
      }
      saveDraft();
      await checkScenarioCompatibility();
    } catch (err) {
      showError(`Scenario YAML error: ${err.message}`);
    }
  }

  function renderScenarioKillChainEditor(scenarioObj, candidates, activeYaml) {
    const wrap = $('sc-killchain-editor');
    const candTabs = $('sc-cand-tabs');
    const listEl = $('sc-steps-list');
    const yamlEl = $('sc-yaml-editor');
    if (!wrap || !listEl) return;
    if (!scenarioObj || !Array.isArray(scenarioObj.steps) || scenarioObj.steps.length === 0) {
      wrap.classList.add('hidden');
      state.lastScenarioObj = null;
      state.lastScenarioCandidates = [];
      if (candTabs) {
        candTabs.classList.add('hidden');
        candTabs.innerHTML = '';
      }
      listEl.innerHTML = '';
      if (yamlEl) yamlEl.value = '';
      return;
    }

    state.lastScenarioObj = JSON.parse(JSON.stringify(scenarioObj));
    if (Array.isArray(candidates)) {
      state.lastScenarioCandidates = candidates;
    }
    const candList = state.lastScenarioCandidates || [];
    wrap.classList.remove('hidden');
    if (yamlEl && typeof activeYaml === 'string') {
      yamlEl.value = activeYaml;
    }
    if (scenarioStudio) scenarioStudio.syncPlannedPathFromUI();

    if (candTabs) {
      if (candList.length > 1) {
        candTabs.classList.remove('hidden');
        candTabs.innerHTML = `<span class="muted" style="font-size:11px;align-self:center;margin-right:2px;">${escapeHtml(t('sc.cand_label'))}:</span>` +
          candList.map((cand, idx) => {
            const isSel = cand.id === scenarioObj.id;
            const scScore = cand.score && !cand.score.disqualified ? `${cand.score.total}` : 'DISQ';
            const cls = isSel ? 'btn btn-mini btn-primary' : 'btn btn-mini btn-secondary';
            return `<button type="button" class="${cls}" data-select-cand="${idx}">#${idx + 1} ${escapeHtml(cand.id)} (${escapeHtml(scScore)})</button>`;
          }).join('');
        candTabs.querySelectorAll('[data-select-cand]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const idx = Number(btn.getAttribute('data-select-cand'));
            const chosen = candList[idx];
            if (!chosen || !chosen.yaml) return;
            await applyScenarioYamlReverify(chosen.yaml, candList);
          });
        });
      } else {
        candTabs.classList.add('hidden');
        candTabs.innerHTML = '';
      }
    }

    const totalSteps = scenarioObj.steps.length;
    listEl.innerHTML = scenarioObj.steps.map((step, idx) => {
      const srcLabel = step.source_component || 'external';
      const dstLabel = step.target_component || step.log_source || '-';
      const moveBadge = step.movement_type ? `<span class="badge mono">${escapeHtml(step.movement_type)}</span>` : '';
      const burstBadge = (step.burst_count && step.burst_count > 1) ? `<span class="badge mono">×${escapeHtml(step.burst_count)}</span>` : '';
      const reqStr = Array.isArray(step.requires_facts) && step.requires_facts.length ? `req:[${step.requires_facts.join(',')}]` : '';
      const prodStr = Array.isArray(step.produces_facts) && step.produces_facts.length ? `prod:[${step.produces_facts.join(',')}]` : '';
      const factsLine = [reqStr, prodStr].filter(Boolean).join(' → ');
      return (
        `<div style="border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:11.5px;">` +
          `<div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">` +
            `<div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;">` +
              `<strong class="mono">#${idx + 1}</strong>` +
              `<span class="mono">${escapeHtml(srcLabel)} → ${escapeHtml(dstLabel)}</span>` +
              `<span class="badge mono">${escapeHtml(step.mitre_technique || '')}</span>` +
              moveBadge + burstBadge +
            `</div>` +
            `<div style="display:flex;gap:3px;">` +
              `<button type="button" class="btn btn-mini btn-secondary" data-step-up="${idx}" ${idx === 0 ? 'disabled' : ''} title="${escapeHtml(t('sc.step_up'))}">▲</button>` +
              `<button type="button" class="btn btn-mini btn-secondary" data-step-down="${idx}" ${idx === totalSteps - 1 ? 'disabled' : ''} title="${escapeHtml(t('sc.step_down'))}">▼</button>` +
              `<button type="button" class="btn btn-mini btn-secondary" data-step-del="${idx}" ${totalSteps <= 1 ? 'disabled' : ''} title="${escapeHtml(t('sc.step_del'))}">✕</button>` +
            `</div>` +
          `</div>` +
          `<div class="muted mono" style="margin-top:3px;font-size:10.5px;">` +
            `${escapeHtml(step.log_source || '')} · ${escapeHtml(step.action || '')} (${escapeHtml(step.outcome || '')}) · +${escapeHtml(step.delay_seconds || 0)}s` +
            (step.movement_vector ? ` · ${escapeHtml(step.movement_vector)}` : '') +
          `</div>` +
          (factsLine ? `<div class="muted mono" style="margin-top:2px;font-size:10px;">${escapeHtml(factsLine)}</div>` : '') +
        `</div>`
      );
    }).join('');

    listEl.querySelectorAll('[data-step-up]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-step-up'));
        if (!state.lastScenarioObj || idx <= 0) return;
        const arr = state.lastScenarioObj.steps;
        const tmp = arr[idx - 1];
        arr[idx - 1] = arr[idx];
        arr[idx] = tmp;
        await applyScenarioYamlReverify(JSON.stringify({ scenarios: [state.lastScenarioObj] }, null, 2), state.lastScenarioCandidates, { normalizeSteps: true });
      });
    });
    listEl.querySelectorAll('[data-step-down]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-step-down'));
        if (!state.lastScenarioObj || idx >= state.lastScenarioObj.steps.length - 1) return;
        const arr = state.lastScenarioObj.steps;
        const tmp = arr[idx + 1];
        arr[idx + 1] = arr[idx];
        arr[idx] = tmp;
        await applyScenarioYamlReverify(JSON.stringify({ scenarios: [state.lastScenarioObj] }, null, 2), state.lastScenarioCandidates, { normalizeSteps: true });
      });
    });
    listEl.querySelectorAll('[data-step-del]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-step-del'));
        if (!state.lastScenarioObj || state.lastScenarioObj.steps.length <= 1) return;
        state.lastScenarioObj.steps.splice(idx, 1);
        await applyScenarioYamlReverify(JSON.stringify({ scenarios: [state.lastScenarioObj] }, null, 2), state.lastScenarioCandidates, { normalizeSteps: true });
      });
    });
  }

  async function generateCustomScenario() {
    clearError();
    const prompt = $('sc-gen-prompt').value.trim();
    const threatGroupVal = ($('sc-gen-threat-group') && $('sc-gen-threat-group').value) || 'auto';
    const execModeVal = ($('sc-gen-mode') && $('sc-gen-mode').value) || 'kill_chain';
    const qualityModeVal = ($('sc-gen-quality') && $('sc-gen-quality').value) || 'balanced';
    const numCandsVal = execModeVal === 'atomic'
      ? 1
      : (qualityModeVal === 'balanced' ? 2 : 3);
    const pathVal = ($('sc-gen-attack-path') && $('sc-gen-attack-path').value) || '';
    const pathHops = pathVal ? pathVal.split('|').filter(Boolean) : [];
    if (!prompt && threatGroupVal === 'auto' && pathHops.length === 0) {
      showError(t('scope.sc_gen_empty_err'));
      return;
    }
    const genBtn = $('btn-gen-scenario');
    const statusEl = $('sc-gen-status');
    renderScenarioDetectionCoverage(null);
    renderScenarioThreatFrameworks(null);
    genBtn.disabled = true;
    genBtn.textContent = t('scope.sc_gen_running');
    statusEl.textContent = t('scope.sc_gen_running');
    let genProgressTimer = null;
    try {
      const archContent = $('arch-input').value.trim();
      const useLlm = $('use-llm').checked;
      const isLlmActive = Boolean(useLlm && state.health && state.health.llm_enabled);
      if (isLlmActive) {
        const tStartMs = Date.now();
        const isKoP = state.lang === 'ko';
        const tickStage = () => {
          const sec = Math.floor((Date.now() - tStartMs) / 1000);
          let stageLbl = '';
          if (qualityModeVal === 'deep') {
            if (sec < 18) stageLbl = isKoP ? '1/3 병렬 후보 생성 중 (Best-of-3)...' : '1/3 Generating 3 parallel candidates...';
            else if (sec < 38) stageLbl = isKoP ? '2/3 Purple-Team LLM 심사 중...' : '2/3 Running Purple-Team LLM Judge...';
            else stageLbl = isKoP ? '3/3 Critique-Polish 교정·재심사 중...' : '3/3 Critique-Polish refine & re-judge...';
          } else {
            if (sec < 18) stageLbl = isKoP ? '1/2 병렬 후보 생성 중 (Best-of-2)...' : '1/2 Generating 2 parallel candidates...';
            else stageLbl = isKoP ? '2/2 Purple-Team LLM 심사·검증 중...' : '2/2 Running LLM Judge & verification...';
          }
          statusEl.textContent = `${stageLbl} (${sec}s)`;
        };
        tickStage();
        genProgressTimer = setInterval(tickStage, 1000);
      }
      const resp = await apiJson('/api/v1/scenarios/compile', {
        method: 'POST',
        body: JSON.stringify({
          prompt: prompt || null,
          content: archContent || null,
          format: $('input-format').value,
          architecture: archContent ? null : state.architecture,
          num_candidates: numCandsVal,
          quality_mode: qualityModeVal,
          attacker_profile: ($('sc-gen-attacker') && $('sc-gen-attacker').value) || 'auto',
          attack_goal: ($('sc-gen-goal') && $('sc-gen-goal').value) || 'auto',
          detail_level: ($('sc-gen-detail') && $('sc-gen-detail').value) || 'standard',
          stealth_level: ($('sc-gen-stealth') && $('sc-gen-stealth').value) || 'balanced',
          threat_group: threatGroupVal !== 'auto' ? threatGroupVal : null,
          execution_mode: execModeVal,
          attack_path_hops: pathHops,
          use_llm: useLlm,
          strict_llm: isLlmActive,
          lang: state.lang,
        }),
      });
      if (genProgressTimer !== null) {
        clearInterval(genProgressTimer);
        genProgressTimer = null;
      }
      const firstSc = (resp.scenarios && resp.scenarios[0]) || null;
      state.customScenarioYaml = resp.yaml || null;
      state.customScenarioId = firstSc ? firstSc.id : null;
      state.customScenarioSteps = firstSc && Array.isArray(firstSc.steps) ? firstSc.steps.length : 0;
      state.lastScVerify = resp.verification || null;
      renderVerifyStrip($('sc-verify-badge'), state.lastScVerify);
      renderCustomScenarioBar();
      const cands = resp.candidates || [];
      const bestScScore = resp.best_score;
      const timingTag = typeof resp.generation_timing_ms === 'number'
        ? (resp.generation_timing_ms >= 1000 ? ` · ${(resp.generation_timing_ms / 1000).toFixed(1)}s` : ` · ${Math.round(resp.generation_timing_ms)}ms`)
        : '';
      if (firstSc && bestScScore && cands.length > 1) {
        statusEl.textContent = state.lang === 'ko'
          ? `Best-of-${cands.length} 선별: ${firstSc.id} (${bestScScore.total}/100점 · ${state.customScenarioSteps}단계${timingTag})`
          : `Best-of-${cands.length}: ${firstSc.id} (${bestScScore.total}/100 · ${state.customScenarioSteps} steps${timingTag})`;
      } else {
        statusEl.textContent = firstSc ? `${firstSc.id} (${state.customScenarioSteps} steps${timingTag})` : '';
      }
      renderScenarioJudgeBox(bestScScore, cands);
      renderScenarioDetectionCoverage(resp.detection_coverage || null);
      renderScenarioThreatFrameworks(resp.threat_frameworks || null);
      renderScenarioKillChainEditor(firstSc, cands, resp.yaml || '');
      if (resp.attack_tree) renderAttackTreeBox(resp.attack_tree);
      const customScName = ($('sc-gen-name') && $('sc-gen-name').value.trim()) || null;
      await saveScenarioToWorkspace(
        customScName || (firstSc && (firstSc.name || firstSc.id)) || prompt.slice(0, 48),
        state.customScenarioId,
        state.customScenarioYaml,
        state.customScenarioSteps
      );
      await runSimulation({ animate: true, stayOnCurrentView: true });
    } catch (err) {
      statusEl.textContent = '';
      showError(`Scenario compilation failed: ${err.message}`);
    } finally {
      if (genProgressTimer !== null) {
        clearInterval(genProgressTimer);
        genProgressTimer = null;
      }
      genBtn.disabled = false;
      genBtn.textContent = t('scope.sc_gen_run');
    }
  }

  const {
    applyApiProviderPreset,
    fetchLiveApiModels,
    selectLlmModalMode,
    refreshOllamaModelsList,
    openLlmModal,
    closeLlmModal,
    applyLlmModalConfig,
  } = window.createArchSimLlmModal({ state, $, t, escapeHtml, apiJson, renderHealthPill });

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
    document.body.classList.remove('sidebar-open');
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
    });

    $('btn-view-all-events').addEventListener('click', () => switchView('events'));
    $('active-context-pill').addEventListener('click', () => switchView('scope'));
    if ($('ctx-topo-btn')) $('ctx-topo-btn').addEventListener('click', () => switchView('scope'));
    if ($('ctx-scenario-btn')) $('ctx-scenario-btn').addEventListener('click', () => switchView('simulation'));
    if ($('btn-sidebar-toggle')) {
      $('btn-sidebar-toggle').addEventListener('click', () => {
        document.body.classList.toggle('sidebar-open');
      });
    }
    if ($('sidebar-backdrop')) {
      $('sidebar-backdrop').addEventListener('click', () => {
        document.body.classList.remove('sidebar-open');
      });
    }
    if ($('live-subtabs')) {
      $('live-subtabs').querySelectorAll('[data-live-tab]').forEach((tabBtn) => {
        tabBtn.addEventListener('click', () => {
          const target = tabBtn.getAttribute('data-live-tab');
          $('live-subtabs').querySelectorAll('[data-live-tab]').forEach((b) => {
            const active = b === tabBtn;
            b.classList.toggle('active', active);
            b.setAttribute('aria-selected', active ? 'true' : 'false');
          });
          document.querySelectorAll('#view-live [data-live-panel]').forEach((panel) => {
            panel.classList.toggle('hidden', panel.getAttribute('data-live-panel') !== target);
          });
        });
      });
    }
    if ($('btn-wf-topo')) $('btn-wf-topo').addEventListener('click', () => switchView('scope'));
    if ($('btn-wf-sim')) $('btn-wf-sim').addEventListener('click', () => runSimulation({ animate: true }));
    if ($('btn-wf-live')) $('btn-wf-live').addEventListener('click', () => switchView('live'));
    $('quick-scenario-select').addEventListener('change', (e) => {
      const val = e.target.value;
      if (val === 'multi' || val === 'custom_active') return;
      if (val === 'auto') {
        state.selectedScenarios.clear();
        state.customScenarioYaml = null;
        state.customScenarioId = null;
        state.customScenarioSteps = 0;
        if ($('saved-sc-select')) $('saved-sc-select').value = '';
      } else if (val.startsWith('custom:')) {
        const itemId = val.slice('custom:'.length);
        state.selectedScenarios.clear();
        loadSelectedSavedScenario(itemId);
        if ($('saved-sc-select')) $('saved-sc-select').value = itemId;
      } else if (val.startsWith('builtin:')) {
        const scId = val.slice('builtin:'.length);
        state.customScenarioYaml = null;
        state.customScenarioId = null;
        state.customScenarioSteps = 0;
        if ($('saved-sc-select')) $('saved-sc-select').value = '';
        state.selectedScenarios = new Set([scId]);
      }
      syncScenarioChipsUI();
      renderCustomScenarioBar();
      saveDraft();
      renderWorkspaceSelectors();
      runSimulation({ animate: false });
    });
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
    $('btn-simulate').addEventListener('click', () => runSimulation({ animate: true }));
    $('btn-theme-toggle').addEventListener('click', toggleTheme);
    $('health-pill').addEventListener('click', openLlmModal);
    $('btn-llm-close').addEventListener('click', closeLlmModal);
    $('btn-llm-cancel').addEventListener('click', closeLlmModal);
    $('btn-llm-apply').addEventListener('click', applyLlmModalConfig);
    wireBackdropClose($('llm-config-modal'), closeLlmModal);
    document.querySelectorAll('.llm-mode-tab[data-llm-mode]').forEach((btn) => {
      btn.addEventListener('click', () => selectLlmModalMode(btn.getAttribute('data-llm-mode')));
    });
    if ($('llm-api-provider')) {
      $('llm-api-provider').addEventListener('change', (e) => applyApiProviderPreset(e.target.value));
    }
    if ($('btn-api-models-fetch')) {
      $('btn-api-models-fetch').addEventListener('click', fetchLiveApiModels);
    }
    liveLab = window.createArchSimLiveLab({
      state,
      $,
      t,
      escapeHtml,
      apiJson,
      buildScalePayload,
      switchView: (v) => switchView(v),
      onLiveStatusUpdate: (st) => applyLiveOverlay(st && st.live_overlay ? st.live_overlay : null),
      onArchitectureLoaded: (arch) => {
        if (!arch) return;
        state.architecture = arch;
        state.fleet = null;
        state.selectedNodeId = null;
        state.selectedZoneFilter = 'all';
        const insp = $('node-inspector');
        if (insp) insp.innerHTML = `<p class="muted">${escapeHtml(t('graph.inspector_empty'))}</p>`;
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: false });
        state.topoNeedsFit = true;
        renderWorkspaceSelectors();
      },
    });
    liveLab.wireLiveLab();
    auditView = window.createArchSimAuditView({ state, $, t, escapeHtml, apiJson });
    auditView.wireAuditView();
    $('btn-download').addEventListener('click', downloadStream);
    window.addEventListener('resize', () => {
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !$('llm-config-modal').classList.contains('hidden')) {
        closeLlmModal();
      }
    });

    $('threat-ratio').addEventListener('input', (e) => {
      syncThreatRatioUI(e.target.value);
      saveDraft();
    });
    document.querySelectorAll('.ratio-pill[data-ratio]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const val = btn.getAttribute('data-ratio');
        $('threat-ratio').value = val;
        syncThreatRatioUI(val);
        saveDraft();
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
    $('btn-fill-topo-template').addEventListener('click', () => {
      const tpl = state.lang === 'ko'
        ? [
            '1. 서비스/업종: (예: 대형 병원 EMR / 핀테크 결제 / 이커머스)',
            '2. 외부 진입 · DMZ: (예: AWS WAF, ALB, 공개 웹서버)',
            '3. 내부 앱 · 워크로드: (예: EKS/K8s, Spring WAS, 결제 마이크로서비스)',
            '4. 데이터 · 시크릿: (예: PostgreSQL DB, S3 백업, Redis, Vault)',
            '5. 임직원 · 보안/운영: (예: Okta SSO, AD, VPN, Bastion, EDR, SIEM, CI/CD)',
          ].join('\n')
        : [
            '1. Service/Industry: (e.g. Fintech payment / Hospital EMR)',
            '2. Perimeter / DMZ: (e.g. WAF, ALB, public web server)',
            '3. Internal App / Workloads: (e.g. EKS/K8s, Spring WAS, microservices)',
            '4. Data / Secrets: (e.g. PostgreSQL DB, S3 backups, Redis, Vault)',
            '5. Workforce / Security / Ops: (e.g. Okta SSO, AD, VPN, Bastion, EDR, SIEM, CI/CD)',
          ].join('\n');
      $('topo-gen-prompt').value = tpl;
      $('topo-gen-prompt').focus();
    });
    $('btn-review-topo').addEventListener('click', async () => {
      const content = $('arch-input').value.trim();
      const box = $('topo-llm-review');
      if (!content || !box) return;
      const btn = $('btn-review-topo');
      btn.disabled = true;
      box.classList.remove('hidden', 'is-warn', 'is-err');
      box.innerHTML = `<strong>${state.lang === 'ko' ? '🔍 아키텍처 보안 검수 중…' : '🔍 Reviewing architecture…'}</strong>`;
      try {
        const res = await apiJson('/api/v1/topology/review', {
          method: 'POST',
          body: JSON.stringify({ content, format: $('input-format').value, lang: state.lang }),
        });
        const issues = Array.isArray(res.issues) ? res.issues : [];
        const hasHigh = issues.some((i) => i.severity === 'high' || i.severity === 'error');
        if (hasHigh) box.classList.add('is-err');
        else if (issues.length > 0) box.classList.add('is-warn');
        const srcTag = res.used_llm ? `LLM (${res.model})` : 'Rule T-INV';
        const itemsHtml = issues.slice(0, 8).map((i) => (
          `<li><strong class="mono">[${escapeHtml(i.severity)}] ${escapeHtml(i.target || 'general')}</strong>: ${escapeHtml(i.message)}${i.suggestion ? ` <span class="muted">→ ${escapeHtml(i.suggestion)}</span>` : ''}</li>`
        )).join('');
        const tinv = res.deterministic || res.deterministic_verification;
        const tinvLine = tinv
          ? ` <span class="badge mono">T-INV ${tinv.checks_passed}/${tinv.checks_total}</span>`
          : '';
        box.innerHTML =
          `<strong>${escapeHtml(srcTag)} · ${escapeHtml(res.score)}/100 (${escapeHtml(res.verdict)})</strong>${tinvLine}` +
          `<div style="margin-top:4px">${escapeHtml(res.summary)}</div>` +
          (itemsHtml ? `<ul style="margin-top:6px">${itemsHtml}</ul>` : '');
      } catch (err) {
        box.classList.add('is-err');
        box.textContent = err.message || String(err);
      } finally {
        btn.disabled = false;
      }
    });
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
        refreshAttackPathOptions();
        refreshAttackTreePanel();
        $('sc-gen-prompt').focus();
      }
    });
    $('btn-close-sc-gen').addEventListener('click', () => {
      $('sc-gen-panel').classList.add('hidden');
    });
    $('btn-gen-scenario').addEventListener('click', generateCustomScenario);
    $('btn-cti-analyze').addEventListener('click', analyzeCtiAdvisory);
    $('btn-refresh-attack-tree').addEventListener('click', refreshAttackTreePanel);
    $('btn-refine-topo').addEventListener('click', refineTopology);
    $('topo-refine-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        refineTopology();
      }
    });
    $('btn-refine-sc').addEventListener('click', refineCustomScenario);
    $('sc-refine-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        refineCustomScenario();
      }
    });
    $('btn-sc-auto-adapt').addEventListener('click', applyAutoAdaptedScenario);
    $('btn-preview-export').addEventListener('click', previewExportFormat);
    $('btn-toggle-sc-yaml').addEventListener('click', () => {
      const wrap = $('sc-yaml-editor-wrap');
      if (wrap) wrap.classList.toggle('hidden');
    });
    $('btn-sc-yaml-apply').addEventListener('click', () => {
      const yamlEl = $('sc-yaml-editor');
      if (yamlEl) applyScenarioYamlReverify(yamlEl.value, state.lastScenarioCandidates);
    });
    $('btn-clear-custom-sc').addEventListener('click', () => {
      clearActiveCustomScenarioUI();
    });
    if ($('btn-undo-topo-refine')) {
      $('btn-undo-topo-refine').addEventListener('click', () => {
        if (scenarioStudio) scenarioStudio.undoTopologyRefine();
      });
    }
    if ($('btn-undo-sc-refine')) {
      $('btn-undo-sc-refine').addEventListener('click', () => {
        if (scenarioStudio) scenarioStudio.undoScenarioRefine();
      });
    }
    if ($('btn-queue-custom-sc')) {
      $('btn-queue-custom-sc').addEventListener('click', () => {
        if (scenarioStudio) scenarioStudio.queueActiveCustomScenario();
      });
    }
    if ($('btn-clear-queued-sc')) {
      $('btn-clear-queued-sc').addEventListener('click', () => {
        if (scenarioStudio) scenarioStudio.clearQueuedCustomScenarios();
      });
    }
    if ($('btn-toggle-planned-path')) {
      $('btn-toggle-planned-path').addEventListener('click', () => {
        if (scenarioStudio) scenarioStudio.togglePlannedPathOverlay();
      });
    }
    if ($('sc-gen-attack-path')) {
      $('sc-gen-attack-path').addEventListener('change', () => {
        if (scenarioStudio) scenarioStudio.syncPlannedPathFromUI();
      });
    }

    $('btn-save-topo').addEventListener('click', () => saveTopologyToWorkspace(null));
    $('saved-topo-select').addEventListener('change', (e) => {
      if (e.target.value) loadSelectedSavedTopology(e.target.value);
      else renderWorkspaceSelectors();
    });
    $('btn-rename-saved-topo').addEventListener('click', () => renameSelectedSavedTopology());
    $('btn-del-saved-topo').addEventListener('click', () => deleteSelectedSavedTopology());
    $('btn-save-sc').addEventListener('click', () => saveCurrentScenarioWithPrompt());
    $('saved-sc-select').addEventListener('change', (e) => {
      if (e.target.value) loadSelectedSavedScenario(e.target.value);
      else renderWorkspaceSelectors();
    });
    $('btn-rename-saved-sc').addEventListener('click', () => renameSelectedSavedScenario());
    $('btn-del-saved-sc').addEventListener('click', () => deleteSelectedSavedScenario());
    $('arch-input').addEventListener('input', () => {
      saveDraft();
      renderWorkspaceSelectors();
    });
    $('input-format').addEventListener('change', () => saveDraft());

    $('example-select').addEventListener('change', (e) => {
      const chosen = state.examples.find((ex) => ex.id === e.target.value);
      if (chosen) {
        $('input-format').value = chosen.format;
        $('arch-input').value = chosen.content;
        saveDraft();
        renderWorkspaceSelectors();
        checkScenarioCompatibility();
      }
    });

    $('topo-gen-scale').addEventListener('change', (e) => {
      $('scale-preset').value = e.target.value;
      $('total-actors').value = '';
      saveDraft();
      renderWorkspaceSelectors();
    });
    $('scale-preset').addEventListener('change', (e) => {
      $('total-actors').value = '';
      if (['tiny', 'startup', 'small', 'medium', 'enterprise'].includes(e.target.value)) {
        $('topo-gen-scale').value = e.target.value;
      }
      saveDraft();
      renderWorkspaceSelectors();
    });
    ['total-actors', 'duration-min', 'events-per-actor', 'volume-profile', 'seed-input', 'export-format', 'max-events', 'strip-labels', 'use-llm'].forEach((id) => {
      $(id).addEventListener('change', () => {
        saveDraft();
        if (id === 'export-format' || id === 'strip-labels') {
          const prevBox = $('export-preview-box');
          if (prevBox) prevBox.classList.add('hidden');
        }
      });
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
      saveDraft();
    });

    $('btn-clear-scenarios').addEventListener('click', () => {
      state.selectedScenarios.clear();
      syncScenarioChipsUI();
      saveDraft();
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
      const btn = $('btn-copy-event');
      const txt = $('event-detail-pre').textContent || '';
      if (!txt || txt.startsWith('Select an event')) return;
      let ok = false;
      try {
        if (navigator.clipboard) {
          await navigator.clipboard.writeText(txt);
          ok = true;
        }
      } catch (_) { /* fallback below */ }
      if (!ok) {
        const ta = document.createElement('textarea');
        ta.value = txt;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try { ok = document.execCommand('copy'); } catch (_) { /* ignore */ }
        ta.remove();
      }
      if (ok && btn) {
        const prev = btn.textContent;
        btn.textContent = t('events.copied');
        setTimeout(() => { btn.textContent = prev; }, 1400);
      }
    });

    document.querySelectorAll('.lang-btn[data-lang]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const lang = btn.getAttribute('data-lang');
        if (lang) applyLanguage(lang, true);
      });
    });

    if ($('btn-dismiss-error')) {
      $('btn-dismiss-error').addEventListener('click', () => {
        clearError();
      });
    }

    if ($('btn-mitre-inspect')) {
      $('btn-mitre-inspect').addEventListener('click', () => {
        const techId = (($('mitre-detail-id') && $('mitre-detail-id').textContent) || '').trim();
        if ($('filter-nature')) $('filter-nature').value = 'malicious';
        if ($('filter-search')) $('filter-search').value = techId && techId !== 'T0000' ? techId : '';
        renderEventTable();
        switchView('events');
      });
    }

    if ($('btn-ollama-refresh')) {
      $('btn-ollama-refresh').addEventListener('click', () => {
        refreshOllamaModelsList();
      });
    }

    if ($('btn-replay-flow')) {
      $('btn-replay-flow').addEventListener('click', () => {
        const isPlaying = state.pbTimer !== null || (state.pbSteps.length > 0 && !state.pbPaused);
        if (isPlaying) stopTopologyFlowAnimation(true);
        else playTopologyFlowAnimation();
      });
    }

    const pauseTopoPlayback = () => {
      state.pbPaused = true;
      if (state.pbTimer !== null) {
        clearTimeout(state.pbTimer);
        state.pbTimer = null;
      }
      const pBtn = $('btn-pb-pause');
      if (pBtn) pBtn.innerHTML = '&#9654;';
    };

    if ($('btn-pb-pause')) {
      $('btn-pb-pause').addEventListener('click', () => {
        if (!state.pbSteps || state.pbSteps.length === 0) return;
        if (!state.pbPaused) {
          pauseTopoPlayback();
        } else {
          state.pbPaused = false;
          const pBtn = $('btn-pb-pause');
          if (pBtn) pBtn.innerHTML = '&#9208;';
          if (state.pbIdx >= state.pbSteps.length - 1) {
            renderPlaybackUpToStep(0, true);
          }
          scheduleNextPlaybackStep();
        }
      });
    }

    if ($('btn-pb-prev')) {
      $('btn-pb-prev').addEventListener('click', () => {
        if (!state.pbSteps || state.pbSteps.length === 0) return;
        pauseTopoPlayback();
        renderPlaybackUpToStep(Math.max(0, state.pbIdx - 1), false);
      });
    }

    if ($('btn-pb-next')) {
      $('btn-pb-next').addEventListener('click', () => {
        if (!state.pbSteps || state.pbSteps.length === 0) return;
        pauseTopoPlayback();
        renderPlaybackUpToStep(Math.min(state.pbSteps.length - 1, state.pbIdx + 1), true);
      });
    }

    if ($('btn-pb-close')) {
      $('btn-pb-close').addEventListener('click', () => {
        stopTopologyFlowAnimation(true);
      });
    }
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
    try {
      if (typeof renderWorkspaceSelectors === 'function') renderWorkspaceSelectors();
    } catch (_) {
    }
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
        else state.lang = 'en';
      }
    } catch (_) {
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
      const catTagMap = {
        external_attacker: 'EXT',
        compromised_endpoint: 'END',
        insider_threat: 'INS',
        compromised_service: 'SVC',
      };
      const shortScenarioLabel = (scId, sc) => {
        const rawName = (sc && sc.name) ? String(sc.name) : scId;
        const trimmed = rawName.length > 34 ? `${rawName.slice(0, 32)}…` : rawName;
        const tag = catTagMap[sc && sc.actor_category] || 'ATK';
        return `[${tag}] ${trimmed}`;
      };
      chipGrid.innerHTML = Object.entries(catalog.attack_scenarios || {})
        .map(([scId, sc]) => {
          const searchBlob = `${scId} ${(sc && sc.name) || ''} ${(sc && sc.description) || ''} ${(sc && sc.actor_category) || ''}`.toLowerCase();
          return `<button type="button" class="scenario-chip" data-sc-id="${escapeHtml(scId)}" data-sc-search="${escapeHtml(searchBlob)}" title="${escapeHtml(`${scId} — ${(sc && sc.description) || ''}`)}">${escapeHtml(shortScenarioLabel(scId, sc))}</button>`;
        })
        .join('');
      const scSearch = $('scenario-search');
      if (scSearch) {
        scSearch.addEventListener('input', () => {
          const q = scSearch.value.trim().toLowerCase();
          chipGrid.querySelectorAll('.scenario-chip').forEach((btn) => {
            const hay = btn.getAttribute('data-sc-search') || '';
            btn.classList.toggle('hidden', Boolean(q) && !hay.includes(q));
          });
        });
      }
      chipGrid.querySelectorAll('.scenario-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          const id = btn.getAttribute('data-sc-id');
          if (state.selectedScenarios.has(id)) {
            state.selectedScenarios.delete(id);
          } else {
            state.selectedScenarios.add(id);
          }
          syncScenarioChipsUI();
          saveDraft();
        });
      });
      updateScenarioBadge();
      if (liveLab) liveLab.syncScenarioOptions();

      state.examples = examplesResp.examples || [];
      $('example-select').innerHTML = state.examples
        .map((ex) => `<option value="${escapeHtml(ex.id)}">${escapeHtml(ex.label)}</option>`)
        .join('');
      await loadWorkspaceLibrary();
      const restoredDraft = restoreDraft();
      if (!restoredDraft && state.examples.length > 0) {
        $('input-format').value = state.examples[0].format;
        $('arch-input').value = state.examples[0].content;
      }
      const onboardBanner = $('first-run-banner');
      if (onboardBanner) {
        let dismissed = false;
        try {
          dismissed = localStorage.getItem('archsim.onboard_dismissed') === '1';
        } catch (_) {
        }
        if (!restoredDraft && !dismissed) {
          onboardBanner.classList.remove('hidden');
        }
        if ($('btn-onboard-scope')) {
          $('btn-onboard-scope').addEventListener('click', () => switchView('scope'));
        }
        if ($('btn-onboard-ai')) {
          $('btn-onboard-ai').addEventListener('click', () => {
            switchView('scope');
            if ($('topo-gen-panel')) $('topo-gen-panel').classList.remove('hidden');
          });
        }
        if ($('btn-onboard-live')) {
          $('btn-onboard-live').addEventListener('click', () => switchView('live'));
        }
        if ($('btn-onboard-dismiss')) {
          $('btn-onboard-dismiss').addEventListener('click', () => {
            onboardBanner.classList.add('hidden');
            try {
              localStorage.setItem('archsim.onboard_dismissed', '1');
            } catch (_) {
            }
          });
        }
      }
      renderWorkspaceSelectors();
      if (state.customScenarioYaml) {
        checkScenarioCompatibility();
        hydrateActiveCustomScenario(state.customScenarioYaml);
      }
      if (restoredDraft && restoredDraft.activeView && VIEW_BREADCRUMBS[restoredDraft.activeView]) {
        switchView(restoredDraft.activeView);
      }

      const cachedSim = restoreLastSimulation();
      if (cachedSim) {
        const resp = cachedSim.resp;
        state.lastRunConfig = cachedSim.runConfig;
        state.architecture = resp.architecture || null;
        state.fleet = resp.fleet || null;
        state.campaigns = resp.campaigns || [];
        state.campaignsStripped = Boolean(resp.campaigns_stripped);
        state.simCampaignIdx = 0;
        state.simStepIdx = 0;
        state.cohorts = resp.cohorts || [];
        state.summary = resp.summary || null;
        state.lastSimVerify = resp.verification || null;
        state.lastSimScore = resp.score || null;
        state.lastSimRanking = resp.candidate_ranking || [];
        state.lastSelectedSeed = resp.selected_seed !== undefined ? resp.selected_seed : null;
        state.lastTelemetryPlanSource = resp.telemetry_plan_source || 'fallback';
        state.lastDomainProfile = resp.domain_profile || null;
        if (resp.telemetry_plan) {
          state.telemetryPlan = resp.telemetry_plan;
          state.telemetryPlanArchName = (resp.architecture && resp.architecture.name) || (state.architecture && state.architecture.name) || null;
        }
        state.exportFormat = resp.export_format || 'json';
        state.events = normalizeEventsPayload(resp);
        renderSimVerifyPill(state.lastSimVerify);
        state.topoNeedsFit = true;
        renderAllViews(false);
      } else {
        await runSimulation({ animate: false, fastInit: true });
      }
      try {
      } catch (_) {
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
