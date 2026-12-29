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
    liveOverlay: null,
    pendingAutoRemappedYaml: null,
    compatSeq: 0,
    lastSimVerify: null,
    lastSimScore: null,
    lastSimRanking: [],
    lastTopoVerify: null,
    lastScVerify: null,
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
    if (state.tourActive) renderTourStep();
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
    ['btn-predict', 'btn-simulate', 'btn-download', 'btn-replay-siem'].forEach((id) => {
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

  function getTourSteps() {
    return typeof window.ARCHSIM_TOUR_STEPS === 'function' ? window.ARCHSIM_TOUR_STEPS(state.lang) : [];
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
      }
    }
  }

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

  function buildCommandItems() {
    const items = [
      { kind: 'Action', label: t('action.simulate'), run: () => runSimulation({ animate: true }) },
      { kind: 'Action', label: t('action.predict'), run: () => runPredictOnly() },
      { kind: 'Action', label: t('action.export'), run: () => downloadStream() },
      { kind: 'Action', label: t('replay.modal_title'), run: () => openReplayModal() },
      { kind: 'Action', label: state.lang === 'ko' ? 'AI 아키텍처 보안 검수' : 'AI Architecture Review', run: () => { switchView('scope'); $('btn-review-topo').click(); } },
      { kind: 'Action', label: t('ws.save_topo'), run: () => saveTopologyToWorkspace() },
      { kind: 'Action', label: t('help.btn_title'), run: () => startTour(0) },
      { kind: 'Action', label: t('llm.modal_title'), run: () => openLlmModal() },
      { kind: 'Action', label: `${t('theme.light')} / ${t('theme.dark')}`, run: () => toggleTheme() },
      { kind: 'Lang', label: '한국어 (Korean)', run: () => applyLanguage('ko', true) },
      { kind: 'Lang', label: 'English (EN)', run: () => applyLanguage('en', true) },
      { kind: 'Lang', label: '日本語 (Japanese)', run: () => applyLanguage('ja', true) },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.dashboard')}`, run: () => switchView('dashboard') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.simulation')}`, run: () => switchView('simulation') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.live')}`, run: () => switchView('live') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.graph')}`, run: () => switchView('graph') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.events')}`, run: () => switchView('events') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.mitre')}`, run: () => switchView('mitre') },
      { kind: 'View', label: `${t('nav.group.ops')} / ${t('nav.audit')}`, run: () => switchView('audit') },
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
        body: JSON.stringify({
          architecture: parsedSpec,
          scale,
          custom_scenarios_yaml: state.customScenarioYaml || null,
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

      if (animate && state.activeView === 'scope') {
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
      }
      state.lastTopoVerify = resp.verification || null;
      renderVerifyStrip($('topo-verify-badge'), state.lastTopoVerify);
      if (statusEl) {
        statusEl.classList.remove('hidden', 'is-warn', 'is-err');
        const tag = resp.used_llm ? 'LLM' : 'Rule';
        statusEl.textContent = `[${tag}] ${resp.diff_summary || ''}`;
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
      const firstSc = (resp.scenarios && resp.scenarios[0]) || null;
      state.customScenarioYaml = resp.yaml || state.customScenarioYaml;
      state.customScenarioId = firstSc ? firstSc.id : state.customScenarioId;
      state.customScenarioSteps = firstSc && Array.isArray(firstSc.steps) ? firstSc.steps.length : state.customScenarioSteps;
      renderCustomScenarioBar();
      if (statusEl) {
        statusEl.classList.remove('hidden', 'is-warn', 'is-err');
        const tag = resp.used_llm ? 'LLM' : 'Rule';
        statusEl.textContent = `[${tag}] ${resp.diff_summary || ''}`;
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
          arch_pattern: genPatternVal !== 'auto' ? genPatternVal : null,
          cloud_env: genCloudVal !== 'auto' ? genCloudVal : null,
          detail_level: genDetailVal,
          solutions: genSolutionsVal,
          business_context: genBusinessVal,
          use_llm: useLlm,
          strict_llm: isLlmActive,
          lang: state.lang,
        }),
      });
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
      }
      state.lastTopoVerify = resp.verification || null;
      renderVerifyStrip($('topo-verify-badge'), state.lastTopoVerify);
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
      const useLlm = $('use-llm').checked;
      const isLlmActive = Boolean(useLlm && state.health && state.health.llm_enabled);
      const resp = await apiJson('/api/v1/scenarios/compile', {
        method: 'POST',
        body: JSON.stringify({
          prompt,
          content: archContent || null,
          format: $('input-format').value,
          architecture: archContent ? null : state.architecture,
          num_candidates: 3,
          attacker_profile: ($('sc-gen-attacker') && $('sc-gen-attacker').value) || 'auto',
          attack_goal: ($('sc-gen-goal') && $('sc-gen-goal').value) || 'auto',
          detail_level: ($('sc-gen-detail') && $('sc-gen-detail').value) || 'standard',
          stealth_level: ($('sc-gen-stealth') && $('sc-gen-stealth').value) || 'balanced',
          use_llm: useLlm,
          strict_llm: isLlmActive,
          lang: state.lang,
        }),
      });
      const firstSc = (resp.scenarios && resp.scenarios[0]) || null;
      state.customScenarioYaml = resp.yaml || null;
      state.customScenarioId = firstSc ? firstSc.id : null;
      state.customScenarioSteps = firstSc && Array.isArray(firstSc.steps) ? firstSc.steps.length : 0;
      state.lastScVerify = resp.verification || null;
      renderVerifyStrip($('sc-verify-badge'), state.lastScVerify);
      renderCustomScenarioBar();
      const cands = resp.candidates || [];
      const bestScScore = resp.best_score;
      if (firstSc && bestScScore && cands.length > 1) {
        statusEl.textContent = state.lang === 'ko'
          ? `Best-of-${cands.length} 선별: ${firstSc.id} (${bestScScore.total}/100점 · ${state.customScenarioSteps}단계)`
          : `Best-of-${cands.length}: ${firstSc.id} (${bestScScore.total}/100 · ${state.customScenarioSteps} steps)`;
      } else {
        statusEl.textContent = firstSc ? `${firstSc.id} (${state.customScenarioSteps} steps)` : '';
      }
      const judgeBox = $('sc-llm-judge-box');
      if (judgeBox && bestScScore) {
        const isKo = state.lang === 'ko';
        const modeLbl = bestScScore.mode === 'hybrid_rubric_llm'
          ? (isKo ? `정량 50%(${bestScScore.rubric_score}) + LLM 심사 50%(${bestScScore.llm_judge_score})` : `Rubric 50%(${bestScScore.rubric_score}) + LLM Judge 50%(${bestScScore.llm_judge_score})`)
          : (isKo ? '정량 루브릭 100%' : 'Normalized Rubric 100%');
        const metricLabels = {
          path_realism: isKo ? '경로 현실성' : 'Path Realism',
          kill_chain_progression: isKo ? '킬체인 전개' : 'Kill-Chain',
          telemetry_visibility: isKo ? '로그 가시성' : 'Telemetry',
          signal_realism: isKo ? '배경 현실성' : 'Signal',
        };
        const mHtml = (bestScScore.metrics || []).map((m) => (
          `<span class="badge mono">${escapeHtml(metricLabels[m.key] || m.key)} ${Math.round((m.raw_ratio || 0) * 100)}%</span>`
        )).join(' ');
        const candListHtml = cands.length > 1
          ? `<div style="margin-top:4px; font-size:11.5px;" class="muted">` +
            cands.map((c, idx) => `#${idx + 1} ${escapeHtml(c.id)}: ${c.score && c.score.disqualified ? 'DISQ' : `${escapeHtml(c.score ? c.score.total : '-')}점`}`).join(' · ') +
            `</div>`
          : '';
        const rationaleHtml = bestScScore.llm_rationale
          ? `<div style="margin-top:5px;"><strong>${isKo ? '심사관(Purple-Team LLM) 총평:' : 'LLM Judge:'}</strong> ${escapeHtml(bestScScore.llm_rationale)}</div>`
          : '';
        judgeBox.classList.remove('hidden', 'is-warn', 'is-err');
        if (!bestScScore.gate_passed) judgeBox.classList.add('is-err');
        else if (bestScScore.total < 60) judgeBox.classList.add('is-warn');
        judgeBox.innerHTML =
          `<strong>${escapeHtml(bestScScore.total)}/100 · ${escapeHtml(modeLbl)}</strong>` +
          (mHtml ? `<div style="margin-top:4px; display:flex; flex-wrap:wrap; gap:4px;">${mHtml}</div>` : '') +
          candListHtml +
          rationaleHtml;
      }
      const customScName = ($('sc-gen-name') && $('sc-gen-name').value.trim()) || null;
      await saveScenarioToWorkspace(
        customScName || (firstSc && (firstSc.name || firstSc.id)) || prompt.slice(0, 48),
        state.customScenarioId,
        state.customScenarioYaml,
        state.customScenarioSteps
      );
      await runSimulation({ animate: true });
    } catch (err) {
      statusEl.textContent = '';
      showError(`Scenario compilation failed: ${err.message}`);
    } finally {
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
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
    });

    $('btn-view-all-events').addEventListener('click', () => switchView('events'));
    $('active-context-pill').addEventListener('click', () => switchView('scope'));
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
    $('btn-theme-toggle').addEventListener('click', toggleTheme);
    $('health-pill').addEventListener('click', openLlmModal);
    $('btn-llm-close').addEventListener('click', closeLlmModal);
    $('btn-llm-cancel').addEventListener('click', closeLlmModal);
    $('btn-llm-apply').addEventListener('click', applyLlmModalConfig);
    const {
      selectReplayTab,
      openReplayModal,
      closeReplayModal,
      executeSiemReplay,
      previewReplayFormat,
    } = window.createArchSimReplayModal({ state, $, t, escapeHtml, apiJson, buildScalePayload });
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
    $('btn-replay-siem').addEventListener('click', openReplayModal);
    $('btn-replay-close').addEventListener('click', closeReplayModal);
    $('btn-replay-cancel').addEventListener('click', closeReplayModal);
    $('btn-replay-send').addEventListener('click', executeSiemReplay);
    $('btn-replay-preview').addEventListener('click', previewReplayFormat);
    wireBackdropClose($('replay-modal'), closeReplayModal);
    document.querySelectorAll('.llm-mode-tab[data-replay-tab]').forEach((btn) => {
      btn.addEventListener('click', () => selectReplayTab(btn.getAttribute('data-replay-tab')));
    });
    $('btn-ollama-refresh').addEventListener('click', () => {
      refreshOllamaModelsList().catch(() => {});
    });
    $('btn-api-models-fetch').addEventListener('click', () => {
      fetchLiveApiModels(false).catch(() => {});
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
      } else if (e.key === 'Escape' && !$('replay-modal').classList.contains('hidden')) {
        $('replay-modal').classList.add('hidden');
      } else if (e.key === 'Escape' && !$('cmd-palette-modal').classList.contains('hidden')) {
        closeCommandPalette();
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
        $('sc-gen-prompt').focus();
      }
    });
    $('btn-close-sc-gen').addEventListener('click', () => {
      $('sc-gen-panel').classList.add('hidden');
    });
    $('btn-gen-scenario').addEventListener('click', generateCustomScenario);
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
    ['replay-syslog-format', 'replay-splunk-format', 'replay-os-format', 'replay-strip-labels'].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener('change', () => {
        const prev = $('replay-preview-box');
        if (prev) prev.classList.add('hidden');
      });
    });
    $('btn-clear-custom-sc').addEventListener('click', () => {
      state.customScenarioYaml = null;
      state.customScenarioId = null;
      state.customScenarioSteps = 0;
      state.lastScVerify = null;
      renderCustomScenarioBar();
      renderWorkspaceSelectors();
      renderVerifyStrip($('sc-verify-badge'), null);
      saveDraft();
    });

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
        else if (navLang.startsWith('ja')) state.lang = 'ja';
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
      renderWorkspaceSelectors();
      if (state.customScenarioYaml) {
        checkScenarioCompatibility();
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
        if (!localStorage.getItem('archsim.tour_seen')) {
          setTimeout(() => startTour(0), 420);
        }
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
