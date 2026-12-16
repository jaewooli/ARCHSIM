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


  const { I18N, MITRE_TACTIC_LABELS, MITRE_TECHNIQUE_INFO, TOPO_GEN_TEMPLATES } =
    window.ARCHSIM_DATA || { I18N: { en: {} }, MITRE_TACTIC_LABELS: {}, MITRE_TECHNIQUE_INFO: {}, TOPO_GEN_TEMPLATES: {} };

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
        version: res.version || (state.health && state.health.version) || '1.2.1',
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
