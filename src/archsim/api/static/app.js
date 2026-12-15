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
    graph: 'Operations / <strong>Asset Graph</strong>',
    events: 'Operations / <strong>Events &amp; Traffic</strong>',
    mitre: 'Operations / <strong>MITRE Matrix</strong>',
    benchmark: 'Operations / <strong>Sigma Benchmark</strong>',
    scope: 'Workspace / <strong>Topology &amp; Scope</strong>',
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
  };

  const $ = (id) => document.getElementById(id);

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

  function setBusy(busy) {
    ['btn-predict', 'btn-simulate', 'btn-benchmark', 'btn-download', 'btn-run-bench-tab'].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = busy;
    });
  }

  function switchView(viewName) {
    if (!VIEW_BREADCRUMBS[viewName]) return;
    state.activeView = viewName;
    $('view-breadcrumb').innerHTML = VIEW_BREADCRUMBS[viewName];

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
    const threatRatio = clampFloat($('threat-ratio').value, 0, 50, 8) / 100;
    const durationMin = clampInt($('duration-min').value || '60', 1, 10080, 60);
    const eventsPerActor = clampFloat($('events-per-actor').value || '4', 0.5, 500, 4);
    const seed = clampInt($('seed-input').value || '42', -2147483648, 2147483647, 42);

    return {
      preset: $('scale-preset').value || 'tiny',
      total_actors: totalActors,
      threat_ratio: threatRatio,
      attack_scenarios: Array.from(state.selectedScenarios),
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
      msgs.push(`Preview capped at ${state.events.length} of ${state.summary.total_events} generated events (use Download Stream for full output).`);
    }
    if (state.labelsStripped) {
      msgs.push('Ground-truth labels stripped (strip_labels=true); per-event badges show STRIPPED.');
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

  function updateKPIs() {
    const sum = state.summary;
    const arch = state.architecture;
    const scaleLabel = $('total-actors').value.trim()
      ? `${$('total-actors').value.trim()} actors`
      : $('scale-preset').value || 'tiny';

    if (sum) {
      $('kpi-actors').textContent = String(sum.total_actors);
      $('kpi-actors-sub').textContent = `Threat: ${sum.threat_actors} | Baseline: ${sum.total_actors - sum.threat_actors}`;
      $('kpi-events').textContent = String(sum.total_events);
      $('kpi-events-sub').textContent = `Malicious: ${sum.malicious_events} | Benign: ${sum.benign_events}`;
      const srcCount = Object.keys(sum.events_by_log_source || {}).length;
      const techCount = Object.keys(sum.mitre_technique_counts || {}).length;
      $('kpi-sources').textContent = String(srcCount);
      $('kpi-mitre').textContent = String(techCount);
      $('kpi-mitre-sub').textContent = state.benchmark
        ? `Covered: ${state.benchmark.mitre_techniques_covered}/${state.benchmark.mitre_techniques_total}`
        : 'Observed in simulation';

      $('nav-badge-events').textContent = String(sum.total_events);
      $('nav-badge-mitre').textContent = String(techCount);
    }

    if (arch) {
      const comps = arch.components || [];
      const zones = new Set(comps.map((c) => c.zone));
      $('kpi-sources-sub').textContent = `Components: ${comps.length} | Zones: ${zones.size}`;
      $('nav-badge-assets').textContent = String(comps.length);
      $('active-context-pill').textContent = `${arch.name || 'Target'} · ${scaleLabel} · ${$('threat-ratio').value}% Threat`;
    }

    if (state.benchmark) {
      $('kpi-f1').textContent = `F1 ${state.benchmark.f1_score.toFixed(2)}`;
      $('kpi-f1-sub').textContent = `P ${state.benchmark.precision.toFixed(2)} | R ${state.benchmark.recall.toFixed(2)}`;
      $('nav-badge-bench').textContent = state.benchmark.f1_score.toFixed(2);
    } else {
      $('kpi-f1').textContent = '—';
      $('kpi-f1-sub').textContent = 'Run Sigma Benchmark';
      $('nav-badge-bench').textContent = '—';
    }
  }

  function resetBenchmarkUI() {
    state.benchmark = null;
    ['bm-precision', 'bm-recall', 'bm-f1', 'bm-mttd', 'bm-campaigns', 'bm-kc'].forEach((id) => {
      $(id).textContent = '—';
    });
    $('benchmark-rules-tbody').innerHTML = '';
    $('benchmark-campaigns-tbody').innerHTML = '';
  }

  function renderSeverityStrip() {
    const strip = $('severity-strip');
    const bySev = (state.summary && state.summary.events_by_severity) || {};
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    const total = order.reduce((acc, s) => acc + (bySev[s] || 0), 0);
    $('severity-total-label').textContent = `${total} total events`;

    if (total === 0) {
      strip.innerHTML = '<p class="muted">Run a simulation to inspect telemetry severity distribution.</p>';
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

  function renderActivityFeed() {
    const container = $('activity-feed');
    if (!state.events || state.events.length === 0) {
      container.innerHTML = '<p class="muted">No telemetry events yet. Click Run Simulation to stream operations.</p>';
      return;
    }

    // Prioritize malicious attack steps interleaved with recent baseline telemetry
    const indexed = state.events.map((ev, idx) => ({ ev, idx }));
    const mal = indexed.filter((x) => x.ev.isMalicious).slice(0, 14);
    const ben = indexed.filter((x) => !x.ev.isMalicious).slice(0, Math.max(6, 20 - mal.length));
    const sample = mal.concat(ben).sort((a, b) => (a.ev.tsMs || 0) - (b.ev.tsMs || 0)).slice(0, 22);

    container.innerHTML = sample
      .map(({ ev, idx }) => {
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
        return `
          <div class="feed-row ${cls}" data-feed-idx="${idx}">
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
        const label = z === 'all' ? 'All Zones' : (ZONE_LABELS[z] || z);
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

  function computeDefaultNodePositions(visibleComps, forceReset = false) {
    if (forceReset) state.topoNodePos.clear();
    const grouped = new Map();
    for (const z of ZONE_ORDER) grouped.set(z, []);
    for (const comp of visibleComps) {
      const z = grouped.has(comp.zone) ? comp.zone : 'private_app';
      grouped.get(z).push(comp);
    }
    const activeZones = Array.from(grouped.entries()).filter(([, list]) => list.length > 0);
    const maxRows = Math.max(1, ...activeZones.map(([, list]) => list.length));
    const maxColH = maxRows * TOPO_NODE_H + Math.max(0, maxRows - 1) * TOPO_ROW_GAP;

    activeZones.forEach(([, comps], colIdx) => {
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
    });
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
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x + TOPO_NODE_W);
      maxY = Math.max(maxY, p.y + TOPO_NODE_H);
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
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x + TOPO_NODE_W);
      maxY = Math.max(maxY, p.y + TOPO_NODE_H);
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
      pendingEdges.push({ idx, srcId: edge.source, dstId: edge.target, curveOffset, hasLabel: Boolean(edge.protocol) });
    });

    const nodeParts = [];
    for (const comp of visibleComps) {
      const pos = state.topoNodePos.get(comp.id);
      if (!pos) continue;
      const hits = malHitsByComp[comp.id] || 0;
      const isSelected = state.selectedNodeId === comp.id;
      const isPublic = comp.exposure === 'public';
      const st = ZONE_STYLE[comp.zone] || ZONE_STYLE.private_app;
      const zoneCls = comp.zone ? `zone-${escapeHtml(comp.zone)}` : '';
      const cls = [
        'topo-node',
        zoneCls,
        isPublic ? 'exposed' : '',
        hits > 0 ? 'threatened' : '',
        isSelected ? 'selected' : '',
      ]
        .filter(Boolean)
        .join(' ');
      const rawName = comp.name || comp.id;
      const label = rawName.length > 24 ? `${rawName.slice(0, 23)}…` : rawName;
      const rawSub = `${comp.type} · ${comp.ip_address || '-'}`;
      const sub = rawSub.length > 29 ? `${rawSub.slice(0, 28)}…` : rawSub;

      nodeParts.push(`<g class="${cls}" data-node-id="${escapeHtml(comp.id)}" transform="translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})">`);
      nodeParts.push(`<title>${escapeHtml(rawName)} (${escapeHtml(comp.zone)} / ${escapeHtml(comp.exposure)}) — Drag to reposition</title>`);
      nodeParts.push(`<rect class="node-box" x="0" y="0" width="${TOPO_NODE_W}" height="${TOPO_NODE_H}" rx="10" filter="url(#node-shadow)"/>`);
      // Header row: colored icon box + zone tag + PUBLIC / ATK pills
      nodeParts.push(`<rect x="12" y="10" width="22" height="22" rx="6" fill="${st.bg}" stroke="${st.color}" stroke-width="1"/>`);
      nodeParts.push(`<text x="23" y="24.5" fill="${st.color}" font-size="11" font-weight="800" text-anchor="middle">${escapeHtml(st.glyph)}</text>`);
      nodeParts.push(`<text class="node-zone-tag" x="42" y="24.5" fill="${st.color}">${escapeHtml(st.tag)}</text>`);
      if (isPublic && hits > 0) {
        nodeParts.push(`<rect class="topo-badge-public" x="${TOPO_NODE_W - 108}" y="13" width="46" height="16" rx="5"/>`);
        nodeParts.push(`<text class="topo-badge-public-text" x="${TOPO_NODE_W - 85}" y="24" text-anchor="middle">PUBLIC</text>`);
        nodeParts.push(`<rect class="topo-badge-atk" x="${TOPO_NODE_W - 56}" y="13" width="46" height="16" rx="5"/>`);
        nodeParts.push(`<text class="topo-badge-atk-text" x="${TOPO_NODE_W - 33}" y="24" text-anchor="middle">${hits} ATK</text>`);
      } else if (isPublic) {
        nodeParts.push(`<rect class="topo-badge-public" x="${TOPO_NODE_W - 58}" y="13" width="48" height="16" rx="5"/>`);
        nodeParts.push(`<text class="topo-badge-public-text" x="${TOPO_NODE_W - 34}" y="24" text-anchor="middle">PUBLIC</text>`);
      } else if (hits > 0) {
        nodeParts.push(`<rect class="topo-badge-atk" x="${TOPO_NODE_W - 58}" y="13" width="48" height="16" rx="5"/>`);
        nodeParts.push(`<text class="topo-badge-atk-text" x="${TOPO_NODE_W - 34}" y="24" text-anchor="middle">${hits} ATK</text>`);
      }
      // Body row: Title + subtitle
      nodeParts.push(`<text class="topo-title" x="12" y="51">${escapeHtml(label)}</text>`);
      nodeParts.push(`<text class="topo-sub" x="12" y="70">${escapeHtml(sub)}</text>`);
      // React Flow left & right port handles
      nodeParts.push(`<circle class="node-handle" cx="0" cy="${TOPO_NODE_H / 2}" r="4.5"/>`);
      nodeParts.push(`<circle class="node-handle" cx="${TOPO_NODE_W}" cy="${TOPO_NODE_H / 2}" r="4.5"/>`);
      nodeParts.push('</g>');
    }

    svg.innerHTML = `${defsHtml}<g id="topo-viewport"><g id="topo-edges">${edgeParts.join('')}</g><g id="topo-nodes">${nodeParts.join('')}</g></g>`;

    state.topoEdgesMeta = pendingEdges.map((p) => ({
      srcId: p.srcId,
      dstId: p.dstId,
      curveOffset: p.curveOffset || 0,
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

  function renderNodeInspector() {
    const pane = $('node-inspector');
    const arch = state.architecture;
    if (!arch || !state.selectedNodeId) {
      pane.innerHTML = '<p class="muted">Click any node on the dot-grid canvas to inspect zone, IP, FQDN, exposure, log sources, and attack hits.</p>';
      return;
    }
    const comp = (arch.components || []).find((c) => c.id === state.selectedNodeId);
    if (!comp) return;
    const inbound = (arch.edges || []).filter((e) => e.target === comp.id).map((e) => `${e.source} (${e.protocol})`);
    const outbound = (arch.edges || []).filter((e) => e.source === comp.id).map((e) => `${e.target} (${e.protocol})`);
    const malHits = getMalHitsByComponent();
    const malCount = malHits[comp.id] || 0;

    pane.innerHTML = `
      <div class="kv-row"><span class="kv-key">Component ID</span><strong class="mono">${escapeHtml(comp.id)}</strong></div>
      <div class="kv-row"><span class="kv-key">Asset Type</span><span>${escapeHtml(comp.type)}</span></div>
      <div class="kv-row"><span class="kv-key">Network Zone</span><span>${escapeHtml(comp.zone)}</span></div>
      <div class="kv-row"><span class="kv-key">IP Address</span><span class="mono">${escapeHtml(comp.ip_address || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">FQDN</span><span class="mono">${escapeHtml(comp.fqdn || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">Vendor</span><span>${escapeHtml(comp.vendor || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">Exposure</span><span>${comp.exposure === 'public' ? 'Public (Internet)' : escapeHtml(comp.exposure)}</span></div>
      <div class="kv-row"><span class="kv-key">Malicious Hits</span><strong class="mono">${malCount}</strong></div>
      <div><span class="kv-key">Log Sources</span><div class="muted mono">${escapeHtml((comp.log_sources || []).join(', ') || '-')}</div></div>
      <div><span class="kv-key">Inbound</span><div class="muted">${escapeHtml(inbound.join(', ') || 'None')}</div></div>
      <div><span class="kv-key">Outbound</span><div class="muted">${escapeHtml(outbound.join(', ') || 'None')}</div></div>
    `;
  }

  function renderCohortAndSourceBars() {
    const cohortsEl = $('actor-cohorts');
    const cohorts = state.cohorts || [];
    if (cohorts.length === 0) {
      cohortsEl.innerHTML = '<p class="muted">No actor cohort predictions yet.</p>';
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
              <div class="bar-track"><div class="bar-fill nature-${escapeHtml(c.nature)}" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join('');
    }

    const lsEl = $('logsource-bars');
    const bySource = (state.summary && state.summary.events_by_log_source) || {};
    const entries = Object.entries(bySource).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) {
      lsEl.innerHTML = '<p class="muted">Run a simulation to inspect telemetry breakdown.</p>';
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
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join('');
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
    sel.innerHTML = '<option value="all">All Log Sources</option>' +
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
    $('event-count-badge').textContent = `${indices.length} matching${indices.length > 250 ? ' (top 250)' : ''}`;

    const tbody = $('events-tbody');
    if (slice.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted">No events match the active filters.</td></tr>';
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
      container.innerHTML = '<p class="muted">No malicious MITRE ATT&amp;CK techniques observed in this run (try raising Threat Ratio in Topology &amp; Scope).</p>';
      return;
    }

    container.innerHTML = activeTactics
      .map(([tactic, techs]) => {
        const cells = Array.from(techs.entries())
          .sort((a, b) => b[1].count - a[1].count)
          .map(([techId, meta]) => {
            const heatCls = meta.count >= 7 ? 'heat-high' : meta.count >= 3 ? 'heat-med' : 'heat-low';
            const detTag =
              meta.detected === true
                ? '<span class="pill pill-ben">DET</span>'
                : meta.detected === false
                  ? '<span class="pill pill-mal">MISS</span>'
                  : '';
            return `
              <div class="tech-cell ${heatCls}">
                <strong class="mono">${escapeHtml(techId)}</strong>
                <span>${detTag} <span class="mono">${meta.count}</span></span>
              </div>
            `;
          })
          .join('');
        return `<div class="tactic-col"><div class="tactic-title">${escapeHtml(tactic)}</div>${cells}</div>`;
      })
      .join('');
  }

  function renderBenchmarkReport() {
    const bm = state.benchmark;
    if (!bm) return;
    $('bm-precision').textContent = bm.precision.toFixed(4);
    $('bm-recall').textContent = bm.recall.toFixed(4);
    $('bm-f1').textContent = bm.f1_score.toFixed(4);
    $('bm-mttd').textContent = bm.mttd_seconds !== null && bm.mttd_seconds !== undefined ? `${bm.mttd_seconds}s` : '—';
    $('bm-campaigns').textContent = `${bm.detected_campaigns}/${bm.total_campaigns}`;
    $('bm-kc').textContent = `${Math.round(bm.mean_kill_chain_coverage * 100)}%`;

    const rulesBody = $('benchmark-rules-tbody');
    if (!bm.per_rule || bm.per_rule.length === 0) {
      rulesBody.innerHTML = '<tr><td colspan="7" class="muted">No rule metrics available.</td></tr>';
    } else {
      rulesBody.innerHTML = bm.per_rule
        .map(
          (r) => `
          <tr>
            <td class="mono">${escapeHtml(r.rule_id)}</td>
            <td>${escapeHtml(r.level)}</td>
            <td class="mono">${r.true_positives}</td>
            <td class="mono">${r.false_positives}</td>
            <td class="mono">${r.precision.toFixed(4)}</td>
            <td class="mono">${r.recall.toFixed(4)}</td>
            <td class="mono">${r.f1_score.toFixed(4)}</td>
          </tr>`
        )
        .join('');
    }

    const campBody = $('benchmark-campaigns-tbody');
    if (!bm.kill_chains || bm.kill_chains.length === 0) {
      campBody.innerHTML = '<tr><td colspan="5" class="muted">No attack campaigns in simulated window.</td></tr>';
    } else {
      campBody.innerHTML = bm.kill_chains
        .map(
          (kc) => `
          <tr>
            <td class="mono">${escapeHtml(kc.scenario_id)}</td>
            <td class="mono">${escapeHtml(kc.actor_id)}</td>
            <td class="mono">${kc.detected_steps}/${kc.total_steps}</td>
            <td class="mono">${kc.ttd_seconds !== null && kc.ttd_seconds !== undefined ? kc.ttd_seconds : '—'}</td>
            <td>${kc.detected ? '<span class="pill pill-ben">DETECTED</span>' : '<span class="pill pill-mal">MISSED</span>'}</td>
          </tr>`
        )
        .join('');
    }
  }

  function renderAllViews() {
    updateKPIs();
    renderSeverityStrip();
    renderActivityFeed();
    renderCohortAndSourceBars();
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
      $('theme-label').textContent = 'Theme: Dark';
    } else {
      delete document.documentElement.dataset.theme;
      $('theme-label').textContent = 'Theme: Light';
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
      { kind: 'Action', label: 'Run Simulation', run: () => runSimulation() },
      { kind: 'Action', label: 'Predict Actors Only', run: () => runPredictOnly() },
      { kind: 'Action', label: 'Run Sigma Benchmark', run: () => runBenchmark() },
      { kind: 'Action', label: 'Toggle Theme (Light / Dark)', run: () => toggleTheme() },
      { kind: 'View', label: 'Go to Operations / Dashboard', run: () => switchView('dashboard') },
      { kind: 'View', label: 'Go to Operations / Asset Graph', run: () => switchView('graph') },
      { kind: 'View', label: 'Go to Operations / Events & Traffic', run: () => switchView('events') },
      { kind: 'View', label: 'Go to Operations / MITRE Matrix', run: () => switchView('mitre') },
      { kind: 'View', label: 'Go to Operations / Sigma Benchmark', run: () => switchView('benchmark') },
      { kind: 'View', label: 'Go to Workspace / Topology & Scope', run: () => switchView('scope') },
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
      : '<div class="muted" style="padding:10px">No matching commands or assets.</div>';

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
      $('event-detail-pre').textContent = 'Select an event row to inspect the serialized payload.';
      resetBenchmarkUI();
      renderAllViews();
    } catch (err) {
      if (!isAbortError(err)) showError(`Prediction failed: ${err.message}`);
    } finally {
      if (state.runSeq === run.seq) setBusy(false);
    }
  }

  async function runSimulation() {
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
      const exportFormat = $('export-format').value;
      const stripLabels = $('strip-labels').checked;
      const useLlm = $('use-llm').checked;
      const scale = buildScalePayload();
      const maxReturned = clampInt($('max-events').value || '500', 50, 20000, 500);
      const runConfig = { content, format, scale, exportFormat, stripLabels, useLlm };

      const resp = await apiJson('/api/v1/simulate', {
        method: 'POST',
        signal: run.signal,
        body: JSON.stringify({
          content,
          format,
          scale,
          export_format: exportFormat,
          strip_labels: stripLabels,
          max_events_returned: maxReturned,
          include_architecture: true,
          use_llm: useLlm,
        }),
      });
      if (state.runSeq !== run.seq) return;
      state.lastRunConfig = runConfig;
      state.architecture = resp.architecture || null;
      state.cohorts = resp.cohorts || [];
      state.summary = resp.summary || null;
      state.exportFormat = resp.export_format || exportFormat;
      state.events = normalizeEventsPayload(resp);
      state.selectedNodeId = null;
      state.selectedZoneFilter = 'all';
      state.topoNodePos.clear();
      state.topoNeedsFit = true;
      state.selectedBucketIdx = null;
      state.selectedEventIdx = null;
      resetBenchmarkUI();
      $('btn-clear-bucket').classList.add('hidden');
      $('event-detail-pre').textContent = 'Select an event row to inspect the serialized payload.';

      renderAllViews();
    } catch (err) {
      if (!isAbortError(err)) showError(`Simulation failed: ${err.message}`);
    } finally {
      if (state.runSeq === run.seq) setBusy(false);
    }
  }

  async function runBenchmark() {
    clearError();
    const content = $('arch-input').value.trim();
    const sigmaYaml = $('sigma-yaml-input').value.trim();
    if (!content || !sigmaYaml) {
      showError('Provide both architecture input and Sigma rules YAML to run benchmark.');
      return;
    }
    const run = startRun();
    setBusy(true);
    try {
      const report = await apiJson('/api/v1/benchmark', {
        method: 'POST',
        signal: run.signal,
        body: JSON.stringify({
          content,
          format: $('input-format').value,
          scale: buildScalePayload(),
          sigma_rules_yaml: sigmaYaml,
          use_llm: $('use-llm').checked,
        }),
      });
      if (state.runSeq !== run.seq) return;
      state.benchmark = report;
      updateKPIs();
      renderBenchmarkReport();
      renderMitreHeatmap();
      switchView('benchmark');
    } catch (err) {
      if (!isAbortError(err)) showError(`Benchmark failed: ${err.message}`);
    } finally {
      if (state.runSeq === run.seq) setBusy(false);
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

  function wireEvents() {
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
    });

    $('btn-view-all-events').addEventListener('click', () => switchView('events'));
    $('btn-theme-toggle').addEventListener('click', toggleTheme);
    $('btn-dismiss-error').addEventListener('click', clearError);
    $('btn-predict').addEventListener('click', runPredictOnly);
    $('btn-simulate').addEventListener('click', runSimulation);
    $('btn-benchmark').addEventListener('click', runBenchmark);
    $('btn-run-bench-tab').addEventListener('click', runBenchmark);
    $('btn-download').addEventListener('click', downloadStream);

    $('btn-cmd-palette').addEventListener('click', openCommandPalette);
    $('cmd-palette-modal').addEventListener('click', (e) => {
      if (e.target === $('cmd-palette-modal')) closeCommandPalette();
    });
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
      } else if (e.key === 'Escape' && !$('cmd-palette-modal').classList.contains('hidden')) {
        closeCommandPalette();
      }
    });

    $('threat-ratio').addEventListener('input', (e) => {
      $('threat-ratio-val').textContent = `${e.target.value}%`;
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

    $('btn-clear-scenarios').addEventListener('click', () => {
      state.selectedScenarios.clear();
      document.querySelectorAll('.scenario-chip').forEach((c) => c.classList.remove('active'));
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
      if (e.target && e.target.closest && e.target.closest('.topo-controls, .topo-minimap-wrap, .topo-legend')) {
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

  async function init() {
    try {
      const savedTheme = localStorage.getItem('archsim.theme');
      if (savedTheme === 'dark' || savedTheme === 'light') {
        applyTheme(savedTheme, false);
      }
    } catch (_) {
      // ignore storage errors
    }
    wireEvents();
    try {
      const [health, catalog, examplesResp] = await Promise.all([
        apiJson('/health'),
        apiJson('/api/v1/catalog'),
        apiJson('/api/v1/examples'),
      ]);

      const pill = $('health-pill');
      pill.classList.remove('status-checking');
      pill.classList.add('status-ok');
      $('health-text').textContent = health.llm_enabled
        ? `API v${health.version} · ${health.llm_model}`
        : `API v${health.version} · Rule Mode`;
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
            btn.classList.remove('active');
          } else {
            state.selectedScenarios.add(id);
            btn.classList.add('active');
          }
        });
      });

      state.examples = examplesResp.examples || [];
      $('example-select').innerHTML = state.examples
        .map((ex) => `<option value="${escapeHtml(ex.id)}">${escapeHtml(ex.label)}</option>`)
        .join('');
      if (state.examples.length > 0) {
        $('input-format').value = state.examples[0].format;
        $('arch-input').value = state.examples[0].content;
      }
      if (examplesResp.sigma_rules_yaml) {
        $('sigma-yaml-input').value = examplesResp.sigma_rules_yaml;
      }

      await runSimulation();
    } catch (err) {
      $('health-pill').classList.remove('status-checking');
      $('health-pill').classList.add('status-err');
      $('health-text').textContent = 'API Offline';
      showError(`Dashboard initialization failed: ${err.message}`);
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
