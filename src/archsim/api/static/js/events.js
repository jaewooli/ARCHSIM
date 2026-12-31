(function (global) {
  'use strict';

  global.createArchSimEvents = function createArchSimEvents(ctx) {
    const { state, $, t, escapeHtml } = ctx;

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
      const nginxMatch = raw.match(
        /^(\S+)\s+\S+\s+(\S+)\s+\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{4})\]\s+"([A-Z]+)\s+([^"\s]+)[^"]*"\s+(\d{3})/
      );
      if (nginxMatch) {
        const [, srcIp, usr, dd, mon, yyyy, hms, tz, method, uri, statusStr] = nginxMatch;
        const parsedMs = Date.parse(`${dd} ${mon} ${yyyy} ${hms} GMT${tz}`);
        const statusNum = Number(statusStr);
        const sev = statusNum >= 500 ? 'high' : statusNum === 403 || statusNum === 401 ? 'medium' : 'info';
        return {
          tsStr: Number.isFinite(parsedMs) ? new Date(parsedMs).toISOString() : '',
          tsMs: parsedMs,
          source: 'nginx',
          severity: sev,
          actor: usr && usr !== '-' ? usr : srcIp,
          action: `${method} ${uri} (${statusStr})`,
          target: 'web',
          gtKnown: false,
          isMalicious: statusNum === 403,
          mitre: '',
          tactic: '',
          searchText: raw.toLowerCase(),
          rawDisplay: raw,
        };
      }
      if (raw.includes(',TRAFFIC,') || raw.includes(',THREAT,')) {
        const csvStart = raw.indexOf('1,');
        const hostMatch = raw.match(/^<\d+>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+/);
        const cols = csvStart >= 0 ? raw.slice(csvStart).split(',') : [];
        const panTs = cols[1] || '';
        const isoTs = panTs ? `${panTs.replace(/\//g, '-').replace(' ', 'T')}Z` : '';
        const tsMs = isoTs ? Date.parse(isoTs) : NaN;
        const logType = cols[3] || 'TRAFFIC';
        const srcIp = cols[7] || '-';
        const dstIp = cols[8] || '-';
        const ruleName = cols[11] || 'POLICY';
        const usr = cols[12] || '';
        const fwAction = cols[30] || cols[4] || 'allow';
        const sev = logType === 'THREAT' ? 'high' : fwAction === 'deny' || fwAction === 'drop' ? 'medium' : 'info';
        return {
          tsStr: isoTs,
          tsMs,
          source: `paloalto_${logType.toLowerCase()}`,
          severity: sev,
          actor: usr || srcIp,
          action: `${fwAction} (${ruleName})`,
          target: hostMatch ? `${hostMatch[1]} → ${dstIp}` : dstIp,
          gtKnown: false,
          isMalicious: logType === 'THREAT' || fwAction === 'deny',
          mitre: '',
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
    } else if (obj.agent && obj.decoder && obj.rule) {
      tsStr = obj.timestamp || '';
      source = obj.decoder?.name || obj.data?.log_source || 'wazuh';
      const lvl = Number(obj.rule?.level || 0);
      severity = lvl >= 12 ? 'critical' : lvl >= 10 ? 'high' : lvl >= 7 ? 'medium' : lvl >= 4 ? 'low' : 'info';
      actor = obj.data?.srcuser || obj.data?.dstuser || obj.data?.srcip || '-';
      action = obj.rule?.description || obj.data?.action || '-';
      target = obj.agent?.name || obj.data?.dst_component || '-';
      const gt = obj.archsim_ground_truth || {};
      const ruleMitre = Array.isArray(obj.rule?.mitre?.id) ? (obj.rule.mitre.id[0] || '') : '';
      const ruleTactic = Array.isArray(obj.rule?.mitre?.tactic) ? (obj.rule.mitre.tactic[0] || '') : '';
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious || (gtKnown && ruleMitre));
      mitre = gt.mitre_technique || ruleMitre || '';
      tactic = gt.mitre_tactic || ruleTactic || '';
    } else if (obj.win && obj.win.system) {
      const sys = obj.win.system || {};
      const ed = obj.win.eventdata || {};
      tsStr = sys.systemTime || '';
      source = sys.channel === 'Microsoft-Windows-Sysmon/Operational' ? `sysmon_${sys.eventID || ''}` : `winevent_${sys.eventID || ''}`;
      severity = String(sys.severityValue || 'info').toLowerCase();
      actor = ed.TargetUserName || ed.SubjectUserName || ed.User || ed.SourceIp || '-';
      action = ed.CommandLine || ed.QueryName || ed.TargetFilename || sys.message || `EventID ${sys.eventID || ''}`;
      target = sys.computer || ed.TargetComponent || '-';
      const gt = obj.archsim_ground_truth || {};
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.event_type && (obj.dest_ip || obj.alert) && obj.in_iface) {
      tsStr = obj.timestamp || '';
      source = `suricata_${obj.event_type}`;
      const asev = Number(obj.alert?.severity || 0);
      severity = obj.event_type === 'alert' ? (asev <= 1 ? 'high' : 'medium') : 'info';
      actor = obj.src_ip || '-';
      action = obj.alert?.signature || obj.http?.url || obj.dns?.rrname || obj.event_type;
      target = obj.dest_ip || obj.host || '-';
      const gt = obj.archsim_ground_truth || {};
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious || obj.event_type === 'alert');
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
    } else if (obj.bro_engine && obj['id.orig_h']) {
      tsStr = typeof obj.ts === 'number' ? new Date(obj.ts * 1000).toISOString() : '';
      source = `zeek_${String(obj.bro_engine).toLowerCase()}`;
      severity = 'info';
      actor = obj['id.orig_h'] || '-';
      action = obj.query || obj.server_name || obj.client || obj.conn_state || obj.bro_engine;
      target = obj['id.resp_h'] || '-';
      const gt = obj.archsim_ground_truth || {};
      gtKnown = !labelsStripped || Boolean(obj.archsim_ground_truth);
      isMalicious = Boolean(gt.is_malicious);
      mitre = gt.mitre_technique || '';
      tactic = gt.mitre_tactic || '';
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
        if (fmt === 'ndjson' || fmt === 'native' || fmt === 'ocsf' || fmt === 'wazuh' || fmt === 'windows_event' || fmt === 'suricata' || fmt === 'zeek') {
          try {
            return extractEventMeta(JSON.parse(line), fmt, stripped);
          } catch (_) {
          }
        }
        return extractEventMeta({ __rawLine: line }, fmt, stripped);
      });
    }
    return [];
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

  function selectEventByIndex(idx) {
    const ev = state.events[idx];
    if (!ev) return;
    state.selectedEventIdx = idx;
    const pre = $('event-detail-pre');
    if (pre) pre.textContent = ev.rawDisplay || '';
    const sum = $('event-detail-summary');
    if (sum) {
      const chips = [
        ev.tsStr ? `<span class="pill mono">${escapeHtml(ev.tsStr.replace('T', ' ').slice(0, 19))} UTC</span>` : '',
        `<span class="pill mono">${escapeHtml(ev.source)}</span>`,
        `<span class="pill pill-sev-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span>`,
        ev.actor && ev.actor !== '-' ? `<span class="pill mono">${escapeHtml(ev.actor)}</span>` : '',
        ev.target && ev.target !== '-' ? `<span class="pill mono">&rarr; ${escapeHtml(ev.target)}</span>` : '',
        ev.mitre ? `<span class="pill pill-mal mono">${escapeHtml(ev.mitre)}</span>` : '',
      ].filter(Boolean);
      sum.innerHTML = chips.join('');
      sum.classList.toggle('hidden', chips.length === 0);
    }
    const tbody = $('events-tbody');
    if (tbody) {
      tbody.querySelectorAll('tr').forEach((r) => {
        const isSel = parseInt(r.getAttribute('data-ev-idx'), 10) === idx;
        r.classList.toggle('selected', isSel);
        if (isSel && typeof r.scrollIntoView === 'function') {
          r.scrollIntoView({ block: 'nearest' });
        }
      });
    }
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
      if (nature === 'malicious' && !ev.isMalicious) return;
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
        selectEventByIndex(parseInt(row.getAttribute('data-ev-idx'), 10));
      });
    });
  }

    return {
      extractEventMeta,
      updateEventsStatusNote,
      normalizeEventsPayload,
      renderTimeline,
      populateSourceFilter,
      renderEventTable,
      selectEventByIndex,
    };
  };
})(window);
