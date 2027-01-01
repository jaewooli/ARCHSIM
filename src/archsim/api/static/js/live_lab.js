(function (global) {
  'use strict';

  global.createArchSimLiveLab = function createArchSimLiveLab(ctx) {
    const { state, $, t, escapeHtml, apiJson, buildScalePayload, switchView, onArchitectureLoaded, onLiveStatusUpdate } = ctx;

    const LIVE_PREFS_KEY = 'archsim_live_prefs_v1';
    let pollTimer = null;
    let lastStatus = null;
    let lastRulesPack = null;
    let activeRulesTab = 'wazuh';
    let editedWazuhXml = '';
    let fetchedLivePlan = false;
    let lastMissionTrackerSig = '';
    let lastAarHistorySig = '';
    let lastAarReport = null;
    let lastWazuhVerifyReport = null;

    function saveLivePrefs() {
      try {
        const prefs = {
          sink_type: $('live-sink-type').value,
          speed: $('live-speed').value,
          max_duration: $('live-max-duration').value,
          epm_per_agent: $('live-epm-per-agent').value,
          rules_coexist: $('live-rules-coexist').checked,
          strip_labels: $('live-strip-labels').checked,
          wa_host: $('live-wa-host').value,
          wa_port: $('live-wa-port').value,
          wa_auth_port: $('live-wa-auth-port').value,
          wa_max_agents: $('live-wa-max-agents').value,
          wa_scope: $('live-wa-scope').value,
          wa_groups: $('live-wa-groups').value,
          wa_modules: $('live-wa-modules').checked,
          wa_native_formats: $('live-wa-native-formats').checked,
          wa_ids_sensor: $('live-wa-ids-sensor').checked,
          wa_reset_start: $('live-wa-reset-start').checked,
          wa_api_port: $('live-wa-api-port').value,
          wa_api_user: $('live-wa-api-user').value,
          wa_idx_port: $('live-wa-idx-port').value,
          wa_idx_user: $('live-wa-idx-user').value,
          syslog_host: $('live-host').value,
          syslog_port: $('live-port').value,
          wire_format: $('live-wire-format').value,
          http_url: $('live-url').value,
          http_index: $('live-index').value,
          export_format: $('live-export-format').value,
          inject_timescale: $('live-inject-timescale').value,
          drill_count: $('live-drill-count').value,
          drill_interval: $('live-drill-interval').value,
          drill_blind: $('live-drill-blind').checked,
        };
        localStorage.setItem(LIVE_PREFS_KEY, JSON.stringify(prefs));
      } catch (_) {
      }
    }

    function restoreLivePrefs() {
      try {
        const raw = localStorage.getItem(LIVE_PREFS_KEY);
        if (!raw) return;
        const p = JSON.parse(raw);
        if (!p || typeof p !== 'object') return;
        const setVal = (id, val) => {
          const el = $(id);
          if (el && val !== undefined && val !== null) el.value = String(val);
        };
        const setChk = (id, val) => {
          const el = $(id);
          if (el && typeof val === 'boolean') el.checked = val;
        };
        setVal('live-sink-type', p.sink_type);
        setVal('live-speed', p.speed);
        setVal('live-max-duration', p.max_duration);
        setVal('live-epm-per-agent', p.epm_per_agent);
        setChk('live-rules-coexist', p.rules_coexist);
        setChk('live-strip-labels', p.strip_labels);
        setVal('live-wa-host', p.wa_host);
        setVal('live-wa-port', p.wa_port);
        setVal('live-wa-auth-port', p.wa_auth_port);
        setVal('live-wa-max-agents', p.wa_max_agents);
        setVal('live-wa-scope', p.wa_scope);
        setVal('live-wa-groups', p.wa_groups);
        setChk('live-wa-modules', p.wa_modules);
        setChk('live-wa-native-formats', p.wa_native_formats);
        setChk('live-wa-ids-sensor', p.wa_ids_sensor);
        setChk('live-wa-reset-start', p.wa_reset_start);
        setVal('live-wa-api-port', p.wa_api_port);
        setVal('live-wa-api-user', p.wa_api_user);
        setVal('live-wa-idx-port', p.wa_idx_port);
        setVal('live-wa-idx-user', p.wa_idx_user);
        setVal('live-host', p.syslog_host);
        setVal('live-port', p.syslog_port);
        setVal('live-wire-format', p.wire_format);
        setVal('live-url', p.http_url);
        setVal('live-index', p.http_index);
        setVal('live-export-format', p.export_format);
        setVal('live-inject-timescale', p.inject_timescale);
        setVal('live-drill-count', p.drill_count);
        setVal('live-drill-interval', p.drill_interval);
        setChk('live-drill-blind', p.drill_blind);
      } catch (_) {
      }
    }

    function syncSinkFields() {
      const sinkSel = $('live-sink-type');
      const sink = sinkSel ? sinkSel.value : 'preview-only';
      const isSyslog = sink === 'syslog-udp' || sink === 'syslog-tcp';
      const isHttp = sink === 'splunk-hec' || sink === 'opensearch';
      const isWazuhAgent = sink === 'wazuh-agent';
      const waRow = $('live-wazuh-agent-fields');
      const syslogRow = $('live-syslog-fields');
      const httpRow = $('live-http-fields');
      if (waRow) waRow.classList.toggle('hidden', !isWazuhAgent);
      if (syslogRow) syslogRow.classList.toggle('hidden', !isSyslog);
      if (httpRow) httpRow.classList.toggle('hidden', !isHttp);
      const urlEl = $('live-url');
      if (urlEl) {
        urlEl.placeholder = sink === 'splunk-hec'
          ? ['https:', '//splunk.local:8088/services/collector/event'].join('')
          : ['https:', '//opensearch.local:9200'].join('');
      }
    }

    function getCustomScenarioYamlList() {
      const list = [];
      const seen = new Set();
      if (state.customScenarioYaml && state.customScenarioYaml.trim()) {
        const y = state.customScenarioYaml.trim();
        seen.add(y);
        list.push(y);
      }
      if (Array.isArray(state.queuedCustomScenarios)) {
        state.queuedCustomScenarios.forEach((it) => {
          if (it && typeof it.yaml === 'string' && it.yaml.trim()) {
            const y = it.yaml.trim();
            if (!seen.has(y)) {
              seen.add(y);
              list.push(y);
            }
          }
        });
      }
      return list;
    }

    function syncScenarioOptions() {
      const sel = $('live-inject-scenario');
      if (!sel) return;
      const prev = sel.value;
      const opts = [];
      const seenIds = new Set();
      const addCustomOpt = (id) => {
        if (!id || seenIds.has(id)) return;
        seenIds.add(id);
        opts.push(`<option value="${escapeHtml(id)}">[Custom] ${escapeHtml(id)}</option>`);
      };
      if (state.customScenarioId) addCustomOpt(state.customScenarioId);
      if (Array.isArray(state.queuedCustomScenarios)) {
        state.queuedCustomScenarios.forEach((it) => {
          if (it && it.id) addCustomOpt(it.id);
        });
      }
      const catalogSc = (state.catalog && state.catalog.attack_scenarios) || {};
      Object.entries(catalogSc).forEach(([id, sc]) => {
        const label = sc && sc.name ? `${id} — ${sc.name}` : id;
        opts.push(`<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`);
      });
      if (opts.length === 0) {
        opts.push('<option value="web_exploit_and_bruteforce">web_exploit_and_bruteforce</option>');
      }
      sel.innerHTML = opts.join('');
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      }
    }

    function showLiveMsg(ok, text) {
      const el = $('live-status-msg');
      if (!el) return;
      if (!text) {
        el.classList.add('hidden');
        el.textContent = '';
        return;
      }
      el.textContent = text;
      el.classList.remove('hidden', 'ok', 'err');
      el.classList.add(ok ? 'ok' : 'err');
    }

    let lastHostsSig = '';
    let lastSnippetSig = '';
    let lastInjSig = '';
    let lastArSig = '';
    let lastFeedSig = '';

    function renderLiveHostChips(st) {
      const hostWrap = $('live-hosts-chips');
      if (!hostWrap) return;
      const searchEl = $('live-hosts-search');
      const q = searchEl ? searchEl.value.trim().toLowerCase() : '';
      const running = Boolean(st && st.running);
      const va = st && st.virtual_agents;
      const sig = JSON.stringify([
        state.lang,
        q,
        running,
        va ? {
          enrolled: va.enrolled_count,
          active: va.active_count,
          agentless_count: va.agentless_count,
          syscollector: va.syscollector_synced_agents,
          sca: va.sca_synced_agents,
          fim: va.fim_events_sent,
          win: va.native_eventchannel_sent,
          audit: va.linux_audit_sent,
          ids: va.ids_events_sent,
          agents: va.agents,
          agentless: va.agentless_sources,
        } : null,
        st && st.virtual_hosts,
      ]);
      if (sig === lastHostsSig) return;
      lastHostsSig = sig;
      const matchItem = (str) => !q || String(str || '').toLowerCase().includes(q);
      const siemServers = (va && Array.isArray(va.siem_managers) && va.siem_managers.length > 0)
        ? va.siem_managers
        : ((st && Array.isArray(st.siem_servers)) ? st.siem_servers : []);
      const sections = [];

      if (va && Array.isArray(va.agents) && va.agents.length > 0) {
        let sumTxt = `SIEM #000: ${siemServers.length} · Active Agents: ${va.active_count || va.enrolled_count}/${va.enrolled_count} · Agentless: ${va.agentless_count || 0}`;
        if (va.agent_modules_enabled) {
          sumTxt += ` · Syscollector: ${va.syscollector_synced_agents || 0} · SCA: ${va.sca_synced_agents || 0} · FIM: ${va.fim_events_sent || 0}`;
        }
        if (va.native_formats_enabled) {
          sumTxt += ` · WinEC: ${va.native_eventchannel_sent || 0} · Audit: ${va.linux_audit_sent || 0}`;
        }
        if (va.ids_sensor_enabled) {
          sumTxt += ` · IDS: ${va.ids_events_sent || 0}`;
        }
        sections.push(
          `<div class="muted mono" style="width:100%;font-size:11px;margin-bottom:6px;">${escapeHtml(sumTxt)}</div>`
        );
      }

      if (siemServers.length > 0) {
        const filteredSiem = siemServers.filter((s) => matchItem(`${s.instance_id} ${s.ip} ${s.fqdn} siem 000`));
        if (filteredSiem.length > 0) {
          const siemChips = filteredSiem
            .map(
              (s) =>
                `<span class="pill mono" style="border-color:rgba(13,148,136,0.65);background:rgba(13,148,136,0.12);font-weight:700;" ` +
                `title="Wazuh / SIEM Manager (Server #000) · ${escapeHtml(s.fqdn || s.instance_id)}">` +
                `#000 ${escapeHtml(s.instance_id)} (${escapeHtml(s.ip)})</span>`
            )
            .join('');
          sections.push(
            `<div style="width:100%;margin-bottom:6px;">` +
            `<div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">${escapeHtml(t('live.group_siem'))}</div>` +
            `<div style="display:flex;flex-wrap:wrap;gap:5px;">${siemChips}</div></div>`
          );
        }
      }

      if (va && Array.isArray(va.agents) && va.agents.length > 0) {
        const totalEnrolled = va.enrolled_count || va.agents.length;
        const matchingAgents = va.agents.filter((a) =>
          matchItem(`${a.id} ${a.name} ${a.ip} ${a.os} ${a.department || ''} ${a.subnet || ''} ${a.role || ''} server`)
        );
        const visibleAgents = matchingAgents.slice(0, q ? 100 : 40);
        const extraAgents = q
          ? Math.max(0, matchingAgents.length - visibleAgents.length)
          : Math.max(0, totalEnrolled - visibleAgents.length);
        const agentChips = visibleAgents
          .map((a) => {
            const isCol = a.role === 'collector';
            const bdr = isCol ? 'rgba(217,119,6,0.6)' : 'rgba(22,163,74,0.45)';
            const tag = isCol ? ' [COLLECTOR]' : (a.department ? ` [${a.department}]` : ' [Server]');
            const snTip = a.subnet ? ` · ${a.subnet}` : '';
            return (
              `<button type="button" class="pill mono" data-prefill-host="${escapeHtml(a.name)}" ` +
              `style="border-color:${bdr};cursor:pointer;background:transparent;" ` +
              `title="Click to select for isolate_host · #${escapeHtml(a.id)} · ${escapeHtml(a.os)} · ${escapeHtml(a.ip)}${escapeHtml(snTip)} · ${escapeHtml(a.department || a.role || 'server')}">` +
              `#${escapeHtml(a.id)} ${escapeHtml(a.name)} (${escapeHtml(a.ip)})${escapeHtml(tag)}</button>`
            );
          })
          .join('') + (extraAgents > 0 ? `<span class="pill mono muted">+${extraAgents} more agents</span>` : '');
        sections.push(
          `<div style="width:100%;margin-bottom:6px;">` +
          `<div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">${escapeHtml(t('live.group_agents'))} (${q ? `${matchingAgents.length}/${totalEnrolled}` : `${va.active_count || totalEnrolled}/${totalEnrolled}`})</div>` +
          `<div style="display:flex;flex-wrap:wrap;gap:5px;">${agentChips || `<span class="muted" style="font-size:11px;">-</span>`}</div></div>`
        );

        const agentless = Array.isArray(va.agentless_sources) ? va.agentless_sources : [];
        if (agentless.length > 0) {
          const alTotal = va.agentless_count || agentless.length;
          const matchingAl = agentless.filter((h) => matchItem(`${h.instance_id} ${h.type} ${h.ip || ''} ${h.fqdn || ''}`));
          const visAl = matchingAl.slice(0, q ? 80 : 30);
          const extraAl = q
            ? Math.max(0, matchingAl.length - visAl.length)
            : Math.max(0, alTotal - visAl.length);
          const colId = (va.collector_agent && va.collector_agent.id) ? `#${va.collector_agent.id} ` : '';
          if (matchingAl.length > 0 || !q) {
            const alChips = visAl
              .map(
                (h) =>
                  `<span class="pill mono" style="border-color:rgba(217,119,6,0.35);opacity:0.9;" title="Agentless via ${escapeHtml(colId)}archsim-log-collector · ${escapeHtml(h.type)}">` +
                  `${escapeHtml(h.instance_id)} (${escapeHtml(h.type)})</span>`
              )
              .join('') + (extraAl > 0 ? `<span class="pill mono muted">+${extraAl} more</span>` : '');
            sections.push(
              `<div style="width:100%;">` +
              `<div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">${escapeHtml(t('live.group_agentless'))} (${q ? `${matchingAl.length}/${alTotal}` : alTotal})</div>` +
              `<div style="display:flex;flex-wrap:wrap;gap:5px;">${alChips}</div></div>`
            );
          }
        }
      } else {
        const hosts = (st && st.virtual_hosts) || [];
        const osPreview = hosts.filter((h) => h.collection_role === 'wazuh_agent' && matchItem(`${h.instance_id} ${h.ip} ${h.type} ${h.department || ''}`));
        const alPreview = hosts.filter((h) => h.collection_role === 'agentless_collector' && matchItem(`${h.instance_id} ${h.ip} ${h.type}`));
        if (osPreview.length > 0) {
          const osCount = (st && st.os_host_count) || osPreview.length;
          const extraOs = Math.max(0, osCount - Math.min(40, osPreview.length));
          sections.push(
            `<div style="width:100%;margin-bottom:6px;">` +
            `<div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">${escapeHtml(t('live.group_agents'))} (${osCount})</div>` +
            `<div style="display:flex;flex-wrap:wrap;gap:5px;">` +
            osPreview.slice(0, 40).map((h) => `<span class="pill mono" title="${escapeHtml(h.type)} · ${escapeHtml(h.fqdn)}">${escapeHtml(h.instance_id)} (${escapeHtml(h.ip)})</span>`).join('') +
            (!q && extraOs > 0 ? `<span class="pill mono muted">+${extraOs} more</span>` : '') +
            `</div></div>`
          );
        }
        if (alPreview.length > 0) {
          const alCount = (st && st.agentless_source_count) || alPreview.length;
          const extraAl = Math.max(0, alCount - Math.min(24, alPreview.length));
          sections.push(
            `<div style="width:100%;">` +
            `<div class="muted" style="font-size:11px;font-weight:700;margin-bottom:4px;">${escapeHtml(t('live.group_agentless'))} (${alCount})</div>` +
            `<div style="display:flex;flex-wrap:wrap;gap:5px;">` +
            alPreview.slice(0, 24).map((h) => `<span class="pill mono" style="border-color:rgba(217,119,6,0.35);" title="${escapeHtml(h.type)} · ${escapeHtml(h.fqdn)}">${escapeHtml(h.instance_id)} (${escapeHtml(h.type)})</span>`).join('') +
            (!q && extraAl > 0 ? `<span class="pill mono muted">+${extraAl} more</span>` : '') +
            `</div></div>`
          );
        }
      }

      hostWrap.innerHTML = sections.length > 0
        ? sections.join('')
        : `<span class="muted">${escapeHtml(q ? t('insp.instances_empty') : t('live.no_hosts'))}</span>`;
      hostWrap.querySelectorAll('button[data-prefill-host]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const hostName = btn.getAttribute('data-prefill-host') || '';
          const typeEl = $('live-ar-type');
          const targetEl = $('live-ar-target');
          if (typeEl) typeEl.value = 'isolate_host';
          if (targetEl) {
            targetEl.value = hostName;
            targetEl.focus();
          }
          showLiveMsg(true, `Selected ${hostName} for isolate_host.`);
        });
      });
    }

    function renderLiveStatus(st) {
      lastStatus = st;
      const running = Boolean(st && st.running);
      const badge = $('nav-badge-live');
      if (badge) {
        badge.textContent = running ? 'LIVE' : 'OFF';
        badge.style.background = running ? 'rgba(22, 163, 74, 0.2)' : '';
        badge.style.color = running ? '#16a34a' : '';
      }
      const stateKpi = $('live-kpi-state');
      if (stateKpi) {
        if (running && st.remaining_seconds !== null && st.remaining_seconds !== undefined) {
          const mins = Math.max(0, Math.ceil(st.remaining_seconds / 60));
          stateKpi.textContent = st.remaining_seconds < 60 ? 'LIVE (<1m)' : `LIVE (${mins}m)`;
          stateKpi.style.color = '#16a34a';
        } else if (running) {
          stateKpi.textContent = 'LIVE';
          stateKpi.style.color = '#16a34a';
        } else {
          stateKpi.textContent = st && st.auto_stopped ? 'AUTO-STOP' : 'STOPPED';
          stateKpi.style.color = 'var(--text-muted)';
        }
      }
      const hostsKpi = $('live-kpi-hosts');
      if (hostsKpi) {
        const vaKpi = st && st.virtual_agents;
        const totHosts = (st && st.virtual_host_count) || 0;
        if (vaKpi && vaKpi.enrolled_count > 0) {
          hostsKpi.textContent = `${vaKpi.active_count || vaKpi.enrolled_count}/${totHosts}`;
          hostsKpi.title = `${vaKpi.enrolled_count} enrolled Wazuh agents / ${totHosts} total virtual hosts`;
        } else {
          hostsKpi.textContent = String(totHosts);
          hostsKpi.title = '';
        }
      }
      const sentKpi = $('live-kpi-sent');
      if (sentKpi) sentKpi.textContent = String((st && st.events_sent) || 0);
      const epsKpi = $('live-kpi-eps');
      if (epsKpi) {
        const epsVal = (st && st.events_per_second) || 0;
        const perAg = (st && st.per_agent_events_per_minute) || 0;
        epsKpi.textContent = running && perAg > 0 ? `${epsVal}/s (${perAg}/m)` : `${epsVal}/s`;
      }
      const errKpi = $('live-kpi-errors');
      if (errKpi) errKpi.textContent = String((st && st.failed_events) || 0);
      const slaKpi = $('live-kpi-sla');
      if (slaKpi) {
        const sla = (st && st.sla_impact) || {};
        const avail = typeof sla.sla_availability_pct === 'number' ? sla.sla_availability_pct : 100.0;
        const disrupted = Number(sla.benign_disrupted_events || 0);
        const byAct = sla.disrupted_by_action || {};
        const actDetails = Object.entries(byAct).map(([k, v]) => `${k}: ${v}`).join(', ');
        slaKpi.textContent = `${avail.toFixed(1)}%`;
        slaKpi.style.color = avail >= 99.0 ? '#16a34a' : (avail >= 95.0 ? '#d97706' : '#dc2626');
        slaKpi.title = disrupted > 0
          ? `${disrupted} benign event(s) disrupted${actDetails ? ` (${actDetails})` : ''}`
          : 'No benign traffic disrupted';
      }

      const startBtn = $('btn-live-start');
      const stopBtn = $('btn-live-stop');
      const injectBtn = $('btn-live-inject');
      if (startBtn) startBtn.disabled = running;
      if (stopBtn) stopBtn.disabled = !running;
      if (injectBtn) injectBtn.disabled = !running;
      const aarGenBtn = $('btn-live-aar-gen');
      if (aarGenBtn) {
        aarGenBtn.disabled = !(st && Array.isArray(st.injections) && st.injections.length > 0);
      }
      const verifyBtn = $('btn-live-verify-wazuh');
      if (verifyBtn) {
        verifyBtn.disabled = !(st && Array.isArray(st.injections) && st.injections.length > 0);
      }

      const drill = st && st.drill;
      const drillActive = Boolean(drill && drill.active);
      const drillStartBtn = $('btn-live-drill-start');
      const drillStopBtn = $('btn-live-drill-stop');
      const drillStatusEl = $('live-drill-status');
      if (drillStartBtn) drillStartBtn.disabled = !running || drillActive;
      if (drillStopBtn) drillStopBtn.disabled = !drillActive;
      if (drillStatusEl) {
        if (drillActive) {
          const nextTxt = drill.next_trigger_in_seconds !== null && drill.next_trigger_in_seconds !== undefined
            ? ` · next ${drill.next_trigger_in_seconds}s`
            : '';
          const modeTxt = drill.blind ? 'BLIND' : 'OPEN';
          drillStatusEl.textContent = `${modeTxt} ${drill.injected_count}/${drill.total_steps}${nextTxt}`;
          drillStatusEl.style.color = '#d97706';
        } else if (drill && drill.total_steps > 0) {
          drillStatusEl.textContent = `DONE ${drill.injected_count}/${drill.total_steps}`;
          drillStatusEl.style.color = '#16a34a';
        } else {
          drillStatusEl.textContent = 'IDLE';
          drillStatusEl.style.color = '';
        }
      }

      if (st && st.last_error) {
        if (lastShownTickError !== st.last_error) {
          lastShownTickError = st.last_error;
          showLiveMsg(false, st.last_error);
        }
      } else {
        lastShownTickError = null;
      }

      renderLiveHostChips(st);
      if (typeof onLiveStatusUpdate === 'function') {
        onLiveStatusUpdate(st);
      }
      renderPlanSummary(st && st.telemetry_plan_summary);
      if (running && !state.telemetryPlan && !fetchedLivePlan) {
        fetchedLivePlan = true;
        apiJson('/api/v1/live/telemetry-plan').then((p) => {
          if (p && p.telemetry_plan) {
            state.telemetryPlan = p.telemetry_plan;
            state.telemetryPlanArchName = (st && st.architecture_name) || null;
            renderPlanEditor(p.telemetry_plan, p.summary);
          }
        }).catch(() => {});
      }

      const snippetEl = $('live-wazuh-snippet');
      if (snippetEl && st && st.wazuh_setup) {
        const snippetText =
          `# Wazuh Manager ossec.conf (Remote Syslog)\n${st.wazuh_setup.ossec_remote_xml}\n\n` +
          `# Wazuh Active Response / SOAR Webhook\n${st.wazuh_setup.active_response_curl}`;
        if (snippetText !== lastSnippetSig) {
          lastSnippetSig = snippetText;
          snippetEl.textContent = snippetText;
        }
      }

      const injWrap = $('live-inject-list');
      if (injWrap) {
        const injections = (st && st.injections) || [];
        const injSig = JSON.stringify([state.lang, injections]);
        if (injSig !== lastInjSig) {
          lastInjSig = injSig;
          if (injections.length === 0) {
            injWrap.innerHTML = `<div class="muted" style="font-size:12px;">${escapeHtml(t('live.no_injections'))}</div>`;
          } else {
            injWrap.innerHTML = injections
              .map((inj) => {
                const statusColor =
                  inj.status === 'contained_by_soar'
                    ? '#16a34a'
                    : inj.status === 'completed'
                      ? '#2563eb'
                      : '#d97706';
                const ips = (inj.attacker_ips || []).join(', ');
                return (
                  `<div class="live-item-row">` +
                  `<div class="live-item-meta">` +
                  `<span class="mono" style="font-weight:600;">${escapeHtml(inj.scenario_id)}</span> ` +
                  `<span class="mono muted">#${escapeHtml(inj.seed)}</span> ` +
                  `<span class="mono" style="color:${statusColor};font-weight:600;">[${escapeHtml(inj.status)}]</span> ` +
                  `<span class="muted mono">${escapeHtml(inj.delivered_steps)}/${escapeHtml(inj.total_steps)} steps</span>` +
                  (ips ? `<div class="muted mono" style="font-size:11px;">IoC IP: ${escapeHtml(ips)} · MITRE: ${escapeHtml((inj.mitre_techniques || []).join(', '))}</div>` : '') +
                  `</div>` +
                  `<button type="button" class="btn btn-secondary btn-mini" data-reinject-id="${escapeHtml(inj.injection_id)}">${escapeHtml(t('live.reinject'))}</button>` +
                  `</div>`
                );
              })
              .join('');
            injWrap.querySelectorAll('button[data-reinject-id]').forEach((btn) => {
              btn.addEventListener('click', () => reinjectLiveAttack(btn.getAttribute('data-reinject-id')));
            });
          }
        }
      }

      const arWrap = $('live-ar-list');
      if (arWrap) {
        const ar = (st && st.active_responses) || {};
        const allRules = []
          .concat(ar.blocked_ips || [])
          .concat(ar.isolated_hosts || [])
          .concat(ar.locked_users || []);
        const arSig = JSON.stringify([state.lang, allRules]);
        if (arSig !== lastArSig) {
          lastArSig = arSig;
          if (allRules.length === 0) {
            arWrap.innerHTML = `<div class="muted" style="font-size:12px;">${escapeHtml(t('live.no_ar'))}</div>`;
          } else {
            arWrap.innerHTML = allRules
              .map(
                (r) =>
                  `<div class="live-item-row">` +
                  `<div class="live-item-meta mono" style="font-size:12px;">` +
                  `<strong>${escapeHtml(r.action_type)}</strong> &rarr; ${escapeHtml(r.target)} ` +
                  `<span class="muted">(${escapeHtml(r.reason)})</span></div>` +
                  `<button type="button" class="btn btn-secondary btn-mini" data-ar-type="${escapeHtml(r.action_type)}" data-ar-target="${escapeHtml(r.target)}">${escapeHtml(t('live.revoke'))}</button>` +
                  `</div>`
              )
              .join('');
            arWrap.querySelectorAll('button[data-ar-type]').forEach((btn) => {
              btn.addEventListener('click', () =>
                revokeActiveResponse(btn.getAttribute('data-ar-type'), btn.getAttribute('data-ar-target'))
              );
            });
          }
        }
      }

      const tbody = $('live-feed-body');
      if (tbody) {
        const recent = (st && st.recent_events) || [];
        const feedSig = JSON.stringify([state.lang, recent]);
        if (feedSig !== lastFeedSig) {
          lastFeedSig = feedSig;
          if (recent.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" class="muted" style="text-align:center;">${escapeHtml(t('live.no_events'))}</td></tr>`;
          } else {
            tbody.innerHTML = recent
              .map((ev) => {
                const shortTs = String(ev.timestamp || '').slice(11, 23);
                const badgeAr = ev.active_response_action
                  ? ` <span class="mono" style="color:#16a34a;font-weight:600;">[SOAR:${escapeHtml(ev.active_response_action)}]</span>`
                  : '';
                const hostTarget = ev.hostname || ev.dst_component || '';
                const btns = [];
                if (ev.src_ip && ev.src_ip !== '-') {
                  btns.push(
                    `<button type="button" class="btn btn-secondary btn-mini" style="padding:1px 6px;font-size:10px;" ` +
                    `data-quick-ar="block_ip" data-quick-target="${escapeHtml(ev.src_ip)}">${escapeHtml(t('live.quick_block'))}</button>`
                  );
                }
                if (hostTarget) {
                  btns.push(
                    `<button type="button" class="btn btn-secondary btn-mini" style="padding:1px 6px;font-size:10px;" ` +
                    `data-quick-ar="isolate_host" data-quick-target="${escapeHtml(hostTarget)}">${escapeHtml(t('live.quick_isolate'))}</button>`
                  );
                }
                if (ev.username && ev.username !== 'anonymous' && ev.username !== '-') {
                  btns.push(
                    `<button type="button" class="btn btn-secondary btn-mini" style="padding:1px 6px;font-size:10px;" ` +
                    `data-quick-ar="lock_user" data-quick-target="${escapeHtml(ev.username)}">${escapeHtml(t('live.quick_lock'))}</button>`
                  );
                }
                return (
                  `<tr>` +
                  `<td class="mono">${escapeHtml(shortTs)}</td>` +
                  `<td class="mono">${escapeHtml(hostTarget)}</td>` +
                  `<td class="mono">${escapeHtml(ev.log_source)}</td>` +
                  `<td class="mono">${escapeHtml(ev.username)}</td>` +
                  `<td class="mono">${escapeHtml(ev.src_ip)}</td>` +
                  `<td>${escapeHtml(ev.event_type)}${badgeAr}</td>` +
                  `<td class="mono">${escapeHtml(ev.outcome)}</td>` +
                  `<td style="white-space:nowrap;"><div style="display:flex;gap:3px;">${btns.join('')}</div></td>` +
                  `</tr>`
                );
              })
              .join('');
            tbody.querySelectorAll('button[data-quick-ar]').forEach((btn) => {
              btn.addEventListener('click', () =>
                applyQuickAction(btn.getAttribute('data-quick-ar'), btn.getAttribute('data-quick-target'))
              );
            });
          }
        }
      }
    }

    let pollInFlight = false;
    let lastShownTickError = null;

    async function pollLiveStatus() {
      if (pollInFlight) return;
      pollInFlight = true;
      try {
        const st = await apiJson('/api/v1/live/status');
        renderLiveStatus(st);
        if (!st.running && pollTimer !== null) {
          stopPolling();
        }
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        pollInFlight = false;
      }
    }

    function startPolling() {
      if (pollTimer !== null) return;
      if (state.activeView !== 'live') return;
      pollTimer = setInterval(() => {
        if (state.activeView !== 'live') {
          stopPolling();
          return;
        }
        pollLiveStatus();
      }, 1500);
    }

    function stopPolling() {
      if (pollTimer !== null) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    }

    async function startLiveSession() {
      const content = $('arch-input').value.trim();
      if (!content) {
        showLiveMsg(false, t('err.no_arch'));
        return;
      }
      const sinkType = $('live-sink-type').value;
      const body = {
        content,
        format: $('input-format').value,
        scale: buildScalePayload(),
        custom_scenarios_yaml: state.customScenarioYaml || null,
        custom_scenarios_yaml_list: getCustomScenarioYamlList(),
        adaptive_evasion: Boolean($('live-adaptive-evasion') ? $('live-adaptive-evasion').checked : false),
        use_llm: Boolean($('use-llm') ? $('use-llm').checked : true),
        lang: state.lang || 'en',
        telemetry_plan: (
          state.telemetryPlan &&
          (!state.telemetryPlanArchName ||
            !(state.architecture && state.architecture.name) ||
            state.telemetryPlanArchName === state.architecture.name)
        ) ? state.telemetryPlan : null,
        sink_type: sinkType,
        speed: parseFloat($('live-speed').value || '1') || 1.0,
        max_duration_minutes: (() => {
          const raw = $('live-max-duration').value;
          const val = raw === '' ? 60 : parseFloat(raw);
          return Number.isNaN(val) ? 60 : Math.max(0, Math.min(1440, val));
        })(),
        events_per_agent_per_min: (() => {
          const v = parseFloat($('live-epm-per-agent').value || '0');
          return Number.isNaN(v) || v <= 0 ? null : v;
        })(),
        strip_labels: $('live-strip-labels').checked,
        export_format: $('live-export-format').value || 'wazuh',
        line_format: $('live-wire-format').value || 'wazuh_raw',
      };
      if (sinkType === 'wazuh-agent') {
        const host = $('live-wa-host').value.trim();
        if (!host) {
          showLiveMsg(false, t('replay.err_host'));
          return;
        }
        body.host = host;
        body.port = parseInt($('live-wa-port').value || '1514', 10) || 1514;
        body.auth_port = parseInt($('live-wa-auth-port').value || '1515', 10) || 1515;
        const pw = $('live-wa-password').value;
        if (pw) body.enrollment_password = pw;
        const rawMax = $('live-wa-max-agents').value.trim();
        const parsedMax = rawMax === '' ? 150 : parseInt(rawMax, 10);
        body.max_agents = Number.isNaN(parsedMax) ? 150 : Math.max(0, Math.min(500, parsedMax));
        body.agent_scope = $('live-wa-scope').value || 'os_hosts';
        body.agent_groups = $('live-wa-groups').value.trim() || 'archsim';
        body.enable_agent_modules = $('live-wa-modules').checked;
        body.enable_native_formats = $('live-wa-native-formats').checked;
        body.enable_ids_sensor = $('live-wa-ids-sensor').checked;
        if ($('live-wa-reset-start').checked) {
          const apiPw = $('live-wa-api-pass').value;
          const idxPw = $('live-wa-idx-pass').value;
          if (!apiPw) {
            showLiveMsg(false, t('live.wa_err_api_pw'));
            return;
          }
          body.reset_before_start = true;
          body.api_port = parseInt($('live-wa-api-port').value || '55000', 10) || 55000;
          body.api_username = $('live-wa-api-user').value.trim() || 'wazuh-wui';
          body.api_password = apiPw;
          if (idxPw) {
            body.purge_logs_before_start = true;
            body.indexer_port = parseInt($('live-wa-idx-port').value || '9200', 10) || 9200;
            body.indexer_username = $('live-wa-idx-user').value.trim() || 'admin';
            body.indexer_password = idxPw;
          }
        }
        body.verify_tls = false;
      } else if (sinkType === 'syslog-udp' || sinkType === 'syslog-tcp') {
        const host = $('live-host').value.trim();
        if (!host) {
          showLiveMsg(false, t('replay.err_host'));
          return;
        }
        body.host = host;
        body.port = parseInt($('live-port').value || '514', 10) || 514;
      } else if (sinkType === 'splunk-hec' || sinkType === 'opensearch') {
        const url = $('live-url').value.trim();
        if (!url) {
          showLiveMsg(false, sinkType === 'splunk-hec' ? t('replay.err_splunk') : t('replay.err_os'));
          return;
        }
        body.url = url;
        body.index = $('live-index').value.trim() || 'archsim-live';
        const tok = $('live-token').value.trim();
        if (sinkType === 'splunk-hec') {
          if (!tok) {
            showLiveMsg(false, t('replay.err_splunk'));
            return;
          }
          body.token = tok;
        } else if (tok) {
          body.api_key = tok;
        }
      }

      const startBtn = $('btn-live-start');
      if (startBtn) startBtn.disabled = true;
      try {
        showLiveMsg(true, t('live.starting'));
        const st = await apiJson('/api/v1/live/start', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        renderLiveStatus(st);
        showLiveMsg(true, t('live.started'));
        startPolling();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (startBtn) startBtn.disabled = Boolean(lastStatus && lastStatus.running);
      }
    }

    async function stopLiveSession() {
      const stopBtn = $('btn-live-stop');
      if (stopBtn) stopBtn.disabled = true;
      try {
        stopPolling();
        const st = await apiJson('/api/v1/live/stop', { method: 'POST' });
        renderLiveStatus(st);
        showLiveMsg(true, t('live.stopped'));
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (stopBtn) stopBtn.disabled = !Boolean(lastStatus && lastStatus.running);
      }
    }

    async function injectLiveAttack() {
      const scenarioId = $('live-inject-scenario').value;
      if (!scenarioId) return;
      const timeScale = parseFloat($('live-inject-timescale').value || '1') || 1.0;
      const injBtn = $('btn-live-inject');
      if (injBtn) injBtn.disabled = true;
      try {
        const resp = await apiJson('/api/v1/live/inject', {
          method: 'POST',
          body: JSON.stringify({
            scenario_id: scenarioId,
            time_scale: timeScale,
            custom_scenarios_yaml: state.customScenarioYaml || null,
            custom_scenarios_yaml_list: getCustomScenarioYamlList(),
          }),
        });
        showLiveMsg(true, `Injected ${resp.injection.scenario_id} (#${resp.injection.seed}, ${resp.injection.total_steps} steps)`);
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (injBtn) injBtn.disabled = !Boolean(lastStatus && lastStatus.running);
      }
    }

    async function reinjectLiveAttack(injectionId) {
      if (!injectionId) return;
      const timeScale = parseFloat($('live-inject-timescale').value || '1') || 1.0;
      try {
        const resp = await apiJson('/api/v1/live/reinject', {
          method: 'POST',
          body: JSON.stringify({ injection_id: injectionId, time_scale: timeScale }),
        });
        showLiveMsg(true, `Re-injected ${resp.injection.scenario_id} (#${resp.injection.seed}) at now!`);
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function applyActiveResponse() {
      const actionType = $('live-ar-type').value;
      const target = $('live-ar-target').value.trim();
      const reason = $('live-ar-reason').value.trim() || 'SIEM/SOAR Active Response';
      if (!target) {
        showLiveMsg(false, t('live.ar_err_target'));
        return;
      }
      try {
        await apiJson('/api/v1/live/actions', {
          method: 'POST',
          body: JSON.stringify({ action_type: actionType, target, reason }),
        });
        $('live-ar-target').value = '';
        showLiveMsg(true, `Applied ${actionType} -> ${target}`);
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function revokeActiveResponse(actionType, target) {
      try {
        await apiJson('/api/v1/live/actions/revoke', {
          method: 'POST',
          body: JSON.stringify({ action_type: actionType, target, reason: 'Manual revoke' }),
        });
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function loadAnswerKey() {
      const box = $('live-answer-key-box');
      if (!box) return;
      if (!box.classList.contains('hidden') && box.textContent.trim()) {
        box.classList.add('hidden');
        return;
      }
      try {
        const ak = await apiJson('/api/v1/live/answer-key');
        box.classList.remove('hidden');
        box.textContent = JSON.stringify(ak, null, 2);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function checkWazuhStorage() {
      const host = $('live-wa-host').value.trim();
      const idxPw = $('live-wa-idx-pass').value;
      const box = $('live-wa-storage-info');
      if (!host) {
        showLiveMsg(false, t('replay.err_host'));
        return;
      }
      if (!idxPw) {
        showLiveMsg(false, t('live.wa_err_idx_pw'));
        return;
      }
      const btn = $('btn-live-wa-storage');
      if (btn) btn.disabled = true;
      try {
        const res = await apiJson('/api/v1/live/wazuh/storage', {
          method: 'POST',
          body: JSON.stringify({
            host,
            indexer_port: parseInt($('live-wa-idx-port').value || '9200', 10) || 9200,
            indexer_username: $('live-wa-idx-user').value.trim() || 'admin',
            indexer_password: idxPw,
            verify_tls: false,
          }),
        });
        if (box) {
          box.classList.remove('hidden');
          const lines = [
            `Total wazuh-* storage: ${res.total_wazuh_mb} MB`,
            `Alerts: ${res.alerts_docs} docs (${(res.alerts_bytes / (1024 * 1024)).toFixed(2)} MB)`,
            `Monitoring/Stats: ${res.monitoring_docs} docs (${(res.monitoring_bytes / (1024 * 1024)).toFixed(2)} MB)`,
            `Local Keystore: ${res.local_keystore_files} file(s) (${res.local_keystore_bytes} B)`,
          ];
          (res.indices || []).slice(0, 8).forEach((idx) => {
            lines.push(`  - ${idx.index}: ${idx.docs_count} docs, ${idx.store_mb} MB [${idx.health}]`);
          });
          box.textContent = lines.join('\n');
        }
        showLiveMsg(true, `Wazuh storage: ${res.total_wazuh_mb} MB (${res.alerts_docs} alert docs).`);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function purgeWazuhLogsOnly() {
      const host = $('live-wa-host').value.trim();
      const idxPw = $('live-wa-idx-pass').value;
      if (!host) {
        showLiveMsg(false, t('replay.err_host'));
        return;
      }
      if (!idxPw) {
        showLiveMsg(false, t('live.wa_err_idx_pw'));
        return;
      }
      const btn = $('btn-live-wa-purge-logs');
      if (btn) btn.disabled = true;
      try {
        const res = await apiJson('/api/v1/live/wazuh/cleanup', {
          method: 'POST',
          body: JSON.stringify({
            host,
            indexer_port: parseInt($('live-wa-idx-port').value || '9200', 10) || 9200,
            indexer_username: $('live-wa-idx-user').value.trim() || 'admin',
            indexer_password: idxPw,
            purge_alerts: true,
            purge_monitoring: true,
            purge_archives: true,
            reset_agents: false,
            verify_tls: false,
          }),
        });
        const l = res.logs || {};
        showLiveMsg(true, `Purged ${((l.deleted_patterns || []).join(', ')) || 'none'} (~${l.freed_mb_estimate || 0} MB freed).`);
        const box = $('live-wa-storage-info');
        if (box) {
          box.classList.remove('hidden');
          box.textContent = JSON.stringify(res, null, 2);
        }
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function resetWazuhAgentsToOne() {
      const host = $('live-wa-host').value.trim();
      const apiPw = $('live-wa-api-pass').value;
      if (!host) {
        showLiveMsg(false, t('replay.err_host'));
        return;
      }
      if (!apiPw) {
        showLiveMsg(false, t('live.wa_err_api_pw'));
        return;
      }
      const btn = $('btn-live-wa-reset-agents');
      if (btn) btn.disabled = true;
      showLiveMsg(true, 'Deleting agents and restarting Wazuh Manager to reset IDs to #001…');
      try {
        const res = await apiJson('/api/v1/live/wazuh/cleanup', {
          method: 'POST',
          body: JSON.stringify({
            host,
            port: parseInt($('live-wa-port').value || '1514', 10) || 1514,
            auth_port: parseInt($('live-wa-auth-port').value || '1515', 10) || 1515,
            api_port: parseInt($('live-wa-api-port').value || '55000', 10) || 55000,
            api_username: $('live-wa-api-user').value.trim() || 'wazuh-wui',
            api_password: apiPw,
            reset_agents: true,
            restart_manager: true,
            clear_local_keystore: true,
            verify_tls: false,
            timeout_seconds: 15.0,
          }),
        });
        const a = res.agents || {};
        showLiveMsg(Boolean(a.manager_ready), `Reset complete: deleted ${a.deleted_agents || 0} agent(s), manager_ready=${Boolean(a.manager_ready)}.`);
        const box = $('live-wa-storage-info');
        if (box) {
          box.classList.remove('hidden');
          box.textContent = JSON.stringify(res, null, 2);
        }
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function testWazuhAgentConnection() {
      const host = $('live-wa-host').value.trim();
      if (!host) {
        showLiveMsg(false, t('replay.err_host'));
        return;
      }
      const port = parseInt($('live-wa-port').value || '1514', 10) || 1514;
      const authPort = parseInt($('live-wa-auth-port').value || '1515', 10) || 1515;
      const btn = $('btn-live-wa-test');
      if (btn) btn.disabled = true;
      showLiveMsg(true, `Testing ${host} (authd:${authPort}, remoted:${port})…`);
      try {
        const res = await apiJson('/api/v1/live/wazuh/test', {
          method: 'POST',
          body: JSON.stringify({ host, port, auth_port: authPort, verify_tls: false }),
        });
        const aTxt = res.authd_ok ? `authd:${authPort} OK` : `authd:${authPort} FAIL (${res.authd_error})`;
        const rTxt = res.remoted_ok ? `remoted:${port} OK` : `remoted:${port} FAIL (${res.remoted_error})`;
        showLiveMsg(Boolean(res.ok), `${res.ok ? '✓' : '✕'} ${host} — ${aTxt} · ${rTxt}`);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function applyQuickAction(actionType, target) {
      if (!actionType || !target) return;
      try {
        await apiJson('/api/v1/live/actions', {
          method: 'POST',
          body: JSON.stringify({
            action_type: actionType,
            target,
            reason: 'Live Feed Quick Mitigation',
          }),
        });
        showLiveMsg(true, `Quick mitigation applied: ${actionType} -> ${target}`);
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function startLiveDrill() {
      const count = Math.max(1, Math.min(6, parseInt($('live-drill-count').value || '3', 10) || 3));
      const interval = Math.max(5, Math.min(300, parseFloat($('live-drill-interval').value || '20') || 20));
      const blind = $('live-drill-blind').checked;
      const timeScale = parseFloat($('live-inject-timescale').value || '2') || 2.0;
      try {
        const res = await apiJson('/api/v1/live/drill/start', {
          method: 'POST',
          body: JSON.stringify({
            count,
            interval_seconds: interval,
            jitter_seconds: Math.min(5, Math.round(interval * 0.2)),
            time_scale: timeScale,
            blind,
            custom_scenarios_yaml: state.customScenarioYaml || null,
            custom_scenarios_yaml_list: getCustomScenarioYamlList(),
          }),
        });
        showLiveMsg(true, `Drill started (${res.drill.total_steps} scenarios, ${blind ? 'blind' : 'open'} mode).`);
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function stopLiveDrill() {
      try {
        await apiJson('/api/v1/live/drill/stop', { method: 'POST' });
        showLiveMsg(true, 'Purple-Team drill stopped.');
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    function renderRulesPreview() {
      const ed = $('live-rules-editor');
      if (!ed) return;
      if (activeRulesTab === 'sigma') {
        ed.value = (lastRulesPack && lastRulesPack.sigma_yaml) || '';
      } else {
        ed.value = editedWazuhXml || (lastRulesPack && lastRulesPack.wazuh_xml) || '';
      }
      const tw = $('btn-live-rules-tab-wazuh');
      const ts = $('btn-live-rules-tab-sigma');
      if (tw) tw.classList.toggle('active', activeRulesTab === 'wazuh');
      if (ts) ts.classList.toggle('active', activeRulesTab === 'sigma');
    }

    function _getWazuhApiCreds() {
      return {
        host: ($('live-wa-host') && $('live-wa-host').value.trim()) || '',
        api_port: parseInt(($('live-wa-api-port') && $('live-wa-api-port').value) || '55000', 10) || 55000,
        api_username: ($('live-wa-api-user') && $('live-wa-api-user').value.trim()) || 'wazuh-wui',
        api_password: ($('live-wa-api-pass') && $('live-wa-api-pass').value) || '',
      };
    }

    async function fetchWazuhRulesFromManager() {
      const creds = _getWazuhApiCreds();
      const filename = ($('live-rules-filename') && $('live-rules-filename').value.trim()) || 'z_archsim_lab_rules.xml';
      if (!creds.host) { showLiveMsg(false, t('replay.err_host')); return; }
      if (!creds.api_password) { showLiveMsg(false, t('live.rules_need_api_pass')); return; }
      const btn = $('btn-live-rules-fetch');
      if (btn) btn.disabled = true;
      showLiveMsg(true, `Fetching ${filename} from Wazuh Manager (${creds.host}:${creds.api_port})…`);
      try {
        const res = await apiJson('/api/v1/live/wazuh/rules/fetch', {
          method: 'POST',
          body: JSON.stringify({ ...creds, filename, verify_tls: false }),
        });
        activeRulesTab = 'wazuh';
        editedWazuhXml = res.xml_content || '';
        renderRulesPreview();
        const cpBtn = $('btn-live-rules-copy');
        const dlW = $('btn-live-rules-dl-wazuh');
        if (cpBtn) cpBtn.disabled = !editedWazuhXml;
        if (dlW) dlW.disabled = !editedWazuhXml;
        showLiveMsg(
          true,
          res.exists ? `Loaded ${filename} from Wazuh Manager.` : `${filename} does not exist yet on Wazuh Manager.`
        );
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function deployWazuhRulesToManager() {
      const creds = _getWazuhApiCreds();
      const filename = ($('live-rules-filename') && $('live-rules-filename').value.trim()) || 'z_archsim_lab_rules.xml';
      const xml = activeRulesTab === 'wazuh' ? (($('live-rules-editor') && $('live-rules-editor').value) || '') : editedWazuhXml;
      if (!creds.host) { showLiveMsg(false, t('replay.err_host')); return; }
      if (!creds.api_password) { showLiveMsg(false, t('live.rules_need_api_pass')); return; }
      if (!xml.trim()) { showLiveMsg(false, t('live.rules_empty_xml')); return; }
      const btn = $('btn-live-rules-deploy');
      if (btn) btn.disabled = true;
      showLiveMsg(true, `Validating & deploying ${filename} to Wazuh Manager (${creds.host}:${creds.api_port})…`);
      try {
        const res = await apiJson('/api/v1/live/wazuh/rules/deploy', {
          method: 'POST',
          body: JSON.stringify({ ...creds, filename, xml_content: xml, overwrite: true, restart_manager: true, verify_tls: false }),
        });
        editedWazuhXml = xml;
        showLiveMsg(
          true,
          `Deployed ${res.filename} (${res.bytes_written} bytes) · manager_ready=${res.manager_ready}`
        );
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function runWazuhApiLogtestUI() {
      const creds = _getWazuhApiCreds();
      if (!creds.host) { showLiveMsg(false, t('replay.err_host')); return; }
      if (!creds.api_password) { showLiveMsg(false, t('live.rules_need_api_pass')); return; }
      const btn = $('btn-live-rules-logtest');
      const wrap = $('live-logtest-results');
      if (btn) btn.disabled = true;
      showLiveMsg(true, `Running Wazuh API /logtest (${creds.host}:${creds.api_port})…`);
      try {
        const res = await apiJson('/api/v1/live/wazuh/logtest', {
          method: 'POST',
          body: JSON.stringify({
            ...creds,
            content: ($('arch-input') && $('arch-input').value.trim()) || null,
            format: ($('input-format') && $('input-format').value) || 'auto',
            max_samples: 8,
            verify_tls: false,
          }),
        });
        if (wrap) {
          const rows = Array.isArray(res.results) ? res.results : [];
          wrap.classList.remove('hidden');
          wrap.innerHTML =
            `<div class="muted mono" style="font-size:11px;margin-bottom:4px;">Wazuh /logtest: matched ${escapeHtml(res.matched_lines)}/${escapeHtml(res.tested_lines)} · alerts ${escapeHtml(res.alert_lines)}</div>` +
            `<table class="data-table"><thead><tr><th>Decoder</th><th>Rule</th><th>Lvl</th><th>Alert</th><th>Description</th></tr></thead><tbody>` +
            rows.map((r) =>
              `<tr>` +
              `<td class="mono">${escapeHtml(r.decoder || '-')}</td>` +
              `<td class="mono">${escapeHtml(r.rule_id || '-')}</td>` +
              `<td class="mono">${escapeHtml(r.rule_level !== null && r.rule_level !== undefined ? r.rule_level : '-')}</td>` +
              `<td class="mono" style="color:${r.alert ? '#16a34a' : 'var(--text-muted)'};font-weight:700;">${r.alert ? 'YES' : 'no'}</td>` +
              `<td style="font-size:11px;">${escapeHtml(r.rule_description || r.event_preview || '')}</td>` +
              `</tr>`
            ).join('') +
            `</tbody></table>`;
        }
        showLiveMsg(true, `Wazuh /logtest complete: ${res.matched_lines}/${res.tested_lines} matched, ${res.alert_lines} alert(s).`);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function generateLiveRules() {
      const content = $('arch-input').value.trim();
      if (!content) {
        showLiveMsg(false, t('err.no_arch'));
        return;
      }
      const btn = $('btn-live-rules-gen');
      if (btn) btn.disabled = true;
      try {
        const res = await apiJson('/api/v1/rules/generate', {
          method: 'POST',
          body: JSON.stringify({
            content,
            format: $('input-format').value,
            custom_scenarios_yaml: state.customScenarioYaml || null,
            custom_scenarios_yaml_list: getCustomScenarioYamlList(),
            rule_format: 'both',
            parent_rule_id: $('live-rules-coexist').checked ? 100500 : null,
          }),
        });
        lastRulesPack = res;
        editedWazuhXml = res.wazuh_xml || '';
        const meta = $('live-rules-meta');
        if (meta) {
          meta.textContent = `${res.rule_count} rules · ${(res.scenarios_covered || []).length} scenarios`;
        }
        const dlW = $('btn-live-rules-dl-wazuh');
        const dlS = $('btn-live-rules-dl-sigma');
        const cpBtn = $('btn-live-rules-copy');
        if (dlW) dlW.disabled = !res.wazuh_xml;
        if (dlS) dlS.disabled = !res.sigma_yaml;
        if (cpBtn) cpBtn.disabled = !(res.wazuh_xml || res.sigma_yaml);
        renderRulesPreview();
        showLiveMsg(true, `Generated ${res.rule_count} tailored Wazuh XML + Sigma YAML detection rules.`);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function downloadTextFile(filename, text, mime) {
      if (global.ArchSimUtils) {
        global.ArchSimUtils.downloadTextFile(filename, text, mime);
        return;
      }
      const blob = new Blob([text], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }

    async function copyText(text) {
      if (global.ArchSimUtils) return global.ArchSimUtils.copyToClipboard(text);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
      return false;
    }

    function renderWazuhVerifyReport(report) {
      const sumEl = $('live-wazuh-verify-summary');
      const tblWrap = $('live-wazuh-verify-table');
      if (!report || !sumEl || !tblWrap) return;
      const diff = report.diff || null;
      let deltaPill = '';
      if (diff && typeof diff.detection_rate_delta_pct === 'number') {
        const d = diff.detection_rate_delta_pct;
        const sign = d >= 0 ? '+' : '';
        const dColor = d > 0 ? '#16a34a' : (d < 0 ? '#dc2626' : 'var(--text-muted)');
        deltaPill = `<span class="pill mono" style="color:${dColor};font-weight:700;">Δ ${sign}${escapeHtml(d)}%</span>`;
      }
      const latTxt = report.mean_detection_latency_seconds !== null && report.mean_detection_latency_seconds !== undefined
        ? `${report.mean_detection_latency_seconds}s`
        : 'N/A';
      sumEl.classList.remove('hidden');
      sumEl.innerHTML = [
        `<span class="pill mono" style="font-weight:700;">Wazuh Real Det. ${escapeHtml(report.detected_injections)}/${escapeHtml(report.total_injections)} (${escapeHtml(report.detection_rate_pct)}%)</span>`,
        deltaPill,
        `<span class="pill mono">Latency ${escapeHtml(latTxt)}</span>`,
        `<span class="pill mono">Alerts ${escapeHtml(report.matched_alerts_total)}/${escapeHtml(report.total_alerts_scanned)}</span>`,
      ].filter(Boolean).join('');

      const rows = Array.isArray(report.per_injection) ? report.per_injection : [];
      tblWrap.classList.remove('hidden');
      tblWrap.innerHTML =
        `<table class="data-table"><thead><tr><th>Scenario</th><th>Status</th><th>Rules</th><th>Latency</th></tr></thead><tbody>` +
        rows
          .map((item) => {
            const stColor = item.detected ? '#16a34a' : '#dc2626';
            const rules = (item.matched_rule_ids || []).join(', ') || '-';
            const lat = item.detection_latency_seconds !== null && item.detection_latency_seconds !== undefined
              ? `${item.detection_latency_seconds}s`
              : '-';
            return (
              `<tr><td class="mono">${escapeHtml(item.scenario_id)}</td>` +
              `<td class="mono" style="color:${stColor};font-weight:700;">${item.detected ? 'DETECTED' : 'MISSED'}</td>` +
              `<td class="mono" style="font-size:11px;">${escapeHtml(rules)}</td>` +
              `<td class="mono">${escapeHtml(lat)}</td></tr>`
            );
          })
          .join('') +
        `</tbody></table>`;
    }

    async function verifyWazuhDetections() {
      const host = ($('live-wa-host') && $('live-wa-host').value.trim()) || '';
      const idxPort = parseInt(($('live-wa-idx-port') && $('live-wa-idx-port').value) || '9200', 10) || 9200;
      const idxUser = ($('live-wa-idx-user') && $('live-wa-idx-user').value.trim()) || 'admin';
      const idxPass = ($('live-wa-idx-pass') && $('live-wa-idx-pass').value) || '';
      if (!host) {
        showLiveMsg(false, t('replay.err_host'));
        return;
      }
      if (!idxPass) {
        showLiveMsg(false, t('live.verify_wazuh_need_pass'));
        return;
      }
      const btn = $('btn-live-verify-wazuh');
      if (btn) btn.disabled = true;
      showLiveMsg(true, `Querying Wazuh Indexer (${host}:${idxPort})…`);
      try {
        const res = await apiJson('/api/v1/live/wazuh/verify-detections', {
          method: 'POST',
          body: JSON.stringify({
            host,
            indexer_port: idxPort,
            indexer_username: idxUser,
            indexer_password: idxPass,
            min_level: 5,
            verify_tls: false,
            baseline_report: lastWazuhVerifyReport || null,
          }),
        });
        renderWazuhVerifyReport(res);
        lastWazuhVerifyReport = res;
        showLiveMsg(
          true,
          `Verified against ${res.total_alerts_scanned} real Wazuh alert(s): ${res.detected_injections}/${res.total_injections} detected (${res.detection_rate_pct}%).`
        );
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function renderAarReport(report) {
      lastAarReport = report || null;
      const sumEl = $('live-aar-summary');
      const preEl = $('live-aar-preview');
      const dlBtn = $('btn-live-aar-dl');
      if (dlBtn) dlBtn.disabled = !(report && report.markdown);
      if (!report) {
        if (sumEl) { sumEl.classList.add('hidden'); sumEl.innerHTML = ''; }
        if (preEl) { preEl.classList.add('hidden'); preEl.textContent = ''; }
        return;
      }
      if (sumEl) {
        const mttrTxt = report.mttr_seconds !== null && report.mttr_seconds !== undefined
          ? `${report.mttr_seconds}s`
          : 'N/A';
        sumEl.classList.remove('hidden');
        sumEl.innerHTML = [
          `<span class="pill mono" style="font-weight:700;">Grade ${escapeHtml(report.grade)} (${escapeHtml(report.score)}/100)</span>`,
          `<span class="pill mono">Contained ${escapeHtml(report.contained_injections)}/${escapeHtml(report.total_injections)}</span>`,
          `<span class="pill mono">MTTR ${escapeHtml(mttrTxt)}</span>`,
          `<span class="pill mono">Intercept ${escapeHtml(report.early_interception_pct)}%</span>`,
          `<span class="pill mono">FP ${escapeHtml(report.false_positives)}</span>`,
          typeof report.sla_availability_pct === 'number'
            ? `<span class="pill mono" style="color:${report.sla_availability_pct >= 99 ? '#16a34a' : (report.sla_availability_pct >= 95 ? '#d97706' : '#dc2626')};">SLA ${escapeHtml(report.sla_availability_pct)}%${Number(report.sla_penalty || 0) > 0 ? ` (-${escapeHtml(report.sla_penalty)})` : ''}</span>`
            : '',
        ].filter(Boolean).join('');
      }
      if (preEl) {
        preEl.classList.remove('hidden');
        preEl.textContent = report.markdown || '';
      }
    }

    async function loadAarHistory() {
      const wrap = $('live-aar-history');
      if (!wrap) return;
      try {
        const res = await apiJson('/api/v1/workspace/aar-history');
        const items = (res && Array.isArray(res.items)) ? res.items : [];
        const sig = JSON.stringify([state.lang, items]);
        if (sig === lastAarHistorySig) return;
        lastAarHistorySig = sig;
        if (items.length === 0) {
          wrap.innerHTML = `<div class="muted" style="font-size:11.5px;">${escapeHtml(t('live.aar_history_empty'))}</div>`;
          return;
        }
        wrap.innerHTML = items.slice(0, 15).map((it) => {
          const ts = String(it.saved_at || it.generated_at || '').slice(0, 19).replace('T', ' ');
          return (
            `<div class="live-item-row">` +
              `<div class="live-item-meta" style="font-size:11.5px;">` +
                `<span class="badge mono" style="font-weight:700;">${escapeHtml(it.grade)}</span> ` +
                `<strong>${escapeHtml(it.mission_title)}</strong> ` +
                `<span class="mono muted">${escapeHtml(it.score)}/100 · ${escapeHtml(it.contained_injections)}/${escapeHtml(it.total_injections)} · ${escapeHtml(ts)}</span>` +
              `</div>` +
              `<div style="display:flex;gap:4px;">` +
                `<button type="button" class="btn btn-secondary btn-mini" data-aar-view="${escapeHtml(it.id)}">${escapeHtml(t('live.aar_view'))}</button>` +
                `<button type="button" class="btn btn-secondary btn-mini" data-aar-del="${escapeHtml(it.id)}">${escapeHtml(t('live.aar_delete'))}</button>` +
              `</div>` +
            `</div>`
          );
        }).join('');
        wrap.querySelectorAll('button[data-aar-view]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const id = btn.getAttribute('data-aar-view');
            const found = items.find((x) => x.id === id);
            if (found) renderAarReport(found);
          });
        });
        wrap.querySelectorAll('button[data-aar-del]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const id = btn.getAttribute('data-aar-del');
            if (!id) return;
            try {
              await apiJson(`/api/v1/workspace/aar-history/${encodeURIComponent(id)}`, { method: 'DELETE' });
              lastAarHistorySig = '';
              await loadAarHistory();
            } catch (err) {
              showLiveMsg(false, err.message || String(err));
            }
          });
        });
      } catch (_) {
        // Ignore transient history fetch errors
      }
    }

    async function generateLiveAar() {
      const btn = $('btn-live-aar-gen');
      if (btn) btn.disabled = true;
      try {
        const aar = await apiJson('/api/v1/live/aar', {
          method: 'POST',
          body: JSON.stringify({ lang: state.lang || 'en' }),
        });
        renderAarReport(aar);
        await apiJson('/api/v1/workspace/aar-history', {
          method: 'POST',
          body: JSON.stringify({
            mission_id: aar.mission_id,
            mission_title: aar.mission_title,
            architecture_name: aar.architecture_name,
            grade: aar.grade,
            score: aar.score,
            mttr_seconds: aar.mttr_seconds,
            contained_injections: aar.contained_injections,
            total_injections: aar.total_injections,
            early_interception_pct: aar.early_interception_pct,
            false_positives: aar.false_positives,
            generated_at: aar.generated_at,
            markdown: aar.markdown,
          }),
        });
        lastAarHistorySig = '';
        await loadAarHistory();
        showLiveMsg(true, `AAR generated: Grade ${aar.grade} (${aar.score}/100)`);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = !(lastStatus && Array.isArray(lastStatus.injections) && lastStatus.injections.length > 0);
      }
    }

    function wireLiveLab() {
      restoreLivePrefs();
      syncSinkFields();
      syncScenarioOptions();
      $('live-sink-type').addEventListener('change', () => {
        syncSinkFields();
        saveLivePrefs();
      });
      [
        'live-speed',
        'live-max-duration',
        'live-epm-per-agent',
        'live-rules-coexist',
        'live-strip-labels',
        'live-wa-host',
        'live-wa-port',
        'live-wa-auth-port',
        'live-wa-max-agents',
        'live-wa-scope',
        'live-wa-groups',
        'live-wa-modules',
        'live-wa-native-formats',
        'live-wa-ids-sensor',
        'live-wa-reset-start',
        'live-wa-api-port',
        'live-wa-api-user',
        'live-wa-idx-port',
        'live-wa-idx-user',
        'live-host',
        'live-port',
        'live-wire-format',
        'live-url',
        'live-index',
        'live-export-format',
        'live-inject-timescale',
        'live-drill-count',
        'live-drill-interval',
        'live-drill-blind',
      ].forEach((id) => {
        const el = $(id);
        if (el) el.addEventListener('change', saveLivePrefs);
      });
      $('live-hosts-search').addEventListener('input', () => {
        if (lastStatus) renderLiveHostChips(lastStatus);
      });
      $('btn-live-start').addEventListener('click', startLiveSession);
      $('btn-live-stop').addEventListener('click', stopLiveSession);
      $('btn-live-inject').addEventListener('click', injectLiveAttack);
      $('btn-live-drill-start').addEventListener('click', startLiveDrill);
      $('btn-live-drill-stop').addEventListener('click', stopLiveDrill);
      if ($('btn-live-aar-gen')) {
        $('btn-live-aar-gen').addEventListener('click', generateLiveAar);
      }
      if ($('btn-live-verify-wazuh')) {
        $('btn-live-verify-wazuh').addEventListener('click', verifyWazuhDetections);
      }
      if ($('btn-live-aar-dl')) {
        $('btn-live-aar-dl').addEventListener('click', () => {
          if (lastAarReport && lastAarReport.markdown) {
            const fname = `archsim_aar_${lastAarReport.mission_id || 'drill'}.md`;
            downloadTextFile(fname, lastAarReport.markdown, 'text/markdown');
          }
        });
      }
      $('btn-live-ar-apply').addEventListener('click', applyActiveResponse);
      $('btn-live-answer-key').addEventListener('click', loadAnswerKey);
      $('btn-live-wa-test').addEventListener('click', testWazuhAgentConnection);
      if ($('btn-live-wa-copy-cmd')) {
        $('btn-live-wa-copy-cmd').addEventListener('click', async () => {
          try {
            await copyText('bash labs/wazuh/start-wazuh-lab.sh');
            showLiveMsg(true, t('live.wa_cmd_copied'));
          } catch (err) {
            showLiveMsg(false, err.message || String(err));
          }
        });
      }
      $('btn-live-wa-storage').addEventListener('click', checkWazuhStorage);
      $('btn-live-wa-purge-logs').addEventListener('click', purgeWazuhLogsOnly);
      $('btn-live-wa-reset-agents').addEventListener('click', resetWazuhAgentsToOne);
      $('btn-live-rules-gen').addEventListener('click', generateLiveRules);
      if ($('btn-live-rules-fetch')) {
        $('btn-live-rules-fetch').addEventListener('click', fetchWazuhRulesFromManager);
      }
      if ($('btn-live-rules-deploy')) {
        $('btn-live-rules-deploy').addEventListener('click', deployWazuhRulesToManager);
      }
      if ($('btn-live-rules-logtest')) {
        $('btn-live-rules-logtest').addEventListener('click', runWazuhApiLogtestUI);
      }
      if ($('live-rules-editor')) {
        $('live-rules-editor').addEventListener('input', () => {
          if (activeRulesTab === 'wazuh') {
            editedWazuhXml = $('live-rules-editor').value;
            const dlW = $('btn-live-rules-dl-wazuh');
            const cpBtn = $('btn-live-rules-copy');
            if (dlW) dlW.disabled = !editedWazuhXml.trim();
            if (cpBtn) cpBtn.disabled = !editedWazuhXml.trim();
          }
        });
      }
      $('btn-live-rules-dl-wazuh').addEventListener('click', () => {
        const xml = editedWazuhXml || (lastRulesPack && lastRulesPack.wazuh_xml) || '';
        if (xml) {
          const fname = ($('live-rules-filename') && $('live-rules-filename').value.trim()) || 'archsim_generated_rules.xml';
          downloadTextFile(fname, xml, 'application/xml');
        }
      });
      $('btn-live-rules-dl-sigma').addEventListener('click', () => {
        if (lastRulesPack && lastRulesPack.sigma_yaml) {
          downloadTextFile('archsim_sigma_rules.yml', lastRulesPack.sigma_yaml, 'application/x-yaml');
        }
      });
      $('btn-live-rules-copy').addEventListener('click', async () => {
        const ed = $('live-rules-editor');
        const text = (ed && ed.value) || (activeRulesTab === 'sigma' ? ((lastRulesPack && lastRulesPack.sigma_yaml) || '') : (editedWazuhXml || ((lastRulesPack && lastRulesPack.wazuh_xml) || '')));
        if (!text) return;
        try {
          await copyText(text);
          showLiveMsg(true, t('live.rules_copied'));
        } catch (err) {
          showLiveMsg(false, err.message || String(err));
        }
      });
      $('btn-live-rules-tab-wazuh').addEventListener('click', () => {
        activeRulesTab = 'wazuh';
        renderRulesPreview();
      });
      $('btn-live-rules-tab-sigma').addEventListener('click', () => {
        if ($('live-rules-editor') && activeRulesTab === 'wazuh') {
          editedWazuhXml = $('live-rules-editor').value;
        }
        activeRulesTab = 'sigma';
        renderRulesPreview();
      });
      $('btn-live-plan-gen').addEventListener('click', generateTelemetryPlanUI);
      $('btn-live-plan-apply').addEventListener('click', () => {
        const ta = $('live-plan-json');
        const raw = ta ? ta.value.trim() : '';
        if (!raw) {
          showLiveMsg(false, t('live.plan_invalid_json', { err: 'empty' }));
          return;
        }
        try {
          const parsed = JSON.parse(raw);
          if (!parsed || typeof parsed !== 'object') throw new Error('Expected JSON object');
          state.telemetryPlan = parsed;
          state.telemetryPlanArchName = (state.architecture && state.architecture.name) || null;
          const dlBtn = $('btn-live-plan-dl');
          if (dlBtn) dlBtn.disabled = false;
          showLiveMsg(true, t('live.plan_applied'));
        } catch (err) {
          showLiveMsg(false, t('live.plan_invalid_json', { err: err.message || String(err) }));
        }
      });
      $('btn-live-plan-dl').addEventListener('click', () => {
        if (state.telemetryPlan) {
          downloadTextFile('archsim_telemetry_plan.json', JSON.stringify(state.telemetryPlan, null, 2), 'application/json');
        }
      });
      $('btn-live-plan-clear').addEventListener('click', () => {
        state.telemetryPlan = null;
        state.telemetryPlanArchName = null;
        fetchedLivePlan = false;
        const wrap = $('live-plan-summary');
        if (wrap) wrap.innerHTML = '';
        renderPlanEditor(null, null);
        showLiveMsg(true, t('live.plan_cleared'));
      });
      if ($('btn-live-siem-refresh')) {
        $('btn-live-siem-refresh').addEventListener('click', () => loadSiemDeploymentPlan());
      }
      if ($('btn-live-provision-siem')) {
        $('btn-live-provision-siem').addEventListener('click', () => provisionSiemInTopology());
      }
    }

    function renderPlanSummary(summary) {
      const badge = $('live-plan-badge');
      const wrap = $('live-plan-summary');
      const dlBtn = $('btn-live-plan-dl');
      if (dlBtn) dlBtn.disabled = !state.telemetryPlan;
      if (!summary) {
        if (badge && !state.telemetryPlan) {
          badge.textContent = 'Not Loaded';
          badge.className = 'pill mono muted';
        }
        return;
      }
      const isLlm = summary.source === 'llm';
      if (badge) {
        badge.textContent = isLlm ? 'LLM' : 'Fallback';
        badge.className = isLlm ? 'pill mono' : 'pill mono muted';
        badge.style.borderColor = isLlm ? 'rgba(22,163,74,0.55)' : '';
        badge.style.color = isLlm ? '#16a34a' : '';
      }
      if (wrap) {
        const items = [
          `${summary.industry || 'general'}`,
          `URIs ${summary.http_uri_count || 0}`,
          `SQL ${summary.sql_query_count || 0}`,
          `Procs ${summary.process_count || 0}`,
          `Cloud ${summary.cloud_op_count || 0}`,
          `Episodes ${summary.episode_count || 0}`,
          `Payloads ${summary.attack_payload_count || 0}`,
        ];
        wrap.innerHTML = items.map((s) => `<span class="pill mono" style="font-size:11px;">${escapeHtml(s)}</span>`).join('');
      }
    }

    function renderPlanEditor(planObj, summary) {
      const ta = $('live-plan-json');
      if (ta) {
        ta.value = planObj ? JSON.stringify(planObj, null, 2) : '';
      }
      renderPlanSummary(summary || null);
    }

    async function generateTelemetryPlanUI() {
      const input = ($('arch-input').value || '').trim();
      if (!input && !state.architecture) {
        showLiveMsg(false, t('live.err_empty_arch'));
        return;
      }
      const genBtn = $('btn-live-plan-gen');
      if (genBtn) genBtn.disabled = true;
      try {
        const useLlm = Boolean($('use-llm') ? $('use-llm').checked : true);
        const body = {
          content: input,
          format: $('input-format').value || 'auto',
          architecture: null,
          use_llm: useLlm,
          lang: state.lang || 'en',
        };
        showLiveMsg(true, 'Generating TelemetryPlan...');
        const res = await apiJson('/api/v1/telemetry-plan/generate', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        state.telemetryPlan = res.telemetry_plan || null;
        state.telemetryPlanArchName = res.architecture_name || null;
        fetchedLivePlan = true;
        renderPlanEditor(state.telemetryPlan, res.summary);
        showLiveMsg(true, t('live.plan_generated', { source: res.source || 'fallback' }));
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (genBtn) genBtn.disabled = false;
      }
    }


    async function loadSiemDeploymentPlan() {
      const badge = $('live-siem-plan-badge');
      const rat = $('live-siem-plan-rationale');
      const provBtn = $('btn-live-provision-siem');
      const tbody = $('live-siem-policy-body');
      const content = ($('arch-input') && $('arch-input').value.trim()) || '';
      if (!content && !state.architecture) return;
      try {
        const res = await apiJson('/api/v1/live/siem-plan', {
          method: 'POST',
          body: JSON.stringify({
            content: content || null,
            format: ($('input-format') && $('input-format').value) || 'auto',
            architecture: content ? null : state.architecture,
            siem_vendor: 'wazuh',
            lang: state.lang || 'ko',
          }),
        });
        if (badge && res.siem_server) {
          badge.textContent = res.has_siem_in_topology
            ? `#000 ${res.siem_server.id} (${res.siem_server.zone} · ${res.siem_server.ip_address})`
            : `No SIEM — Recommend ${res.siem_server.zone} (${res.siem_server.ip_address})`;
        }
        if (rat) rat.textContent = res.rationale || '';
        if (provBtn) provBtn.classList.toggle('hidden', Boolean(res.has_siem_in_topology));
        if (tbody) {
          const rows = (res.network_policies || []).map((p) => {
            const ports = (p.ports && p.ports.length) ? `${p.protocol} ${p.ports.join(',')}` : p.protocol;
            const srcAssets = Array.isArray(p.source_assets) ? p.source_assets.slice(0, 4).join(', ') : '';
            const extra = Array.isArray(p.source_assets) && p.source_assets.length > 4 ? ` +${p.source_assets.length - 4}` : '';
            return `<tr><td class="mono">${escapeHtml(p.source_zone)} <span class="muted">(${escapeHtml(srcAssets + extra)})</span></td><td class="mono">${escapeHtml(p.destination)}</td><td class="mono">${escapeHtml(ports)}</td><td>${escapeHtml(p.rule_note || '')}<div class="muted mono" style="font-size:10.5px;">${escapeHtml(p.encryption || '')}</div></td></tr>`;
          });
          tbody.innerHTML = rows.join('');
        }
      } catch (err) {
        if (rat) rat.textContent = err.message || String(err);
      }
    }

    async function provisionSiemInTopology() {
      const content = ($('arch-input') && $('arch-input').value.trim()) || '';
      if (!content && !state.architecture) return;
      const btn = $('btn-live-provision-siem');
      if (btn) btn.disabled = true;
      try {
        const res = await apiJson('/api/v1/live/siem-provision', {
          method: 'POST',
          body: JSON.stringify({
            content: content || null,
            format: ($('input-format') && $('input-format').value) || 'auto',
            architecture: content ? null : state.architecture,
            siem_vendor: 'wazuh',
            lang: state.lang || 'ko',
          }),
        });
        if ($('input-format')) $('input-format').value = 'topology';
        if ($('arch-input') && res.yaml) $('arch-input').value = res.yaml;
        if (res.architecture && typeof ctx.onArchitectureLoaded === 'function') {
          ctx.onArchitectureLoaded(res.architecture);
        }
        await loadSiemDeploymentPlan();
        showLiveMsg(true, t('live.siem_provisioned'));
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function onViewActivated() {
      syncSinkFields();
      syncScenarioOptions();
      loadSiemDeploymentPlan();
      loadAarHistory();
      pollLiveStatus().then(() => {
        if (lastStatus && lastStatus.running) startPolling();
      });
    }

    function onViewDeactivated() {
      stopPolling();
    }

    function refreshLanguage() {
      loadSiemDeploymentPlan();
      if (lastStatus) {
        renderLiveStatus(lastStatus);
      }
    }

    return {
      wireLiveLab,
      syncScenarioOptions,
      onViewActivated,
      onViewDeactivated,
      pollLiveStatus,
      refreshLanguage,
    };
  };
})(window);
