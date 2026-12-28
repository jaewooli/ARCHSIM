/* ArchSim Live Continuous SIEM Lab (V2 Roadmap #9). */
(function (global) {
  'use strict';

  global.createArchSimLiveLab = function createArchSimLiveLab(ctx) {
    const { state, $, t, escapeHtml, apiJson, buildScalePayload } = ctx;

    let pollTimer = null;
    let lastStatus = null;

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

    function syncScenarioOptions() {
      const sel = $('live-inject-scenario');
      if (!sel) return;
      const prev = sel.value;
      const opts = [];
      if (state.customScenarioId) {
        opts.push(`<option value="${escapeHtml(state.customScenarioId)}">[Custom] ${escapeHtml(state.customScenarioId)}</option>`);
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
        stateKpi.textContent = running ? 'LIVE' : 'STOPPED';
        stateKpi.style.color = running ? '#16a34a' : 'var(--text-muted)';
      }
      const hostsKpi = $('live-kpi-hosts');
      if (hostsKpi) hostsKpi.textContent = String((st && st.virtual_host_count) || 0);
      const sentKpi = $('live-kpi-sent');
      if (sentKpi) sentKpi.textContent = String((st && st.events_sent) || 0);
      const epsKpi = $('live-kpi-eps');
      if (epsKpi) epsKpi.textContent = `${(st && st.events_per_second) || 0}/s`;
      const errKpi = $('live-kpi-errors');
      if (errKpi) errKpi.textContent = String((st && st.failed_events) || 0);

      const startBtn = $('btn-live-start');
      const stopBtn = $('btn-live-stop');
      const injectBtn = $('btn-live-inject');
      if (startBtn) startBtn.disabled = running;
      if (stopBtn) stopBtn.disabled = !running;
      if (injectBtn) injectBtn.disabled = !running;

      if (st && st.last_error) {
        showLiveMsg(false, st.last_error);
      } else if (running) {
        const msgEl = $('live-status-msg');
        if (msgEl && msgEl.classList.contains('err')) {
          showLiveMsg(true, '');
        }
      }

      // Virtual host / enrolled Wazuh agent chips
      const hostWrap = $('live-hosts-chips');
      if (hostWrap) {
        const va = st && st.virtual_agents;
        if (va && Array.isArray(va.agents) && va.agents.length > 0) {
          hostWrap.innerHTML = va.agents
            .slice(0, 30)
            .map(
              (a) =>
                `<span class="pill mono" style="border-color:rgba(22,163,74,0.45);" title="Wazuh Agent #${escapeHtml(a.id)} · ${escapeHtml(a.os)} · ${escapeHtml(a.ip)}">` +
                `#${escapeHtml(a.id)} ${escapeHtml(a.name)} (${escapeHtml(a.ip)})</span>`
            )
            .join('');
        } else {
          const hosts = (st && st.virtual_hosts) || [];
          if (hosts.length === 0) {
            hostWrap.innerHTML = `<span class="muted">${escapeHtml(t('live.no_hosts'))}</span>`;
          } else {
            hostWrap.innerHTML = hosts
              .slice(0, 24)
              .map(
                (h) =>
                  `<span class="pill mono" title="${escapeHtml(h.type)} · ${escapeHtml(h.fqdn)}">${escapeHtml(h.instance_id)} (${escapeHtml(h.ip)})</span>`
              )
              .join('');
          }
        }
      }

      // Wazuh snippet
      const snippetEl = $('live-wazuh-snippet');
      if (snippetEl && st && st.wazuh_setup) {
        snippetEl.textContent =
          `# Wazuh Manager ossec.conf (Remote Syslog)\n${st.wazuh_setup.ossec_remote_xml}\n\n` +
          `# Wazuh Active Response / SOAR Webhook\n${st.wazuh_setup.active_response_curl}`;
      }

      // Injections list
      const injWrap = $('live-inject-list');
      if (injWrap) {
        const injections = (st && st.injections) || [];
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

      // Active Response rules list
      const arWrap = $('live-ar-list');
      if (arWrap) {
        const ar = (st && st.active_responses) || {};
        const allRules = []
          .concat(ar.blocked_ips || [])
          .concat(ar.isolated_hosts || [])
          .concat(ar.locked_users || []);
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

      // Live feed table
      const tbody = $('live-feed-body');
      if (tbody) {
        const recent = (st && st.recent_events) || [];
        if (recent.length === 0) {
          tbody.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center;">${escapeHtml(t('live.no_events'))}</td></tr>`;
        } else {
          tbody.innerHTML = recent
            .map((ev) => {
              const shortTs = String(ev.timestamp || '').slice(11, 23);
              const badgeAr = ev.active_response_action
                ? ` <span class="mono" style="color:#16a34a;font-weight:600;">[SOAR:${escapeHtml(ev.active_response_action)}]</span>`
                : '';
              return (
                `<tr>` +
                `<td class="mono">${escapeHtml(shortTs)}</td>` +
                `<td class="mono">${escapeHtml(ev.hostname || ev.dst_component)}</td>` +
                `<td class="mono">${escapeHtml(ev.log_source)}</td>` +
                `<td class="mono">${escapeHtml(ev.username)}</td>` +
                `<td class="mono">${escapeHtml(ev.src_ip)}</td>` +
                `<td>${escapeHtml(ev.event_type)}${badgeAr}</td>` +
                `<td class="mono">${escapeHtml(ev.outcome)}</td>` +
                `</tr>`
              );
            })
            .join('');
        }
      }
    }

    async function pollLiveStatus() {
      try {
        const st = await apiJson('/api/v1/live/status');
        renderLiveStatus(st);
        if (!st.running && pollTimer !== null) {
          stopPolling();
        }
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    function startPolling() {
      if (pollTimer !== null) return;
      pollTimer = setInterval(() => {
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
        use_llm: false,
        sink_type: sinkType,
        speed: parseFloat($('live-speed').value || '1') || 1.0,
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
        body.max_agents = parseInt($('live-wa-max-agents').value || '30', 10) || 30;
        body.agent_groups = $('live-wa-groups').value.trim() || 'archsim';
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
      }
    }

    async function stopLiveSession() {
      try {
        stopPolling();
        const st = await apiJson('/api/v1/live/stop', { method: 'POST' });
        renderLiveStatus(st);
        showLiveMsg(true, t('live.stopped'));
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
      }
    }

    async function injectLiveAttack() {
      const scenarioId = $('live-inject-scenario').value;
      if (!scenarioId) return;
      const timeScale = parseFloat($('live-inject-timescale').value || '1') || 1.0;
      try {
        const resp = await apiJson('/api/v1/live/inject', {
          method: 'POST',
          body: JSON.stringify({
            scenario_id: scenarioId,
            time_scale: timeScale,
            custom_scenarios_yaml: state.customScenarioYaml || null,
          }),
        });
        showLiveMsg(true, `Injected ${resp.injection.scenario_id} (#${resp.injection.seed}, ${resp.injection.total_steps} steps)`);
        pollLiveStatus();
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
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
      try {
        const ak = await apiJson('/api/v1/live/answer-key');
        box.classList.remove('hidden');
        box.textContent = JSON.stringify(ak, null, 2);
      } catch (err) {
        showLiveMsg(false, err.message || String(err));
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

    function wireLiveLab() {
      syncSinkFields();
      syncScenarioOptions();
      $('live-sink-type').addEventListener('change', syncSinkFields);
      $('btn-live-start').addEventListener('click', startLiveSession);
      $('btn-live-stop').addEventListener('click', stopLiveSession);
      $('btn-live-inject').addEventListener('click', injectLiveAttack);
      $('btn-live-ar-apply').addEventListener('click', applyActiveResponse);
      $('btn-live-answer-key').addEventListener('click', loadAnswerKey);
      $('btn-live-wa-test').addEventListener('click', testWazuhAgentConnection);
    }

    function onViewActivated() {
      syncSinkFields();
      syncScenarioOptions();
      pollLiveStatus().then(() => {
        if (lastStatus && lastStatus.running) startPolling();
      });
    }

    function onViewDeactivated() {
      stopPolling();
    }

    return {
      wireLiveLab,
      syncScenarioOptions,
      onViewActivated,
      onViewDeactivated,
      pollLiveStatus,
    };
  };
})(window);
