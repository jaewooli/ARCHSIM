/* ArchSim SIEM Real-Time / Burst Replay Modal (Syslog UDP/TCP, Splunk HEC, OpenSearch). */
(function (global) {
  'use strict';

  global.createArchSimReplayModal = function createArchSimReplayModal(ctx) {
    const { state, $, t, escapeHtml, apiJson, buildScalePayload } = ctx;

    let activeSinkTab = 'syslog';

    function selectReplayTab(tab) {
      activeSinkTab = (tab === 'splunk' || tab === 'opensearch') ? tab : 'syslog';
      document.querySelectorAll('.llm-mode-tab[data-replay-tab]').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-replay-tab') === activeSinkTab);
      });
      $('replay-pane-syslog').classList.toggle('hidden', activeSinkTab !== 'syslog');
      $('replay-pane-splunk').classList.toggle('hidden', activeSinkTab !== 'splunk');
      $('replay-pane-opensearch').classList.toggle('hidden', activeSinkTab !== 'opensearch');
      const resEl = $('replay-result');
      if (resEl) resEl.classList.add('hidden');
      const prevEl = $('replay-preview-box');
      if (prevEl) prevEl.classList.add('hidden');
    }

    function openReplayModal() {
      $('replay-modal').classList.remove('hidden');
      const resEl = $('replay-result');
      if (resEl) {
        resEl.classList.add('hidden');
        resEl.textContent = '';
      }
      const prevEl = $('replay-preview-box');
      if (prevEl) {
        prevEl.classList.add('hidden');
        prevEl.textContent = '';
      }
      // Populate safe example placeholders dynamically (keeps index.html free of literal http(s)://)
      const splunkUrlEl = $('replay-splunk-url');
      if (splunkUrlEl && !splunkUrlEl.placeholder) {
        splunkUrlEl.placeholder = ['https:', '//splunk.local:8088/services/collector/event'].join('');
      }
      const osUrlEl = $('replay-os-url');
      if (osUrlEl && !osUrlEl.placeholder) {
        osUrlEl.placeholder = ['https:', '//opensearch.local:9200'].join('');
      }
      selectReplayTab(activeSinkTab);
    }

    function closeReplayModal() {
      $('replay-modal').classList.add('hidden');
    }

    function showReplayResult(ok, htmlText) {
      const el = $('replay-result');
      el.innerHTML = htmlText;
      el.classList.remove('hidden', 'ok', 'err');
      el.classList.add(ok ? 'ok' : 'err');
    }

    async function executeSiemReplay() {
      const content = $('arch-input').value.trim();
      if (!content) {
        showReplayResult(false, escapeHtml(t('err.no_arch')));
        return;
      }

      const maxEvents = Math.max(1, Math.min(50000, parseInt($('replay-max-events').value || '500', 10) || 500));
      const batchSize = Math.max(1, Math.min(1000, parseInt($('replay-batch-size').value || '100', 10) || 100));
      const speedRaw = parseFloat(($('replay-speed') && $('replay-speed').value) || '0');
      const speed = Number.isFinite(speedRaw) && speedRaw >= 0 ? Math.min(1000, speedRaw) : 0.0;
      const stripLabels = $('replay-strip-labels').checked;

      const body = {
        content,
        format: $('input-format').value,
        scale: buildScalePayload(),
        custom_scenarios_yaml: state.customScenarioYaml || null,
        use_llm: $('use-llm').checked,
        strip_labels: stripLabels,
        max_events: maxEvents,
        batch_size: batchSize,
        speed,
      };

      if (activeSinkTab === 'syslog') {
        const proto = $('replay-syslog-proto').value === 'tcp' ? 'syslog-tcp' : 'syslog-udp';
        const host = $('replay-syslog-host').value.trim();
        const port = parseInt($('replay-syslog-port').value || '514', 10) || 514;
        if (!host) {
          showReplayResult(false, escapeHtml(t('replay.err_host')));
          return;
        }
        body.sink_type = proto;
        body.host = host;
        body.port = port;
        const allowedWire = ['syslog', 'cef', 'wazuh_raw', 'nginx', 'firewall'];
        const selectedWire = $('replay-syslog-format').value;
        body.line_format = allowedWire.includes(selectedWire) ? selectedWire : 'syslog';
      } else if (activeSinkTab === 'splunk') {
        const url = $('replay-splunk-url').value.trim();
        const token = $('replay-splunk-token').value.trim();
        if (!url || !token) {
          showReplayResult(false, escapeHtml(t('replay.err_splunk')));
          return;
        }
        body.sink_type = 'splunk-hec';
        body.url = url;
        body.token = token;
        body.index = $('replay-splunk-index').value.trim() || 'main';
        body.sourcetype = $('replay-splunk-sourcetype').value.trim() || 'archsim:telemetry';
        body.export_format = $('replay-splunk-format').value || 'ocsf';
        body.verify_tls = $('replay-splunk-tls').checked;
      } else {
        const url = $('replay-os-url').value.trim();
        if (!url) {
          showReplayResult(false, escapeHtml(t('replay.err_os')));
          return;
        }
        body.sink_type = 'opensearch';
        body.url = url;
        body.index = $('replay-os-index').value.trim() || 'archsim-telemetry';
        const apiKey = $('replay-os-apikey').value.trim();
        const user = $('replay-os-user').value.trim();
        const pass = $('replay-os-pass').value;
        if (apiKey) {
          body.api_key = apiKey;
        } else if (user || pass) {
          body.username = user;
          body.password = pass;
        }
        body.export_format = $('replay-os-format').value || 'ocsf';
        body.verify_tls = $('replay-os-tls').checked;
      }

      const sendBtn = $('btn-replay-send');
      sendBtn.disabled = true;
      showReplayResult(true, escapeHtml(t('replay.sending')));

      try {
        const resp = await apiJson('/api/v1/replay', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        const rep = resp.report || {};
        const ok = Boolean(resp.ok);
        const kb = ((rep.bytes_sent || 0) / 1024).toFixed(1);
        const lines = [
          `<strong>${escapeHtml(ok ? t('replay.ok_title') : t('replay.partial_title'))}</strong>`,
          `<div class="mono" style="margin-top:4px">${escapeHtml(rep.sink_type || body.sink_type)} → ${escapeHtml(rep.target || '')}</div>`,
          `<div class="mono" style="margin-top:4px">${escapeHtml(t('replay.stats', {
            sent: rep.events_sent || 0,
            failed: rep.failed_events || 0,
            batches: rep.batches_sent || 0,
            kb,
            sec: rep.elapsed_seconds != null ? rep.elapsed_seconds : 0,
          }))}</div>`,
        ];
        if (Array.isArray(rep.errors) && rep.errors.length > 0) {
          lines.push(`<div class="mono" style="margin-top:4px">${escapeHtml(rep.errors.join(' | '))}</div>`);
        }
        showReplayResult(ok, lines.join(''));
      } catch (err) {
        showReplayResult(false, escapeHtml(err.message || String(err)));
      } finally {
        sendBtn.disabled = false;
      }
    }

    async function previewReplayFormat() {
      const prevEl = $('replay-preview-box');
      if (!prevEl) return;
      const content = $('arch-input').value.trim();
      if (!content) {
        prevEl.classList.remove('hidden');
        prevEl.textContent = t('err.no_arch');
        return;
      }
      let fmt = 'wazuh_raw';
      if (activeSinkTab === 'syslog') {
        fmt = $('replay-syslog-format').value || 'wazuh_raw';
      } else if (activeSinkTab === 'splunk') {
        fmt = $('replay-splunk-format').value || 'ocsf';
      } else {
        fmt = $('replay-os-format').value || 'ocsf';
      }
      const btn = $('btn-replay-preview');
      if (btn) btn.disabled = true;
      prevEl.classList.remove('hidden');
      prevEl.textContent = t('preview.loading');
      try {
        const resp = await apiJson('/api/v1/export/preview', {
          method: 'POST',
          body: JSON.stringify({
            content,
            format: $('input-format').value,
            scale: buildScalePayload(),
            custom_scenarios_yaml: state.customScenarioYaml || null,
            export_format: fmt,
            strip_labels: $('replay-strip-labels').checked,
            sample_count: 3,
            use_llm: false,
          }),
        });
        const header = `# ${resp.format} (${resp.extension}) · ${resp.sample_count} samples · strip_labels=${resp.strip_labels}\n`;
        prevEl.textContent = header + (resp.preview_text || '');
      } catch (err) {
        prevEl.textContent = err.message || String(err);
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    return {
      selectReplayTab,
      openReplayModal,
      closeReplayModal,
      executeSiemReplay,
      previewReplayFormat,
    };
  };
})(window);
