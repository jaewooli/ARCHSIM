(function (global) {
  'use strict';

  global.createArchSimAuditView = function createArchSimAuditView(ctx) {
    const { state, $, t, escapeHtml, apiJson } = ctx;

    let lastReport = null;
    let lastBenchReport = null;
    let lastContentKey = null;
    let activeSevFilter = 'all';

    function sevColor(sev) {
      const s = String(sev || '').toLowerCase();
      if (s === 'critical') return '#dc2626';
      if (s === 'high') return '#ea580c';
      if (s === 'medium') return '#d97706';
      if (s === 'low') return '#2563eb';
      return 'var(--text-muted)';
    }

    function showStatus(ok, text) {
      const el = $('audit-status-msg');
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

    function renderFindings(findings) {
      const tbody = $('audit-findings-body');
      if (!tbody) return;
      const filtered = (findings || []).filter(
        (f) => activeSevFilter === 'all' || String(f.severity || '').toLowerCase() === activeSevFilter
      );
      if (filtered.length === 0) {
        tbody.innerHTML =
          `<tr><td colspan="4" class="muted" style="text-align:center;">` +
          `${escapeHtml(t('audit.no_findings'))}</td></tr>`;
        return;
      }
      tbody.innerHTML = filtered
        .map((f) => {
          const sev = String(f.severity || 'info').toUpperCase();
          const color = sevColor(f.severity);
          const mitre = Array.isArray(f.mitre_techniques) && f.mitre_techniques.length > 0
            ? f.mitre_techniques
                .map((m) => `<span class="pill mono" style="font-size:10px;padding:1px 6px;">${escapeHtml(m)}</span>`)
                .join(' ')
            : '';
          const snippetHtml = f.fix_snippet
            ? `<details style="margin-top:6px;">` +
              `<summary style="cursor:pointer;font-size:11px;color:var(--accent);font-weight:600;">${escapeHtml(t('audit.suggested_fix'))}</summary>` +
              `<pre class="mono" style="margin:6px 0 0;padding:8px;border-radius:6px;border:1px solid var(--border);background:var(--bg-subtle, rgba(0,0,0,0.04));font-size:11px;overflow:auto;white-space:pre-wrap;">${escapeHtml(f.fix_snippet)}</pre>` +
              `</details>`
            : '';
          return (
            `<tr>` +
            `<td style="vertical-align:top;"><span class="mono" style="font-weight:700;color:${color};">${escapeHtml(sev)}</span></td>` +
            `<td class="mono" style="vertical-align:top;white-space:nowrap;">${escapeHtml(f.rule_id)}</td>` +
            `<td class="mono" style="vertical-align:top;">${escapeHtml(f.target)}</td>` +
            `<td style="vertical-align:top;">` +
            `<div style="font-weight:600;">${escapeHtml(f.title)}</div>` +
            `<div class="muted" style="font-size:12px;margin-top:2px;">${escapeHtml(f.description)}</div>` +
            `<div style="font-size:12px;margin-top:4px;"><strong>${escapeHtml(t('audit.remediation'))}:</strong> ${escapeHtml(f.remediation)}</div>` +
            (mitre ? `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;">${mitre}</div>` : '') +
            snippetHtml +
            `</td>` +
            `</tr>`
          );
        })
        .join('');
    }

    function renderReport(report) {
      lastReport = report;
      const passed = Boolean(report && report.passed);
      const summary = (report && report.summary) || {};
      const navBadge = $('nav-badge-audit');
      if (navBadge) {
        navBadge.textContent = passed ? 'PASS' : 'FAIL';
        navBadge.style.background = passed ? 'rgba(22, 163, 74, 0.2)' : 'rgba(220, 38, 38, 0.18)';
        navBadge.style.color = passed ? '#16a34a' : '#dc2626';
      }

      const gateBadge = $('audit-gate-badge');
      if (gateBadge) {
        gateBadge.textContent = passed ? 'PASSED' : 'FAILED';
        gateBadge.style.color = passed ? '#16a34a' : '#dc2626';
      }

      const risk = Number((report && report.risk_score) || 0);
      const riskEl = $('audit-kpi-risk');
      if (riskEl) {
        riskEl.textContent = `${risk}/100`;
        riskEl.style.color = risk >= 60 ? '#dc2626' : risk >= 30 ? '#d97706' : '#16a34a';
      }
      const critEl = $('audit-kpi-crit');
      if (critEl) critEl.textContent = String((summary.critical || 0) + (summary.high || 0));
      const medEl = $('audit-kpi-med');
      if (medEl) medEl.textContent = String((summary.medium || 0) + (summary.low || 0));
      const paths = (report && report.attack_paths) || [];
      const pathsEl = $('audit-kpi-paths');
      if (pathsEl) pathsEl.textContent = String(paths.length);

      const copyBtn = $('btn-audit-copy-md');
      const dlBtn = $('btn-audit-dl-sarif');
      const toggleBtn = $('btn-audit-toggle-md');
      if (copyBtn) copyBtn.disabled = !(report && report.markdown);
      if (dlBtn) dlBtn.disabled = !(report && report.sarif);
      if (toggleBtn) toggleBtn.disabled = !(report && report.markdown);

      const mdBox = $('audit-md-preview');
      if (mdBox) {
        mdBox.textContent = (report && report.markdown) || '';
      }

      const llmCard = $('audit-llm-card');
      const llmBody = $('audit-llm-body');
      if (llmCard && llmBody) {
        if (report && report.llm_review) {
          llmCard.classList.remove('hidden');
          llmBody.textContent = report.llm_review;
        } else {
          llmCard.classList.add('hidden');
          llmBody.textContent = '';
        }
      }

      const pathsList = $('audit-paths-list');
      if (pathsList) {
        if (paths.length === 0) {
          pathsList.innerHTML = `<span class="muted">${escapeHtml(t('audit.no_paths'))}</span>`;
        } else {
          pathsList.innerHTML = paths
            .map((p) => {
              const chain = Array.isArray(p.hops) ? p.hops.join(' → ') : `${p.entrypoint} → ${p.target}`;
              const ports = Array.isArray(p.ports) && p.ports.length > 0 ? p.ports.join(', ') : 'n/a';
              const crown = p.is_crown_jewel
                ? ` <span class="pill" style="border-color:rgba(220,38,38,0.45);color:#dc2626;font-size:10px;">Crown Jewel</span>`
                : '';
              const rColor = p.risk_score >= 80 ? '#dc2626' : p.risk_score >= 55 ? '#d97706' : '#16a34a';
              return (
                `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 10px;border:1px solid var(--border);border-radius:8px;margin-bottom:6px;flex-wrap:wrap;">` +
                `<div class="mono" style="font-size:12px;">${escapeHtml(chain)}${crown}</div>` +
                `<div style="display:flex;align-items:center;gap:6px;">` +
                `<span class="pill mono" style="font-size:10px;">ports: ${escapeHtml(ports)}</span>` +
                `<span class="mono" style="font-size:11px;font-weight:700;color:${rColor};">risk ${escapeHtml(p.risk_score)}</span>` +
                `</div></div>`
              );
            })
            .join('');
        }
      }

      renderFindings((report && report.findings) || []);
    }

    async function runAudit(autoTriggered = false) {
      const archEl = $('arch-input');
      const content = archEl ? archEl.value.trim() : '';
      if (!content) {
        if (!autoTriggered) showStatus(false, t('err.no_arch'));
        return;
      }
      const fmtEl = $('input-format');
      const failOnEl = $('audit-fail-on');
      const llmEl = $('audit-use-llm');
      const btn = $('btn-audit-run');
      if (btn) btn.disabled = true;

      const useLlm = Boolean(llmEl && llmEl.checked);
      const body = {
        content,
        format: fmtEl ? fmtEl.value : 'auto',
        fail_on: failOnEl ? failOnEl.value : 'high',
        output_format: 'json',
        include_markdown: true,
        include_sarif: true,
        use_llm: Boolean(useLlm && (!autoTriggered || !lastReport)),
        artifact_uri: (state.architecture && state.architecture.name) || 'architecture',
      };
      const contentKey = `${body.format}|${body.fail_on}|${useLlm}|${content}`;
      showStatus(true, t('audit.running'));
      try {
        const res = await apiJson('/api/v1/audit', {
          method: 'POST',
          body: JSON.stringify(body),
        });
        lastContentKey = contentKey;
        renderReport(res);
        showStatus(
          Boolean(res.passed),
          t(res.passed ? 'audit.done_pass' : 'audit.done_fail', {
            score: res.risk_score,
            total: (res.summary && res.summary.total) || 0,
          })
        );
      } catch (err) {
        showStatus(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function copyMarkdown() {
      if (!lastReport || !lastReport.markdown) return;
      try {
        const ok = global.ArchSimUtils
          ? await global.ArchSimUtils.copyToClipboard(lastReport.markdown)
          : false;
        if (!ok) throw new Error('Clipboard unavailable');
        showStatus(true, t('audit.copied_md'));
      } catch (err) {
        showStatus(false, err.message || String(err));
      }
    }

    function downloadSarif() {
      if (!lastReport || !lastReport.sarif) return;
      const rawName = String(lastReport.architecture_name || 'architecture')
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, '-');
      const fname = `${rawName || 'architecture'}.archsim.sarif`;
      const jsonText = JSON.stringify(lastReport.sarif, null, 2);
      if (global.ArchSimUtils) {
        global.ArchSimUtils.downloadTextFile(fname, jsonText, 'application/json');
      }
      showStatus(true, t('audit.downloaded_sarif'));
    }

    function toggleMarkdownPreview() {
      const box = $('audit-md-preview');
      if (box) box.classList.toggle('hidden');
    }

    function renderBenchmark(report) {
      lastBenchReport = report || null;
      const sumEl = $('bench-summary');
      const tbody = $('bench-rules-body');
      if (!report || !tbody) return;
      if (sumEl) {
        const modeLabel = report.mode === 'sigma_yaml' ? 'Sigma YAML' : 'Emulated 12';
        sumEl.classList.remove('hidden');
        sumEl.innerHTML = [
          `<span class="pill mono" style="font-weight:700;">${escapeHtml(modeLabel)}</span>`,
          `<span class="pill mono" style="font-weight:700;">Coverage ${escapeHtml(report.rules_triggered)}/${escapeHtml(report.rules_evaluated)} (${escapeHtml(report.rule_coverage_pct)}%)</span>`,
          `<span class="pill mono">Mal. Det. ${escapeHtml(report.malicious_detection_rate_pct)}% (${escapeHtml(report.malicious_detected_events)}/${escapeHtml(report.malicious_events)})</span>`,
          `<span class="pill mono">Benign FPR ${escapeHtml(report.benign_fpr_pct)}%</span>`,
          `<span class="pill mono">${escapeHtml(Number(report.throughput_eps || 0).toLocaleString())} EPS</span>`,
        ].join('');
      }
      const rows = Array.isArray(report.per_rule) ? report.per_rule : [];
      if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="muted" style="text-align:center;">${escapeHtml(t('bench.empty'))}</td></tr>`;
        return;
      }
      tbody.innerHTML = rows
        .map((r) => {
          const hit = Boolean(r.matched);
          const color = hit ? '#16a34a' : '#d97706';
          return (
            `<tr>` +
            `<td class="mono" style="font-size:11.5px;">${escapeHtml(r.rule_id)}</td>` +
            `<td class="mono" style="font-size:11px;">${escapeHtml(r.source_framework)}</td>` +
            `<td>${escapeHtml(r.title)}</td>` +
            `<td class="mono">${escapeHtml(r.tp)}</td>` +
            `<td class="mono">${escapeHtml(r.fp)}</td>` +
            `<td class="mono" style="font-weight:700;color:${color};">${hit ? 'HIT' : 'NO-HIT'}</td>` +
            `</tr>`
          );
        })
        .join('');
    }

    async function runBenchmark() {
      const archEl = $('arch-input');
      const content = archEl ? archEl.value.trim() : '';
      if (!content) {
        showStatus(false, t('err.no_arch'));
        return;
      }
      const fmtEl = $('input-format');
      const scaleEl = $('bench-scale');
      const sigmaEl = $('bench-sigma-yaml');
      const sigmaYaml = sigmaEl ? sigmaEl.value.trim() : '';
      const btn = $('btn-bench-run');
      if (btn) btn.disabled = true;
      showStatus(true, t('bench.running'));
      try {
        const res = await apiJson('/api/v1/benchmark/rules-compat', {
          method: 'POST',
          body: JSON.stringify({
            content,
            format: fmtEl ? fmtEl.value : 'auto',
            scale_preset: scaleEl ? scaleEl.value : 'tiny',
            seed: 42,
            strip_labels: true,
            sigma_yaml: sigmaYaml || null,
          }),
        });
        renderBenchmark(res);
        showStatus(
          true,
          t('bench.done', {
            hit: res.rules_triggered,
            total: res.rules_evaluated,
            pct: res.rule_coverage_pct,
          })
        );
      } catch (err) {
        showStatus(false, err.message || String(err));
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function wireAuditView() {
      $('btn-audit-run').addEventListener('click', () => runAudit(false));
      if ($('btn-bench-run')) {
        $('btn-bench-run').addEventListener('click', runBenchmark);
      }
      $('btn-audit-copy-md').addEventListener('click', copyMarkdown);
      $('btn-audit-dl-sarif').addEventListener('click', downloadSarif);
      $('btn-audit-toggle-md').addEventListener('click', toggleMarkdownPreview);
      $('audit-fail-on').addEventListener('change', () => {
        if (lastReport) runAudit(false);
      });
      const filterWrap = $('audit-sev-filter');
      if (filterWrap) {
        filterWrap.querySelectorAll('button[data-sev]').forEach((btn) => {
          btn.addEventListener('click', () => {
            activeSevFilter = btn.getAttribute('data-sev') || 'all';
            filterWrap.querySelectorAll('button[data-sev]').forEach((b) => {
              b.classList.toggle('active', b === btn);
            });
            renderFindings((lastReport && lastReport.findings) || []);
          });
        });
      }
    }

    function onViewActivated() {
      const archEl = $('arch-input');
      const fmtEl = $('input-format');
      const failOnEl = $('audit-fail-on');
      const llmEl = $('audit-use-llm');
      const content = archEl ? archEl.value.trim() : '';
      const key = `${fmtEl ? fmtEl.value : 'auto'}|${failOnEl ? failOnEl.value : 'high'}|${Boolean(llmEl && llmEl.checked)}|${content}`;
      if (content && (!lastReport || lastContentKey !== key)) {
        runAudit(true);
      }
    }

    function refreshLanguage() {
      if (lastReport) {
        renderReport(lastReport);
      }
      if (lastBenchReport) {
        renderBenchmark(lastBenchReport);
      }
    }

    return {
      wireAuditView,
      onViewActivated,
      runAudit,
      refreshLanguage,
    };
  };
})(window);
