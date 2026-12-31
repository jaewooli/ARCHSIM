/* ArchSim Dashboard View Renderer (KPIs, Severity Strip, Activity Feed, Cohorts & Log Sources) */
(function (global) {
  'use strict';

  global.createArchSimDashboard = function createArchSimDashboard(ctx) {
    const { state, $, t, escapeHtml, switchView, renderTimeline, renderEventTable, selectEventByIndex } = ctx;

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
        const zones = new Set(comps.map((item) => item.zone));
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
          const qCount = Array.isArray(state.queuedCustomScenarios)
            ? state.queuedCustomScenarios.filter((it) => it && it.yaml && it.yaml.trim() !== (state.customScenarioYaml || '').trim()).length
            : 0;
          const qSuffix = qCount > 0 ? ` +${qCount}` : '';
          scText = state.lang === 'ko' ? `[커스텀] ${customTitle}${qSuffix}` : `[Custom] ${customTitle}${qSuffix}`;
        } else if (state.selectedScenarios && state.selectedScenarios.size > 0) {
          const ids = Array.from(state.selectedScenarios);
          const catMap = (state.catalog && state.catalog.attack_scenarios) || {};
          const names = ids.map((id) => {
            const found = Array.isArray(catMap) ? catMap.find((s) => s.id === id) : catMap[id];
            return found ? (found.name || id) : id;
          });
          scText = names.length === 1
            ? names[0]
            : (state.lang === 'ko' ? `${names[0]} 외 ${names.length - 1}건` : `${names[0]} +${names.length - 1}`);
        } else if (camps.length > 0) {
          const uniq = Array.from(new Set(camps.map((camp) => camp.scenario_name || camp.scenario_id).filter(Boolean)));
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
          switchView('events');
          renderTimeline();
          renderEventTable();
          if (typeof selectEventByIndex === 'function') {
            selectEventByIndex(idx);
          } else {
            state.selectedEventIdx = idx;
            const ev = state.events[idx];
            $('event-detail-pre').textContent = ev ? ev.rawDisplay : '';
          }
        });
      });
    }

    function renderCohortAndSourceBars(animate = false) {
      const cohortsEl = $('actor-cohorts');
      const cohorts = state.cohorts || [];
      if (cohorts.length === 0) {
        cohortsEl.innerHTML = `<p class="muted">${escapeHtml(t('dash.cohorts_empty'))}</p>`;
      } else {
        const maxCount = Math.max(1, ...cohorts.map((coh) => coh.count));
        cohortsEl.innerHTML = cohorts
          .slice()
          .sort((a, b) => b.count - a.count)
          .map((coh) => {
            const pct = Math.max(3, Math.round((coh.count / maxCount) * 100));
            return `
              <div class="bar-row">
                <div class="bar-meta">
                  <span>${escapeHtml(coh.display_name)} <span class="muted">(${escapeHtml(coh.nature)})</span></span>
                  <strong class="mono">${coh.count} (${Math.round(coh.ratio * 100)}%)</strong>
                </div>
                <div class="bar-track"><div class="bar-fill nature-${escapeHtml(coh.nature)}" data-target-w="${pct}%" style="width:${animate ? '0%' : `${pct}%`}"></div></div>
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

    return {
      animateCountUp,
      updateKPIs,
      renderSeverityStrip,
      renderActivityFeed,
      renderCohortAndSourceBars,
    };
  };
})(window);
