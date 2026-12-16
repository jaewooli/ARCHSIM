/* ArchSim MITRE ATT&CK tactic/technique heatmap & plain-language detail panel. */
(function (global) {
  'use strict';

  global.createArchSimMitre = function createArchSimMitre(ctx) {
    const { state, $, t, escapeHtml, TACTIC_ORDER, MITRE_TACTIC_LABELS, MITRE_TECHNIQUE_INFO } = ctx;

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

    return {
      getTacticLabel,
      getTechniqueInfo,
      renderMitreDetail,
      renderMitreHeatmap,
    };
  };
})(window);
