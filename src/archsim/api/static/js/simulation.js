(function (global) {
  'use strict';

  global.createArchSimSimulation = function createArchSimSimulation(ctx) {
    const {
      state, $, t, escapeHtml, MITRE_TACTIC_LABELS, MITRE_TECHNIQUE_INFO,
      getDeviceRoleStyle, getAssetTypeInfo, formatComponentLabel,
    } = ctx;
    const DEVICE_ROLE_STYLE = getDeviceRoleStyle();
    const fmtComp = (cid) => (formatComponentLabel ? formatComponentLabel(cid) : cid);
    const getCompDesc = (cid) => {
      if (!getAssetTypeInfo) return '';
      if (cid === 'external') return getAssetTypeInfo('external').desc;
      const comps = (state.architecture && state.architecture.components) || [];
      const found = comps.find((c) => c.id === cid);
      return found ? getAssetTypeInfo(found.type).desc : '';
    };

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

    const isKo = state.lang === 'ko';
    const lblTs = isKo ? '발생 시각' : 'Timestamp';
    const lblSc = isKo ? '시나리오' : 'Scenario';
    const lblAct = isKo ? '행위자' : 'Actor';
    const lblRoute = isKo ? '공격 경로' : 'Route';
    const lblAction = isKo ? '행위 · 결과' : 'Action';
    const lblSrc = isKo ? '로그 소스' : 'Log Source';

    const fmtMoveBadge = (mtype, isKo) => {
      const m = String(mtype || '');
      if (m === 'initial_access') return `<span class="badge" style="background:var(--amber-bg);color:var(--amber);border-color:var(--amber-border);">${isKo ? '초기 침투' : 'Initial Access'}</span>`;
      if (m === 'vertical_escalation') return `<span class="badge" style="background:var(--violet-bg);color:var(--violet);border-color:var(--violet-border);">${isKo ? '⬆ 수직 이동 (권한 상승)' : '⬆ Vertical PrivEsc'}</span>`;
      if (m === 'horizontal_lateral') return `<span class="badge" style="background:var(--accent-soft);color:var(--accent);border-color:var(--accent-border);">${isKo ? '➡ 수평 이동 (측면 이동)' : '➡ Horizontal Lateral'}</span>`;
      if (m === 'objective_impact') return `<span class="badge" style="background:var(--rose-bg);color:var(--rose);border-color:var(--rose-border);">${isKo ? '목표 달성 / 영향' : 'Objective Impact'}</span>`;
      if (m === 'defense_evasion') return `<span class="badge">${isKo ? '탐지 회피' : 'Defense Evasion'}</span>`;
      return '';
    };
    const lblMove = isKo ? '이동 유형 · 수단' : 'Movement';

    insp.innerHTML = `
      <div class="sim-insp-kv">
        <span class="muted">${lblTs}</span><strong class="mono">${escapeHtml(shortTs)} UTC</strong>
        <span class="muted">${lblSc}</span><strong>${escapeHtml(camp.scenario_name)} (${escapeHtml(camp.scenario_id)})</strong>
        <span class="muted">${lblAct}</span><span class="mono">${escapeHtml(camp.username)} (${escapeHtml(camp.actor_category)})</span>
        <span class="muted">${lblRoute}</span><strong class="mono">${escapeHtml(fmtComp(step.src_component))} (${escapeHtml(step.src_ip)}) → ${escapeHtml(fmtComp(step.dst_component))} (${escapeHtml(step.dst_ip || '-')})</strong>
        ${step.movement_type || step.movement_vector ? `<span class="muted">${lblMove}</span><span>${fmtMoveBadge(step.movement_type, isKo)} <span class="mono" style="font-size:11.5px;">${escapeHtml(step.movement_vector || '')}</span></span>` : ''}
        <span class="muted">MITRE</span><span><strong>${escapeHtml(tacticName)}</strong> · <span class="badge mono">${escapeHtml(step.mitre_technique || '-')}</span></span>
        <span class="muted">${lblAction}</span><span class="mono">${escapeHtml(step.action)} · <span class="pill pill-sev-${escapeHtml(step.severity)}">${escapeHtml(step.severity)}</span> · ${escapeHtml(step.outcome)}</span>
        <span class="muted">${lblSrc}</span><span class="mono">${escapeHtml(step.log_source)} (${escapeHtml(step.vendor)})</span>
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
          dst: fmtComp(step.dst_component),
          tactic: tacticName,
          tech: step.mitre_technique || '-',
          outcome: step.outcome,
        })
      )}`;
    }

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
          const tip = getCompDesc(h.id);
          return `${arrow}<span class="${cls}" title="${escapeHtml(tip)}">[${escapeHtml(roleTag)}] ${escapeHtml(fmtComp(h.id))}</span>`;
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
      const displaySeed = state.lastSelectedSeed !== null && state.lastSelectedSeed !== undefined
        ? state.lastSelectedSeed
        : ($('seed-input').value || 42);
      const planBadge = state.lastTelemetryPlanSource === 'llm' ? ' · AI Plan' : '';
      $('sim-kpi-scale-sub').textContent = sum
        ? `${sum.total_actors} actors (${sum.threat_actors} threat) · seed ${displaySeed}${planBadge}`
        : '—';
    }
    if ($('sim-kpi-fleet')) {
      const totalInst = (fleet && fleet.total_instances) || (state.architecture && state.architecture.components ? state.architecture.components.length : 0);
      const roles = (fleet && fleet.by_role) || {};
      $('sim-kpi-fleet').textContent = `${totalInst}`;
      $('sim-kpi-fleet-sub').textContent = `NET ${roles.network || 0} · SRV ${roles.workload || 0} · END ${roles.endpoint || 0} · DATA ${roles.data || 0} · SEC ${roles.security_identity || 0}`;
    }
    if ($('sim-kpi-campaigns')) {
      const nBreached = camps.filter((c) => c.campaign_outcome === 'breached' || !c.campaign_outcome).length;
      const nContained = camps.filter((c) => c.campaign_outcome === 'contained').length;
      const nBlocked = camps.filter((c) => c.campaign_outcome === 'blocked').length;
      $('sim-kpi-campaigns').textContent = String(camps.length);
      $('sim-kpi-campaigns-sub').textContent = sum
        ? (state.lang === 'ko'
            ? `침해 ${nBreached} · 중간차단 ${nContained} · 경계차단 ${nBlocked}`
            : `${nBreached} breached · ${nContained} contained · ${nBlocked} blocked`)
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

    const domainProfileEl = $('sim-domain-profile');
    if (domainProfileEl) {
      const dp = state.lastDomainProfile;
      if (dp && (dp.source === 'llm' || dp.service_summary || (dp.business_workflows && dp.business_workflows.length > 0))) {
        const isLlm = dp.source === 'llm';
        const badgeText = isLlm
          ? (state.lang === 'ko' ? '✨ AI 업무·트래픽 맥락 프로파일' : '✨ AI Business & Traffic Context')
          : (state.lang === 'ko' ? '규칙 최소 폴백 프로파일' : 'Thin Rule Fallback Profile');
        const wfChips = (dp.business_workflows || [])
          .slice(0, 5)
          .map((w) => `<span class="sim-cand-pill">${escapeHtml(w)}</span>`)
          .join('');
        const multEntries = Object.entries(dp.actor_weight_multipliers || {})
          .filter(([, v]) => Math.abs(Number(v) - 1.0) >= 0.05)
          .map(([k, v]) => `<span class="sim-cand-pill is-winner">${escapeHtml(k)} ×${escapeHtml(v)}</span>`)
          .join('');
        domainProfileEl.innerHTML =
          `<div class="sim-score-headline"><strong>${escapeHtml(badgeText)}</strong>` +
          `<span class="badge mono">${escapeHtml(dp.industry || 'general')} · ${escapeHtml(dp.business_model || 'general')} · ${escapeHtml(dp.corporate_domain || '')}</span></div>` +
          (dp.service_summary ? `<div class="muted" style="margin-top:4px;font-size:12px">${escapeHtml(dp.service_summary)}</div>` : '') +
          (wfChips ? `<div class="sim-score-pills" style="margin-top:6px">${wfChips}</div>` : '') +
          (multEntries ? `<div class="sim-score-pills" style="margin-top:4px">${multEntries}</div>` : '');
        domainProfileEl.classList.remove('hidden');
      } else {
        domainProfileEl.classList.add('hidden');
        domainProfileEl.innerHTML = '';
      }
    }

    const sel = $('sim-campaign-select');
    const chipsEl = $('sim-campaign-chips');
    const listEl = $('sim-storyboard-list');
    const badgeEl = $('sim-storyboard-badge');
    const scoreStrip = $('sim-score-strip');
    if (scoreStrip) {
      const rankList = state.lastSimRanking || [];
      const best = state.lastSimScore;
      if (best && rankList.length > 0) {
        const isKo = state.lang === 'ko';
        const metricLabels = {
          path_realism: isKo ? '자산 간 이동·정체 방지' : 'Cross-Node Hops',
          movement_and_causality: isKo ? '수직/수평·인과 연쇄' : 'Movement & Facts',
          vector_specificity: isKo ? '이동 수단 명시성' : 'Vector Clarity',
          triage_and_correlation: isKo ? '60초 트리아지·버스트' : 'Triage & Burst',
          objective_and_crown_jewel: isKo ? '핵심 자산 도달' : 'Crown Jewel',
          kill_chain_progression: isKo ? '킬체인 전개' : 'Kill-Chain',
          telemetry_visibility: isKo ? '로그 가시성' : 'Telemetry Tc',
          signal_realism: isKo ? '배경 현실성' : 'Signal Balance',
        };
        const gateText = best.gate_passed
          ? (isKo ? '✓ Hard Gate 통과' : '✓ Hard Gate PASS')
          : (isKo ? '✕ Hard Gate 탈락' : '✕ Hard Gate FAIL');
        const modeText = best.mode === 'hybrid_rubric_llm'
          ? (isKo ? `정량 30%(${best.rubric_score}) + LLM 심사 70%(${best.llm_judge_score})` : `Rubric 30%(${best.rubric_score}) + LLM Judge 70%(${best.llm_judge_score})`)
          : (isKo ? '정량 Rubric 100%' : 'Normalized Rubric 100%');
        const headline = isKo
          ? `${gateText} · Best-of-${rankList.length} 최고점 ${best.total}/100점 (${modeText})`
          : `${gateText} · Best-of-${rankList.length} Top ${best.total}/100 (${modeText})`;
        const metricChips = (best.metrics || [])
          .map((m) => {
            const lbl = metricLabels[m.key] || m.key;
            const pct = Math.round((m.raw_ratio || 0) * 100);
            const wt = Math.round((m.weight || 0) * 100);
            const wtLbl = isKo ? '가중치' : 'weight';
            return `<span class="sim-cand-pill" title="${escapeHtml(`${lbl} (${wtLbl} ${wt}%): ${m.explanation}`)}">${escapeHtml(lbl)} ${pct}% (${m.points}/${wt})</span>`;
          })
          .join('');
        const pills = rankList
          .map((c) => {
            const winCls = c.selected ? ' is-winner' : '';
            const stratLbl = isKo
              ? (c.strategy_label_ko || `seed ${c.seed}`)
              : (c.strategy_label_en || `seed ${c.seed}`);
            if (c.disqualified || (c.score && c.score.disqualified)) {
              return `<span class="sim-cand-pill" title="${escapeHtml((c.score && c.score.disqualification_reason) || '')}">#${c.rank} ${escapeHtml(stratLbl)}: DISQUALIFIED</span>`;
            }
            const mark = c.selected ? (isKo ? ' ✓ 선정' : ' ✓ Selected') : '';
            return `<span class="sim-cand-pill${winCls}" title="seed ${escapeHtml(c.seed)} · ${escapeHtml(c.campaigns || 0)} campaigns">#${c.rank} ${escapeHtml(stratLbl)}: ${escapeHtml(c.score.total)}/100${mark}</span>`;
          })
          .join('');
        const rationaleHtml = best.llm_rationale
          ? `<div class="muted" style="width:100%;font-size:11.5px;">LLM Judge: ${escapeHtml(best.llm_rationale)}</div>`
          : '';
        const critiquesHtml = Array.isArray(best.llm_critiques) && best.llm_critiques.length > 0
          ? `<ul class="muted" style="margin:2px 0 0 16px;padding:0;font-size:11.5px;">${best.llm_critiques.map((cr) => `<li>${escapeHtml(cr)}</li>`).join('')}</ul>`
          : '';
        scoreStrip.innerHTML =
          `<div style="display:flex;flex-direction:column;gap:6px;width:100%;">` +
            `<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">` +
              `<span class="sim-score-headline">${escapeHtml(headline)}</span>` +
              `<div class="sim-score-pills">${pills}</div>` +
            `</div>` +
            (metricChips ? `<div class="sim-score-pills">${metricChips}</div>` : '') +
            rationaleHtml +
            critiquesHtml +
          `</div>`;
        scoreStrip.classList.remove('hidden');
      } else {
        scoreStrip.classList.add('hidden');
        scoreStrip.innerHTML = '';
      }
    }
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
    const fmtOutcomeTag = (c) => {
      const oc = c.campaign_outcome || 'breached';
      const ctrl = c.defense_control ? `(${c.defense_control})` : '';
      if (oc === 'blocked') return state.lang === 'ko' ? `🛡차단${ctrl}` : `🛡BLK${ctrl}`;
      if (oc === 'contained') return state.lang === 'ko' ? `🟡중간차단${ctrl}` : `🟡STOP${ctrl}`;
      return state.lang === 'ko' ? '🔴침해' : '🔴HIT';
    };
    const fmtActorTag = (c) => {
      const who = (c.username && c.username !== 'anonymous') ? c.username : (c.src_ip || 'unknown');
      const hhmm = c.start_time ? c.start_time.slice(11, 16) : '';
      return hhmm ? `${who} · ${hhmm}` : who;
    };
    sel.innerHTML = camps
      .map((c, i) => `<option value="${i}">#${i + 1} [${escapeHtml(fmtOutcomeTag(c))}] ${escapeHtml(c.scenario_name)} · ${escapeHtml(fmtActorTag(c))} (${c.step_count})</option>`)
      .join('');
    sel.value = String(state.simCampaignIdx);

    if (chipsEl) {
      const sumStrip = $('sim-campaign-summary');
      const sumTxt = $('sim-campaign-summary-text');
      const distinctToggle = $('sim-camp-distinct-only');
      if (distinctToggle && !distinctToggle.dataset.wired) {
        distinctToggle.dataset.wired = '1';
        distinctToggle.addEventListener('change', () => renderSimulationStudio());
      }
      const uniqueScenarios = new Set(camps.map((c) => c.scenario_id)).size;
      const nBreached = camps.filter((c) => c.campaign_outcome === 'breached' || !c.campaign_outcome).length;
      const nContained = camps.filter((c) => c.campaign_outcome === 'contained').length;
      const nBlocked = camps.filter((c) => c.campaign_outcome === 'blocked').length;
      if (sumStrip && sumTxt) {
        sumStrip.classList.remove('hidden');
        sumTxt.textContent = state.lang === 'ko'
          ? `고유 시나리오 ${uniqueScenarios}종 · 총 ${camps.length}회 실행 (침해 ${nBreached} · 중간차단 ${nContained} · 경계차단 ${nBlocked})`
          : `${uniqueScenarios} unique scenario(s) · ${camps.length} total run(s) (${nBreached} breached · ${nContained} contained · ${nBlocked} blocked)`;
      }
      const groupDistinct = Boolean(distinctToggle && distinctToggle.checked);
      const visibleItems = [];
      const seenKeys = new Set();
      camps.forEach((c, i) => {
        if (groupDistinct) {
          const gKey = `${c.scenario_id}|${c.campaign_outcome || 'breached'}`;
          if (seenKeys.has(gKey) && i !== state.simCampaignIdx) return;
          seenKeys.add(gKey);
        }
        visibleItems.push({ c, i });
      });
      chipsEl.innerHTML = visibleItems
        .map(({ c, i }) => {
          const shortName = (c.scenario_name || '').length > 24 ? `${c.scenario_name.slice(0, 23)}…` : (c.scenario_name || '');
          return `<button type="button" class="sim-campaign-chip${i === state.simCampaignIdx ? ' active' : ''}" data-camp-idx="${i}" title="${escapeHtml(`${c.scenario_name} [${fmtOutcomeTag(c)}]${c.defense_reason ? ` — ${c.defense_reason}` : ''} — ${c.username} (${c.src_ip})`)}">#${i + 1} ${escapeHtml(fmtOutcomeTag(c))} ${escapeHtml(shortName)} · <span class="muted">${escapeHtml(fmtActorTag(c))}</span> (${c.step_count})</button>`;
        })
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
        const defBanner = s.details && s.details.defense_control
          ? `<div class="sim-step-snippet mono" style="color:var(--emerald)">🛡 ${escapeHtml(s.details.defense_control)}: ${escapeHtml(s.details.defense_reason || s.details.defense_rule || s.outcome)}</div>`
          : '';
        const isKo = state.lang === 'ko';
        const mvTag = s.movement_type === 'vertical_escalation'
          ? `<span class="badge" style="background:var(--violet-bg);color:var(--violet);border-color:var(--violet-border);font-size:10.5px;">${isKo ? '⬆ 수직' : '⬆ Vert'}</span>`
          : s.movement_type === 'horizontal_lateral'
            ? `<span class="badge" style="background:var(--accent-soft);color:var(--accent);border-color:var(--accent-border);font-size:10.5px;">${isKo ? '➡ 수평' : '➡ Horiz'}</span>`
            : s.movement_type === 'initial_access'
              ? `<span class="badge" style="background:var(--amber-bg);color:var(--amber);border-color:var(--amber-border);font-size:10.5px;">${isKo ? '침투' : 'Init'}</span>`
              : s.movement_type === 'objective_impact'
                ? `<span class="badge" style="background:var(--rose-bg);color:var(--rose);border-color:var(--rose-border);font-size:10.5px;">${isKo ? '목표' : 'Goal'}</span>`
                : '';
        const vecHtml = s.movement_vector
          ? `<div class="muted mono" style="font-size:11px;margin-top:2px;">${isKo ? '수단:' : 'Vector:'} ${escapeHtml(s.movement_vector)}</div>`
          : '';
        return `
          <div class="sim-step-card sev-${escapeHtml(s.severity)}${i === state.simStepIdx ? ' is-active' : ''}" data-step-idx="${i}">
            <div class="sim-step-head">
              <span class="mono"><strong>#${s.step}</strong> · ${escapeHtml(shortTime)} UTC · ${escapeHtml(s.log_source)}</span>
              <span>${mvTag} ${s.is_blind_probe ? '<span class="badge mono" title="Blind probe (no valid target asset)">PROBE</span> ' : ''}<span class="badge mono">${escapeHtml(s.mitre_technique || '-')}</span> <span class="pill pill-sev-${escapeHtml(s.severity)}">${escapeHtml(s.outcome)}</span></span>
            </div>
            <div class="sim-step-route mono">${escapeHtml(fmtComp(s.src_component))} &rarr; ${escapeHtml(fmtComp(s.dst_component))} · ${escapeHtml(s.action)} <span class="muted">(${escapeHtml(tacticName)})</span></div>
            ${vecHtml}
            ${s.snippet ? `<div class="sim-step-snippet mono">${escapeHtml(s.snippet)}</div>` : ''}
            ${defBanner}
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

    return {
      stopSimReplay,
      getActiveSimCampaign,
      renderSimStepInspector,
      renderSimActiveState,
      renderSimulationStudio,
      scheduleSimReplayTick,
      toggleSimReplay,
    };
  };
})(window);
