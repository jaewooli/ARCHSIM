(function (global) {
  'use strict';

  const DRAFT_KEY = 'archsim.workspace.draft.v2';
  const LEGACY_DRAFT_KEY = 'archsim.workspace.draft.v1';
  const SIM_CACHE_KEY = 'archsim.last_sim.v1';

  global.createArchSimWorkspace = function createArchSimWorkspace(ctx) {
    const { state, $, t, escapeHtml, apiJson, renderCustomScenarioBar, showError } = ctx;

    state.savedTopologies = [];
    state.savedScenarios = [];

    function saveDraft() {
      try {
        const draft = {
          format: $('input-format') ? $('input-format').value : 'topology',
          content: $('arch-input') ? $('arch-input').value : '',
          scalePreset: $('scale-preset') ? $('scale-preset').value : 'tiny',
          totalActors: $('total-actors') ? $('total-actors').value : '',
          threatRatio: $('threat-ratio') ? $('threat-ratio').value : '2',
          durationMin: $('duration-min') ? $('duration-min').value : '60',
          eventsPerActor: $('events-per-actor') ? $('events-per-actor').value : '4',
          volumeProfile: $('volume-profile') ? $('volume-profile').value : 'realistic',
          seed: $('seed-input') ? $('seed-input').value : '42',
          exportFormat: $('export-format') ? $('export-format').value : 'json',
          maxEvents: $('max-events') ? $('max-events').value : '500',
          stripLabels: $('strip-labels') ? Boolean($('strip-labels').checked) : false,
          useLlm: $('use-llm') ? Boolean($('use-llm').checked) : false,
          activeView: state.activeView || 'dashboard',
          selectedScenarios: Array.from(state.selectedScenarios || []),
          selectedSavedTopoId: $('saved-topo-select') ? $('saved-topo-select').value : '',
          selectedSavedScId: $('saved-sc-select') ? $('saved-sc-select').value : '',
          customScenarioYaml: state.customScenarioYaml || null,
          customScenarioId: state.customScenarioId || null,
          customScenarioSteps: state.customScenarioSteps || 0,
          queuedCustomScenarios: Array.isArray(state.queuedCustomScenarios) ? state.queuedCustomScenarios : [],
          updatedAt: Date.now(),
        };
        if (draft.content && draft.content.trim()) {
          localStorage.setItem(DRAFT_KEY, JSON.stringify(draft));
        }
      } catch (_) {
      }
    }

    function restoreDraft() {
      try {
        if (typeof localStorage.removeItem === 'function') {
          localStorage.removeItem(LEGACY_DRAFT_KEY);
        }
        const raw = localStorage.getItem(DRAFT_KEY);
        if (!raw) return null;
        const draft = JSON.parse(raw);
        if (!draft || typeof draft.content !== 'string' || !draft.content.trim()) return null;
        if ($('input-format') && draft.format) $('input-format').value = draft.format;
        if ($('arch-input')) $('arch-input').value = draft.content;
        if ($('scale-preset') && draft.scalePreset) $('scale-preset').value = draft.scalePreset;
        if ($('total-actors') && draft.totalActors !== undefined) $('total-actors').value = draft.totalActors;
        if ($('threat-ratio') && draft.threatRatio !== undefined) {
          $('threat-ratio').value = draft.threatRatio;
          if (typeof ctx.syncThreatRatioUI === 'function') ctx.syncThreatRatioUI(draft.threatRatio);
        }
        if ($('duration-min') && draft.durationMin) $('duration-min').value = draft.durationMin;
        if ($('events-per-actor') && draft.eventsPerActor) $('events-per-actor').value = draft.eventsPerActor;
        if ($('volume-profile') && draft.volumeProfile) $('volume-profile').value = draft.volumeProfile;
        if ($('seed-input') && draft.seed !== undefined && draft.seed !== '') $('seed-input').value = draft.seed;
        if ($('export-format') && draft.exportFormat) $('export-format').value = draft.exportFormat;
        if ($('max-events') && draft.maxEvents) $('max-events').value = draft.maxEvents;
        if ($('strip-labels') && typeof draft.stripLabels === 'boolean') $('strip-labels').checked = draft.stripLabels;
        if (Array.isArray(draft.selectedScenarios)) {
          state.selectedScenarios = new Set(draft.selectedScenarios);
          if (typeof ctx.syncScenarioChipsUI === 'function') ctx.syncScenarioChipsUI();
        }
        if ($('saved-topo-select') && draft.selectedSavedTopoId) {
          if ((state.savedTopologies || []).some((it) => it.id === draft.selectedSavedTopoId)) {
            $('saved-topo-select').value = draft.selectedSavedTopoId;
          }
        }
        if ($('saved-sc-select') && draft.selectedSavedScId) {
          if ((state.savedScenarios || []).some((it) => it.id === draft.selectedSavedScId)) {
            $('saved-sc-select').value = draft.selectedSavedScId;
          }
        }
        if (draft.customScenarioYaml && draft.customScenarioId) {
          state.customScenarioYaml = draft.customScenarioYaml;
          state.customScenarioId = draft.customScenarioId;
          state.customScenarioSteps = draft.customScenarioSteps || 0;
          renderCustomScenarioBar();
        }
        if (Array.isArray(draft.queuedCustomScenarios)) {
          state.queuedCustomScenarios = draft.queuedCustomScenarios;
          if (typeof ctx.onQueueChanged === 'function') ctx.onQueueChanged();
        }
        return draft;
      } catch (_) {
        return null;
      }
    }

    function saveLastSimulation(runConfig, resp) {
      if (!runConfig || !resp || !resp.summary) return;
      const base = {
        runConfig,
        customScenarioId: state.customScenarioId || null,
        resp: {
          summary: resp.summary,
          cohorts: resp.cohorts || [],
          fleet: resp.fleet || null,
          campaigns: resp.campaigns || [],
          campaigns_stripped: Boolean(resp.campaigns_stripped),
          architecture: resp.architecture || null,
          verification: resp.verification || null,
          score: resp.score || null,
          candidate_ranking: resp.candidate_ranking || [],
          export_format: resp.export_format || runConfig.exportFormat || 'json',
          telemetry_plan_source: resp.telemetry_plan_source || 'fallback',
          domain_profile: resp.domain_profile || null,
          selected_seed: resp.selected_seed,
          events_truncated: Boolean(resp.events_truncated),
          raw_output: typeof resp.raw_output === 'string' ? resp.raw_output.slice(0, 250000) : undefined,
          events: Array.isArray(resp.events) ? resp.events.slice(0, 500) : undefined,
        },
        savedAt: Date.now(),
      };
      try {
        localStorage.setItem(SIM_CACHE_KEY, JSON.stringify(base));
      } catch (_) {
        try {
          base.resp.events = [];
          localStorage.setItem(SIM_CACHE_KEY, JSON.stringify(base));
        } catch (__) {
        }
      }
    }

    function restoreLastSimulation() {
      try {
        const raw = localStorage.getItem(SIM_CACHE_KEY);
        if (!raw) return null;
        const cached = JSON.parse(raw);
        if (!cached || !cached.runConfig || !cached.resp || !cached.resp.summary) return null;
        const curContent = ($('arch-input') && $('arch-input').value.trim()) || '';
        const curFormat = ($('input-format') && $('input-format').value) || 'topology';
        const curPreset = ($('scale-preset') && $('scale-preset').value) || 'tiny';
        const curScId = state.customScenarioId || null;
        const curExport = ($('export-format') && $('export-format').value) || 'json';
        const curStrip = $('strip-labels') ? Boolean($('strip-labels').checked) : false;
        const curSeed = parseInt(($('seed-input') && $('seed-input').value) || '42', 10);
        const curDur = parseInt(($('duration-min') && $('duration-min').value) || '60', 10);
        const curEpa = parseFloat(($('events-per-actor') && $('events-per-actor').value) || '4');
        const curVol = ($('volume-profile') && $('volume-profile').value) || 'realistic';
        const curRatio = parseFloat(($('threat-ratio') && $('threat-ratio').value) || '2') / 100;
        const curSelected = Array.from(state.selectedScenarios || []).sort().join(',');
        const sc = cached.runConfig.scale || {};
        const cachedSelected = Array.isArray(sc.attack_scenarios) ? [...sc.attack_scenarios].sort().join(',') : '';
        if (
          cached.runConfig.content !== curContent ||
          (cached.runConfig.format || 'topology') !== curFormat ||
          sc.preset !== curPreset ||
          (sc.volume_profile || 'compact') !== curVol ||
          (sc.seed !== undefined && Number(sc.seed) !== curSeed) ||
          (sc.duration_minutes !== undefined && Number(sc.duration_minutes) !== curDur) ||
          (sc.events_per_actor !== undefined && Math.abs(Number(sc.events_per_actor) - curEpa) > 0.01) ||
          (sc.threat_ratio !== undefined && Math.abs(Number(sc.threat_ratio) - curRatio) > 0.005) ||
          cachedSelected !== curSelected ||
          (cached.runConfig.exportFormat || 'json') !== curExport ||
          Boolean(cached.runConfig.stripLabels) !== curStrip ||
          (cached.customScenarioId || null) !== curScId
        ) {
          return null;
        }
        return cached;
      } catch (_) {
        return null;
      }
    }

    function renderWorkspaceSelectors() {
      const topoSel = $('saved-topo-select');
      const topoRen = $('btn-rename-saved-topo');
      const topoDel = $('btn-del-saved-topo');
      if (topoSel) {
        const prev = topoSel.value;
        const list = state.savedTopologies || [];
        if (list.length === 0) {
          topoSel.innerHTML = `<option value="">${escapeHtml(t('ws.no_saved_topo'))}</option>`;
          if (topoRen) topoRen.disabled = true;
          if (topoDel) topoDel.disabled = true;
        } else {
          topoSel.innerHTML =
            `<option value="">${escapeHtml(t('ws.saved_topo_ph', { n: list.length }))}</option>` +
            list
              .map((it) => {
                const scPreset = it.scale_config && it.scale_config.preset ? ` [${it.scale_config.preset}]` : '';
                return `<option value="${escapeHtml(it.id)}">${escapeHtml(it.name)}${escapeHtml(scPreset)} (${escapeHtml(it.format)})</option>`;
              })
              .join('');
          if (prev && list.some((it) => it.id === prev)) topoSel.value = prev;
          const hasTopoSel = Boolean(topoSel.value);
          if (topoRen) topoRen.disabled = !hasTopoSel;
          if (topoDel) topoDel.disabled = !hasTopoSel;
        }
      }

      const boundBadge = $('scope-bound-topo-badge');
      const curTopoName = inferTopologyName($('arch-input') ? $('arch-input').value : '');
      if (boundBadge) {
        const presetVal = ($('scale-preset') && $('scale-preset').value) || 'tiny';
        boundBadge.textContent = `${curTopoName} · ${presetVal}`;
      }
      const genScale = $('topo-gen-scale');
      if (genScale && $('scale-preset')) {
        const curP = $('scale-preset').value;
        if (['tiny', 'startup', 'small', 'medium', 'enterprise'].includes(curP)) {
          genScale.value = curP;
        }
      }

      const scSel = $('saved-sc-select');
      const scRen = $('btn-rename-saved-sc');
      const scDel = $('btn-del-saved-sc');
      if (scSel) {
        const prev = scSel.value;
        const list = state.savedScenarios || [];
        if (list.length === 0) {
          scSel.innerHTML = `<option value="">${escapeHtml(t('ws.no_saved_sc'))}</option>`;
          if (scRen) scRen.disabled = true;
          if (scDel) scDel.disabled = true;
        } else {
          const matching = list.filter((it) => it.topology_name && it.topology_name === curTopoName);
          const others = list.filter((it) => !it.topology_name || it.topology_name !== curTopoName);
          const fmtOpt = (it) => {
            const topoTag = it.topology_name ? `[${it.topology_name}] ` : '';
            return `<option value="${escapeHtml(it.id)}">${escapeHtml(topoTag)}${escapeHtml(it.name)} (${it.step_count || 0})</option>`;
          };
          let htmlOpts = `<option value="">${escapeHtml(t('ws.saved_sc_ph', { n: list.length }))}</option>`;
          if (matching.length > 0) {
            htmlOpts += `<optgroup label="${escapeHtml(t('ws.sc_group_match', { name: curTopoName }))}">${matching.map(fmtOpt).join('')}</optgroup>`;
          }
          if (others.length > 0) {
            htmlOpts += matching.length > 0
              ? `<optgroup label="${escapeHtml(t('ws.sc_group_other'))}">${others.map(fmtOpt).join('')}</optgroup>`
              : others.map(fmtOpt).join('');
          }
          scSel.innerHTML = htmlOpts;
          if (prev && list.some((it) => it.id === prev)) scSel.value = prev;
          const hasScSel = Boolean(scSel.value);
          if (scRen) scRen.disabled = !hasScSel;
          if (scDel) scDel.disabled = !hasScSel;
        }
      }

      const quickSel = $('quick-scenario-select');
      if (quickSel) {
        const isKo = state.lang === 'ko';
        const autoLabel = isKo ? '🎯 시나리오: 자동 배정' : '🎯 Scenario: Auto';
        const savedList = state.savedScenarios || [];
        const builtinMap = (state.catalog && state.catalog.attack_scenarios) || {};
        const builtinIds = Object.keys(builtinMap);
        let qHtml = `<option value="auto">${escapeHtml(autoLabel)}</option>`;
        if (state.selectedScenarios && state.selectedScenarios.size > 1 && !state.customScenarioId) {
          const multiLbl = isKo
            ? `🎯 시나리오: ${state.selectedScenarios.size}개 선택됨`
            : `🎯 Scenario: ${state.selectedScenarios.size} selected`;
          qHtml += `<option value="multi">${escapeHtml(multiLbl)}</option>`;
        }
        let matchedSavedId = null;
        if (savedList.length > 0) {
          const grpLbl = isKo ? '내 커스텀 시나리오' : 'Saved Custom Scenarios';
          qHtml += `<optgroup label="${escapeHtml(grpLbl)}">`;
          for (const it of savedList) {
            if (state.customScenarioId && it.scenario_id === state.customScenarioId && !matchedSavedId) {
              matchedSavedId = it.id;
            }
            const tag = it.topology_name ? `[${it.topology_name}] ` : '';
            qHtml += `<option value="custom:${escapeHtml(it.id)}">★ ${escapeHtml(tag)}${escapeHtml(it.name)}</option>`;
          }
          qHtml += '</optgroup>';
        }
        if (state.customScenarioId && !matchedSavedId) {
          qHtml += `<option value="custom_active">★ ${escapeHtml(state.customScenarioId)}</option>`;
        }
        if (builtinIds.length > 0) {
          const grpLbl = isKo ? '내장 공격 시나리오' : 'Built-in Scenarios';
          qHtml += `<optgroup label="${escapeHtml(grpLbl)}">`;
          for (const scId of builtinIds) {
            const scName = (builtinMap[scId] && builtinMap[scId].name) || scId;
            qHtml += `<option value="builtin:${escapeHtml(scId)}">${escapeHtml(scName)}</option>`;
          }
          qHtml += '</optgroup>';
        }
        quickSel.innerHTML = qHtml;
        if (matchedSavedId) {
          quickSel.value = `custom:${matchedSavedId}`;
        } else if (state.customScenarioId) {
          quickSel.value = 'custom_active';
        } else if (state.selectedScenarios && state.selectedScenarios.size === 1) {
          quickSel.value = `builtin:${Array.from(state.selectedScenarios)[0]}`;
        } else if (state.selectedScenarios && state.selectedScenarios.size > 1) {
          quickSel.value = 'multi';
        } else {
          quickSel.value = 'auto';
        }
      }
    }

    async function loadWorkspaceLibrary() {
      try {
        const data = await apiJson('/api/v1/workspace');
        state.savedTopologies = data.topologies || [];
        state.savedScenarios = data.scenarios || [];
        renderWorkspaceSelectors();
      } catch (_) {
        renderWorkspaceSelectors();
      }
    }

    function inferTopologyName(content) {
      const m = String(content || '').match(/^\s*name\s*:\s*["']?([^"'\n#]+)["']?/m);
      if (m && m[1] && m[1].trim()) return m[1].trim().slice(0, 60);
      const firstLine = String(content || '').split('\n').map((l) => l.trim()).find(Boolean) || 'Custom Topology';
      return firstLine.slice(0, 48);
    }

    async function saveTopologyToWorkspace(explicitName = null) {
      const content = ($('arch-input') && $('arch-input').value.trim()) || '';
      if (!content) return null;
      const format = ($('input-format') && $('input-format').value) || 'topology';
      const defaultName = explicitName || inferTopologyName(content);
      const name = explicitName === null
        ? (typeof window.prompt === 'function' ? window.prompt(t('ws.prompt_topo_name'), defaultName) : defaultName)
        : defaultName;
      if (!name || !name.trim()) return null;

      const scaleConfig = {
        preset: $('scale-preset') ? $('scale-preset').value : 'tiny',
        total_actors: $('total-actors') ? $('total-actors').value : '',
        threat_ratio: $('threat-ratio') ? $('threat-ratio').value : '2',
        duration_minutes: $('duration-min') ? $('duration-min').value : '60',
        events_per_actor: $('events-per-actor') ? $('events-per-actor').value : '4',
        volume_profile: $('volume-profile') ? $('volume-profile').value : 'realistic',
        seed: $('seed-input') ? $('seed-input').value : '42',
        export_format: $('export-format') ? $('export-format').value : 'json',
        strip_labels: $('strip-labels') ? Boolean($('strip-labels').checked) : false,
      };
      try {
        const selId = $('saved-topo-select') ? $('saved-topo-select').value : '';
        const curItem = selId ? (state.savedTopologies || []).find((it) => it.id === selId) : null;
        const updateId = curItem && curItem.name === name.trim() ? curItem.id : null;
        const resp = await apiJson('/api/v1/workspace/topologies', {
          method: 'POST',
          body: JSON.stringify({ id: updateId, name: name.trim(), format, content, scale_config: scaleConfig }),
        });
        saveDraft();
        await loadWorkspaceLibrary();
        const badge = $('ws-topo-status');
        if (badge) {
          badge.textContent = t('ws.saved_ok', { name: name.trim() });
          badge.classList.remove('hidden');
        }
        return resp.item || null;
      } catch (err) {
        if (typeof showError === 'function') showError(`Failed to save topology: ${err.message || err}`);
        return null;
      }
    }

    async function saveScenarioToWorkspace(name, scenarioId, yamlText, stepCount) {
      if (!yamlText || !scenarioId) return null;
      const topoName = inferTopologyName($('arch-input') ? $('arch-input').value : '');
      const cleanName = (name || scenarioId).slice(0, 80);
      const selScId = $('saved-sc-select') ? $('saved-sc-select').value : '';
      const curScItem = selScId ? (state.savedScenarios || []).find((it) => it.id === selScId) : null;
      const updateScId = curScItem && curScItem.name === cleanName ? curScItem.id : null;
      try {
        const resp = await apiJson('/api/v1/workspace/scenarios', {
          method: 'POST',
          body: JSON.stringify({
            id: updateScId,
            name: cleanName,
            scenario_id: scenarioId,
            yaml: yamlText,
            step_count: stepCount || 0,
            topology_name: topoName || null,
          }),
        });
        saveDraft();
        await loadWorkspaceLibrary();
        return resp.item || null;
      } catch (err) {
        if (typeof showError === 'function') showError(`Failed to save scenario: ${err.message || err}`);
        return null;
      }
    }

    async function saveCurrentScenarioWithPrompt() {
      if (!state.customScenarioYaml || !state.customScenarioId) return null;
      const defaultName = state.customScenarioId;
      const name = typeof window.prompt === 'function' ? window.prompt(t('ws.prompt_sc_name'), defaultName) : defaultName;
      if (!name || !name.trim()) return null;
      return saveScenarioToWorkspace(name.trim(), state.customScenarioId, state.customScenarioYaml, state.customScenarioSteps);
    }

    async function renameSelectedSavedTopology() {
      const sel = $('saved-topo-select');
      const itemId = sel && sel.value;
      if (!itemId) return;
      const cur = (state.savedTopologies || []).find((it) => it.id === itemId);
      const nextName = typeof window.prompt === 'function' ? window.prompt(t('ws.prompt_rename'), (cur && cur.name) || '') : null;
      if (!nextName || !nextName.trim()) return;
      try {
        await apiJson(`/api/v1/workspace/topologies/${encodeURIComponent(itemId)}`, {
          method: 'PATCH',
          body: JSON.stringify({ name: nextName.trim() }),
        });
        await loadWorkspaceLibrary();
      } catch (err) {
        if (typeof showError === 'function') showError(`Workspace operation failed: ${err.message || err}`);
      }
    }

    async function renameSelectedSavedScenario() {
      const sel = $('saved-sc-select');
      const itemId = sel && sel.value;
      if (!itemId) return;
      const cur = (state.savedScenarios || []).find((it) => it.id === itemId);
      const nextName = typeof window.prompt === 'function' ? window.prompt(t('ws.prompt_rename'), (cur && cur.name) || '') : null;
      if (!nextName || !nextName.trim()) return;
      try {
        await apiJson(`/api/v1/workspace/scenarios/${encodeURIComponent(itemId)}`, {
          method: 'PATCH',
          body: JSON.stringify({ name: nextName.trim() }),
        });
        await loadWorkspaceLibrary();
      } catch (err) {
        if (typeof showError === 'function') showError(`Workspace operation failed: ${err.message || err}`);
      }
    }

    function loadSelectedSavedTopology(itemId) {
      const found = (state.savedTopologies || []).find((it) => it.id === itemId);
      if (!found) return false;
      $('input-format').value = found.format || 'topology';
      $('arch-input').value = found.content || '';
      const sc = found.scale_config;
      if (sc && typeof sc === 'object') {
        if ($('scale-preset') && sc.preset) $('scale-preset').value = sc.preset;
        if ($('total-actors') && sc.total_actors !== undefined) $('total-actors').value = sc.total_actors;
        if ($('threat-ratio') && sc.threat_ratio !== undefined) {
          $('threat-ratio').value = sc.threat_ratio;
          if (typeof ctx.syncThreatRatioUI === 'function') ctx.syncThreatRatioUI(sc.threat_ratio);
        }
        if ($('duration-min') && sc.duration_minutes) $('duration-min').value = sc.duration_minutes;
        if ($('events-per-actor') && sc.events_per_actor) $('events-per-actor').value = sc.events_per_actor;
        if ($('volume-profile') && sc.volume_profile) $('volume-profile').value = sc.volume_profile;
        if ($('seed-input') && sc.seed !== undefined && sc.seed !== '') $('seed-input').value = sc.seed;
        if ($('export-format') && sc.export_format) $('export-format').value = sc.export_format;
        if ($('strip-labels') && typeof sc.strip_labels === 'boolean') $('strip-labels').checked = sc.strip_labels;
      }
      saveDraft();
      renderWorkspaceSelectors();
      const badge = $('ws-topo-status');
      if (badge) {
        badge.textContent = t('ws.loaded_ok', { name: found.name });
        badge.classList.remove('hidden');
      }
      if (typeof ctx.onTopologyLoaded === 'function') {
        ctx.onTopologyLoaded();
      }
      if (typeof ctx.onTopologyOrScenarioChanged === 'function') {
        ctx.onTopologyOrScenarioChanged();
      }
      return true;
    }

    function loadSelectedSavedScenario(itemId) {
      const found = (state.savedScenarios || []).find((it) => it.id === itemId);
      if (!found) return false;
      state.customScenarioYaml = found.yaml;
      state.customScenarioId = found.scenario_id;
      state.customScenarioSteps = found.step_count || 0;
      renderCustomScenarioBar();
      renderWorkspaceSelectors();
      saveDraft();
      if (typeof ctx.onScenarioLoaded === 'function') {
        ctx.onScenarioLoaded(found.yaml);
      }
      if (typeof ctx.onTopologyOrScenarioChanged === 'function') {
        ctx.onTopologyOrScenarioChanged();
      }
      return true;
    }

    async function deleteSelectedSavedTopology() {
      const sel = $('saved-topo-select');
      const itemId = sel && sel.value;
      if (!itemId) return;
      const label = (sel.options && sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex].text : itemId) || itemId;
      if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
        const msg = state.lang === 'ko'
          ? `저장된 토폴로지 "${label}"을(를) 삭제할까요?`
          : `Delete saved topology "${label}"?`;
        if (!window.confirm(msg)) return;
      }
      try {
        await apiJson(`/api/v1/workspace/topologies/${encodeURIComponent(itemId)}`, { method: 'DELETE' });
        await loadWorkspaceLibrary();
      } catch (err) {
        if (typeof showError === 'function') showError(`Workspace operation failed: ${err.message || err}`);
      }
    }

    async function deleteSelectedSavedScenario() {
      const sel = $('saved-sc-select');
      const itemId = sel && sel.value;
      if (!itemId) return;
      const label = (sel.options && sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex].text : itemId) || itemId;
      if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
        const msg = state.lang === 'ko'
          ? `저장된 시나리오 "${label}"을(를) 삭제할까요?`
          : `Delete saved scenario "${label}"?`;
        if (!window.confirm(msg)) return;
      }
      try {
        const deleted = (state.savedScenarios || []).find((it) => it.id === itemId);
        await apiJson(`/api/v1/workspace/scenarios/${encodeURIComponent(itemId)}`, { method: 'DELETE' });
        if (deleted && (deleted.scenario_id === state.customScenarioId || deleted.yaml === state.customScenarioYaml)) {
          if (typeof ctx.onActiveScenarioDeleted === 'function') ctx.onActiveScenarioDeleted();
        }
        await loadWorkspaceLibrary();
      } catch (err) {
        if (typeof showError === 'function') showError(`Workspace operation failed: ${err.message || err}`);
      }
    }

    return {
      saveDraft,
      restoreDraft,
      saveLastSimulation,
      restoreLastSimulation,
      renderWorkspaceSelectors,
      loadWorkspaceLibrary,
      saveTopologyToWorkspace,
      saveScenarioToWorkspace,
      saveCurrentScenarioWithPrompt,
      renameSelectedSavedTopology,
      renameSelectedSavedScenario,
      loadSelectedSavedTopology,
      loadSelectedSavedScenario,
      deleteSelectedSavedTopology,
      deleteSelectedSavedScenario,
    };
  };
})(window);
