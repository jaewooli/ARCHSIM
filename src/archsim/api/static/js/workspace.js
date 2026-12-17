/* ArchSim Persistent Workspace Store (Disk-backed Topologies & Custom Scenarios + Auto-Draft). */
(function (global) {
  'use strict';

  const DRAFT_KEY = 'archsim.workspace.draft.v1';

  global.createArchSimWorkspace = function createArchSimWorkspace(ctx) {
    const { state, $, t, escapeHtml, apiJson, renderCustomScenarioBar } = ctx;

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
          seed: $('seed-input') ? $('seed-input').value : '42',
          exportFormat: $('export-format') ? $('export-format').value : 'json',
          maxEvents: $('max-events') ? $('max-events').value : '500',
          stripLabels: $('strip-labels') ? Boolean($('strip-labels').checked) : false,
          selectedScenarios: Array.from(state.selectedScenarios || []),
          selectedSavedTopoId: $('saved-topo-select') ? $('saved-topo-select').value : '',
          selectedSavedScId: $('saved-sc-select') ? $('saved-sc-select').value : '',
          customScenarioYaml: state.customScenarioYaml || null,
          customScenarioId: state.customScenarioId || null,
          customScenarioSteps: state.customScenarioSteps || 0,
          updatedAt: Date.now(),
        };
        if (draft.content && draft.content.trim()) {
          localStorage.setItem(DRAFT_KEY, JSON.stringify(draft));
        }
      } catch (_) {
        // ignore storage quota errors
      }
    }

    function restoreDraft() {
      try {
        const raw = localStorage.getItem(DRAFT_KEY);
        if (!raw) return false;
        const draft = JSON.parse(raw);
        if (!draft || typeof draft.content !== 'string' || !draft.content.trim()) return false;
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
        return true;
      } catch (_) {
        return false;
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
          if (topoRen) topoRen.disabled = false;
          if (topoDel) topoDel.disabled = false;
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
          scSel.innerHTML =
            `<option value="">${escapeHtml(t('ws.saved_sc_ph', { n: list.length }))}</option>` +
            list
              .map((it) => {
                const topoTag = it.topology_name ? `[${it.topology_name}] ` : '';
                return `<option value="${escapeHtml(it.id)}">${escapeHtml(topoTag)}${escapeHtml(it.name)} (${it.step_count || 0})</option>`;
              })
              .join('');
          if (prev && list.some((it) => it.id === prev)) scSel.value = prev;
          if (scRen) scRen.disabled = false;
          if (scDel) scDel.disabled = false;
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
        seed: $('seed-input') ? $('seed-input').value : '42',
        export_format: $('export-format') ? $('export-format').value : 'json',
        strip_labels: $('strip-labels') ? Boolean($('strip-labels').checked) : false,
      };
      try {
        const resp = await apiJson('/api/v1/workspace/topologies', {
          method: 'POST',
          body: JSON.stringify({ name: name.trim(), format, content, scale_config: scaleConfig }),
        });
        saveDraft();
        await loadWorkspaceLibrary();
        const badge = $('ws-topo-status');
        if (badge) {
          badge.textContent = t('ws.saved_ok', { name: name.trim() });
          badge.classList.remove('hidden');
        }
        return resp.item || null;
      } catch (_) {
        return null;
      }
    }

    async function saveScenarioToWorkspace(name, scenarioId, yamlText, stepCount) {
      if (!yamlText || !scenarioId) return null;
      const topoName = inferTopologyName($('arch-input') ? $('arch-input').value : '');
      try {
        const resp = await apiJson('/api/v1/workspace/scenarios', {
          method: 'POST',
          body: JSON.stringify({
            name: (name || scenarioId).slice(0, 80),
            scenario_id: scenarioId,
            yaml: yamlText,
            step_count: stepCount || 0,
            topology_name: topoName || null,
          }),
        });
        saveDraft();
        await loadWorkspaceLibrary();
        return resp.item || null;
      } catch (_) {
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
      } catch (_) {
        // ignore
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
      } catch (_) {
        // ignore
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
        if ($('seed-input') && sc.seed !== undefined && sc.seed !== '') $('seed-input').value = sc.seed;
        if ($('export-format') && sc.export_format) $('export-format').value = sc.export_format;
        if ($('strip-labels') && typeof sc.strip_labels === 'boolean') $('strip-labels').checked = sc.strip_labels;
      }
      saveDraft();
      const badge = $('ws-topo-status');
      if (badge) {
        badge.textContent = t('ws.loaded_ok', { name: found.name });
        badge.classList.remove('hidden');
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
      saveDraft();
      return true;
    }

    async function deleteSelectedSavedTopology() {
      const sel = $('saved-topo-select');
      const itemId = sel && sel.value;
      if (!itemId) return;
      try {
        await apiJson(`/api/v1/workspace/topologies/${encodeURIComponent(itemId)}`, { method: 'DELETE' });
        await loadWorkspaceLibrary();
      } catch (_) {
        // ignore
      }
    }

    async function deleteSelectedSavedScenario() {
      const sel = $('saved-sc-select');
      const itemId = sel && sel.value;
      if (!itemId) return;
      try {
        await apiJson(`/api/v1/workspace/scenarios/${encodeURIComponent(itemId)}`, { method: 'DELETE' });
        await loadWorkspaceLibrary();
      } catch (_) {
        // ignore
      }
    }

    return {
      saveDraft,
      restoreDraft,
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
