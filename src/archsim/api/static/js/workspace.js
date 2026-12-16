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
      const topoDel = $('btn-del-saved-topo');
      if (topoSel) {
        const list = state.savedTopologies || [];
        if (list.length === 0) {
          topoSel.innerHTML = `<option value="">${escapeHtml(t('ws.no_saved_topo'))}</option>`;
          if (topoDel) topoDel.disabled = true;
        } else {
          topoSel.innerHTML =
            `<option value="">${escapeHtml(t('ws.saved_topo_ph', { n: list.length }))}</option>` +
            list
              .map((it) => `<option value="${escapeHtml(it.id)}">${escapeHtml(it.name)} (${escapeHtml(it.format)})</option>`)
              .join('');
          if (topoDel) topoDel.disabled = false;
        }
      }

      const scSel = $('saved-sc-select');
      const scDel = $('btn-del-saved-sc');
      if (scSel) {
        const list = state.savedScenarios || [];
        if (list.length === 0) {
          scSel.innerHTML = `<option value="">${escapeHtml(t('ws.no_saved_sc'))}</option>`;
          if (scDel) scDel.disabled = true;
        } else {
          scSel.innerHTML =
            `<option value="">${escapeHtml(t('ws.saved_sc_ph', { n: list.length }))}</option>` +
            list
              .map((it) => `<option value="${escapeHtml(it.id)}">${escapeHtml(it.name)} (${it.step_count || 0})</option>`)
              .join('');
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

      try {
        const resp = await apiJson('/api/v1/workspace/topologies', {
          method: 'POST',
          body: JSON.stringify({ name: name.trim(), format, content }),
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
      try {
        const resp = await apiJson('/api/v1/workspace/scenarios', {
          method: 'POST',
          body: JSON.stringify({
            name: (name || scenarioId).slice(0, 80),
            scenario_id: scenarioId,
            yaml: yamlText,
            step_count: stepCount || 0,
          }),
        });
        saveDraft();
        await loadWorkspaceLibrary();
        return resp.item || null;
      } catch (_) {
        return null;
      }
    }

    function loadSelectedSavedTopology(itemId) {
      const found = (state.savedTopologies || []).find((it) => it.id === itemId);
      if (!found) return false;
      $('input-format').value = found.format || 'topology';
      $('arch-input').value = found.content || '';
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
      loadSelectedSavedTopology,
      loadSelectedSavedScenario,
      deleteSelectedSavedTopology,
      deleteSelectedSavedScenario,
    };
  };
})(window);
