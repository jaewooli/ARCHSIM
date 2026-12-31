/* ArchSim Scenario Studio — Refine Undo/Diff, Multi-Scenario Queue & Planned Path Sync */
(function (global) {
  'use strict';

  global.createArchSimScenarioStudio = function createArchSimScenarioStudio(ctx) {
    const { state, $, t, escapeHtml, renderCustomScenarioBar, saveDraft, syncContextPill } = ctx;
    const MAX_UNDO = 10;

    function ensureStateArrays() {
      if (!Array.isArray(state.topoUndoStack)) state.topoUndoStack = [];
      if (!Array.isArray(state.scenarioUndoStack)) state.scenarioUndoStack = [];
      if (!Array.isArray(state.queuedCustomScenarios)) state.queuedCustomScenarios = [];
      if (!Array.isArray(state.plannedPathHops)) state.plannedPathHops = [];
      if (typeof state.showPlannedPath !== 'boolean') state.showPlannedPath = true;
    }

    function syncUndoButtons() {
      ensureStateArrays();
      const topoBtn = $('btn-undo-topo-refine');
      if (topoBtn) topoBtn.disabled = state.topoUndoStack.length === 0;
      const scBtn = $('btn-undo-sc-refine');
      if (scBtn) scBtn.disabled = state.scenarioUndoStack.length === 0;
    }

    function formatTopologyDiffHtml(diff, summaryText, usedLlm) {
      const tag = usedLlm ? 'LLM' : 'Rule';
      const head = `<strong>[${escapeHtml(tag)}]</strong> ${escapeHtml(summaryText || '')}`;
      if (!diff || typeof diff !== 'object') return head;
      const parts = [];
      const addList = Array.isArray(diff.added_components) ? diff.added_components : [];
      const remList = Array.isArray(diff.removed_components) ? diff.removed_components : [];
      const modList = Array.isArray(diff.modified_components) ? diff.modified_components : [];
      const edgeAdd = Array.isArray(diff.added_edges) ? diff.added_edges : [];
      const edgeRem = Array.isArray(diff.removed_edges) ? diff.removed_edges : [];
      if (addList.length) parts.push(`<span class="badge mono" style="color:var(--emerald);">+${escapeHtml(addList.join(', '))}</span>`);
      if (remList.length) parts.push(`<span class="badge mono" style="color:var(--rose);">-${escapeHtml(remList.join(', '))}</span>`);
      if (modList.length) parts.push(`<span class="badge mono" style="color:var(--amber);">~${escapeHtml(modList.join(', '))}</span>`);
      if (edgeAdd.length) parts.push(`<span class="badge mono" style="color:var(--emerald);">+${edgeAdd.length} edge</span>`);
      if (edgeRem.length) parts.push(`<span class="badge mono" style="color:var(--rose);">-${edgeRem.length} edge</span>`);
      if (!parts.length) return head;
      return `${head}<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;">${parts.join('')}</div>`;
    }

    function pushTopoUndo(snapshot) {
      ensureStateArrays();
      if (!snapshot || !snapshot.content) return;
      state.topoUndoStack.push({
        content: snapshot.content,
        format: snapshot.format || 'topology',
        architecture: snapshot.architecture ? JSON.parse(JSON.stringify(snapshot.architecture)) : null,
      });
      if (state.topoUndoStack.length > MAX_UNDO) {
        state.topoUndoStack.splice(0, state.topoUndoStack.length - MAX_UNDO);
      }
      syncUndoButtons();
    }

    function undoTopologyRefine() {
      ensureStateArrays();
      const prev = state.topoUndoStack.pop();
      syncUndoButtons();
      if (!prev) return false;
      if ($('input-format')) $('input-format').value = prev.format || 'topology';
      if ($('arch-input')) $('arch-input').value = prev.content || '';
      if (prev.architecture && typeof ctx.onTopologyRestored === 'function') {
        ctx.onTopologyRestored(prev.architecture);
      } else if (typeof ctx.syncArchitectureFromEditor === 'function') {
        ctx.syncArchitectureFromEditor();
      }
      const statusEl = $('topo-refine-status');
      if (statusEl) {
        statusEl.classList.remove('hidden', 'is-warn', 'is-err');
        statusEl.textContent = state.lang === 'ko' ? '이전 토폴로지 상태로 되돌렸습니다.' : 'Reverted to previous topology.';
      }
      if (typeof saveDraft === 'function') saveDraft();
      return true;
    }

    function pushScenarioUndo(snapshot) {
      ensureStateArrays();
      if (!snapshot || !snapshot.yaml) return;
      state.scenarioUndoStack.push({
        yaml: snapshot.yaml,
        id: snapshot.id || null,
        steps: Number(snapshot.steps || 0),
      });
      if (state.scenarioUndoStack.length > MAX_UNDO) {
        state.scenarioUndoStack.splice(0, state.scenarioUndoStack.length - MAX_UNDO);
      }
      syncUndoButtons();
    }

    async function undoScenarioRefine() {
      ensureStateArrays();
      const prev = state.scenarioUndoStack.pop();
      syncUndoButtons();
      if (!prev) return false;
      state.customScenarioYaml = prev.yaml;
      state.customScenarioId = prev.id;
      state.customScenarioSteps = prev.steps;
      if (typeof renderCustomScenarioBar === 'function') renderCustomScenarioBar();
      if (typeof ctx.onScenarioRestored === 'function') {
        await ctx.onScenarioRestored(prev.yaml);
      }
      const statusEl = $('sc-refine-status');
      if (statusEl) {
        statusEl.classList.remove('hidden', 'is-warn', 'is-err');
        statusEl.textContent = state.lang === 'ko' ? '이전 시나리오 상태로 되돌렸습니다.' : 'Reverted to previous scenario.';
      }
      if (typeof saveDraft === 'function') saveDraft();
      return true;
    }

    function renderQueuedCustomScenarios() {
      ensureStateArrays();
      const bar = $('queued-custom-sc-bar');
      const chips = $('queued-custom-sc-chips');
      if (!bar || !chips) return;
      const list = state.queuedCustomScenarios;
      if (!list.length) {
        bar.classList.add('hidden');
        chips.innerHTML = '';
        if (typeof syncContextPill === 'function') syncContextPill();
        return;
      }
      bar.classList.remove('hidden');
      chips.innerHTML = list.map((item) => (
        `<span class="badge mono" style="display:inline-flex;align-items:center;gap:4px;">` +
          `${escapeHtml(item.id)} (${escapeHtml(item.steps || 0)})` +
          `<button type="button" class="btn-link" data-rm-queue="${escapeHtml(item.id)}" style="padding:0;font-size:11px;line-height:1;" aria-label="Remove">&times;</button>` +
        `</span>`
      )).join('');
      chips.querySelectorAll('[data-rm-queue]').forEach((btn) => {
        btn.addEventListener('click', () => {
          removeQueuedCustomScenario(btn.getAttribute('data-rm-queue'));
        });
      });
      if (typeof syncContextPill === 'function') syncContextPill();
    }

    function queueActiveCustomScenario() {
      ensureStateArrays();
      if (!state.customScenarioYaml || !state.customScenarioId) return false;
      const exists = state.queuedCustomScenarios.some(
        (item) => item.id === state.customScenarioId || item.yaml === state.customScenarioYaml
      );
      if (exists) {
        const idx = state.queuedCustomScenarios.findIndex((item) => item.id === state.customScenarioId);
        if (idx >= 0) {
          state.queuedCustomScenarios[idx] = {
            id: state.customScenarioId,
            yaml: state.customScenarioYaml,
            steps: state.customScenarioSteps || 0,
          };
        }
      } else {
        state.queuedCustomScenarios.push({
          id: state.customScenarioId,
          yaml: state.customScenarioYaml,
          steps: state.customScenarioSteps || 0,
        });
      }
      renderQueuedCustomScenarios();
      if (typeof saveDraft === 'function') saveDraft();
      return true;
    }

    function removeQueuedCustomScenario(id) {
      ensureStateArrays();
      if (!id) return;
      state.queuedCustomScenarios = state.queuedCustomScenarios.filter((item) => item.id !== id);
      renderQueuedCustomScenarios();
      if (typeof saveDraft === 'function') saveDraft();
    }

    function clearQueuedCustomScenarios() {
      ensureStateArrays();
      state.queuedCustomScenarios = [];
      renderQueuedCustomScenarios();
      if (typeof saveDraft === 'function') saveDraft();
    }

    function getCustomScenarioYamlList() {
      ensureStateArrays();
      const primary = (state.customScenarioYaml || '').trim();
      const out = [];
      for (const item of state.queuedCustomScenarios) {
        const y = String((item && item.yaml) || '').trim();
        if (y && y !== primary && !out.includes(y)) {
          out.push(y);
        }
      }
      return out;
    }

    function syncPlannedPathFromUI() {
      ensureStateArrays();
      const sel = $('sc-gen-attack-path');
      const rawVal = sel ? String(sel.value || '').trim() : '';
      let hops = [];
      if (rawVal) {
        hops = rawVal.split('|').map((h) => h.trim()).filter(Boolean);
      } else if (state.lastScenarioObj && Array.isArray(state.lastScenarioObj.steps)) {
        for (const st of state.lastScenarioObj.steps) {
          const dst = st && st.target_component ? String(st.target_component).trim() : '';
          if (dst && (!hops.length || hops[hops.length - 1] !== dst)) {
            hops.push(dst);
          }
        }
      }
      state.plannedPathHops = hops;
      const btn = $('btn-toggle-planned-path');
      if (btn) btn.classList.toggle('active', Boolean(state.showPlannedPath));
      if (typeof ctx.renderPlannedPathOverlay === 'function') {
        ctx.renderPlannedPathOverlay();
      }
      return hops;
    }

    function togglePlannedPathOverlay() {
      ensureStateArrays();
      state.showPlannedPath = !state.showPlannedPath;
      const btn = $('btn-toggle-planned-path');
      if (btn) btn.classList.toggle('active', state.showPlannedPath);
      if (typeof ctx.renderPlannedPathOverlay === 'function') {
        ctx.renderPlannedPathOverlay();
      }
      return state.showPlannedPath;
    }

    syncUndoButtons();
    renderQueuedCustomScenarios();

    return {
      formatTopologyDiffHtml,
      pushTopoUndo,
      undoTopologyRefine,
      pushScenarioUndo,
      undoScenarioRefine,
      syncUndoButtons,
      queueActiveCustomScenario,
      removeQueuedCustomScenario,
      clearQueuedCustomScenarios,
      renderQueuedCustomScenarios,
      getCustomScenarioYamlList,
      syncPlannedPathFromUI,
      togglePlannedPathOverlay,
      t,
    };
  };
})(window);
