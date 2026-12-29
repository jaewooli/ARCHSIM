(function (global) {
  'use strict';

  global.createArchSimLlmModal = function createArchSimLlmModal(ctx) {
    const { state, $, t, escapeHtml, apiJson, renderHealthPill } = ctx;

  function applyApiProviderPreset(providerKey, forceOverwrite = true) {
    const presets = state.llmProviders || {};
    const p = presets[providerKey];
    const modelEl = $('llm-api-model');
    const urlEl = $('llm-api-base-url');
    const listEl = $('llm-api-models-list');
    if (p) {
      if (listEl) {
        listEl.innerHTML = (p.models || []).map((m) => `<option value="${escapeHtml(m)}"></option>`).join('');
      }
      if (forceOverwrite || !modelEl.value.trim()) {
        modelEl.value = p.default_model || '';
      }
      if (forceOverwrite || !urlEl.value.trim()) {
        urlEl.value = p.base_url || '';
      }
    } else {
      if (listEl) listEl.innerHTML = '';
      if (forceOverwrite) {
        modelEl.value = '';
        urlEl.value = '';
      }
    }
    const stEl = $('llm-api-models-status');
    if (stEl) stEl.textContent = '';
  }

  let modelsFetchSeq = 0;

  async function fetchLiveApiModels(silent = false) {
    const reqSeq = ++modelsFetchSeq;
    const provider = ($('llm-api-provider') && $('llm-api-provider').value) || 'custom';
    const baseUrl = ($('llm-api-base-url') && $('llm-api-base-url').value.trim()) || '';
    const apiKey = ($('llm-api-key') && $('llm-api-key').value.trim()) || '';
    const stEl = $('llm-api-models-status');
    const btn = $('btn-api-models-fetch');
    if (btn) btn.disabled = true;
    if (stEl) stEl.textContent = '…';
    try {
      const res = await apiJson('/api/v1/llm/models', {
        method: 'POST',
        body: JSON.stringify({ provider, base_url: baseUrl || null, api_key: apiKey || null }),
      });
      if (reqSeq !== modelsFetchSeq) return;
      const models = Array.isArray(res.models) ? res.models : [];
      const listEl = $('llm-api-models-list');
      if (listEl && models.length > 0) {
        listEl.innerHTML = models.map((m) => `<option value="${escapeHtml(m)}"></option>`).join('');
      }
      if (stEl) stEl.textContent = t('llm.fetch_ok', { n: models.length });
    } catch (err) {
      if (reqSeq !== modelsFetchSeq) return;
      if (stEl) stEl.textContent = silent ? '' : (err.message || 'error').slice(0, 60);
    } finally {
      if (reqSeq === modelsFetchSeq && btn) btn.disabled = false;
    }
  }

  function selectLlmModalMode(mode) {
    const tabMode = (mode === 'rule' || mode === 'ollama') ? mode : 'api';
    state.llmModalMode = tabMode;
    document.querySelectorAll('.llm-mode-tab[data-llm-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-llm-mode') === tabMode);
    });
    $('llm-pane-rule').classList.toggle('hidden', tabMode !== 'rule');
    $('llm-pane-ollama').classList.toggle('hidden', tabMode !== 'ollama');
    $('llm-pane-api').classList.toggle('hidden', tabMode !== 'api');
    if (tabMode === 'api') {
      const provSel = $('llm-api-provider');
      if (mode !== 'api' && provSel && Array.from(provSel.options).some((o) => o.value === mode)) {
        provSel.value = mode;
      }
      applyApiProviderPreset(provSel ? provSel.value : 'gemini', false);
    }
    $('llm-modal-msg').classList.add('hidden');
  }

  async function refreshOllamaModelsList(currentModel = null) {
    const st = await apiJson('/api/v1/llm/status');
    state.llmProviders = st.providers || {};
    const models = st.ollama_models || [];
    const listEl = $('llm-ollama-models-list');
    const inputEl = $('llm-ollama-model');
    const urlEl = $('llm-ollama-base-url');
    if (models.length > 0) {
      listEl.innerHTML = models.map((m) => `<option value="${escapeHtml(m)}"></option>`).join('');
      $('llm-ollama-status').textContent = t('llm.ollama_ok', { n: models.length });
    } else {
      listEl.innerHTML = '<option value="llama3.1:latest"></option>';
      $('llm-ollama-status').textContent = t('llm.ollama_none');
    }
    const chosen = currentModel || st.llm_model || (models[0] || 'llama3.1:latest');
    if (!inputEl.value.trim() || currentModel !== null) {
      inputEl.value = chosen;
    }
    if (!urlEl.value.trim()) {
      const defUrl = ['http:', '//127.0.0.1:11434/v1'].join('');
      urlEl.value = (st.mode === 'ollama' && st.llm_base_url) ? st.llm_base_url : defUrl;
    }
    return st;
  }

  let _llmModalUserInteracted = false;

  async function openLlmModal() {
    _llmModalUserInteracted = false;
    $('llm-config-modal').classList.remove('hidden');
    $('llm-modal-msg').classList.add('hidden');
    try {
      const st = await refreshOllamaModelsList();
      if ($('llm-config-modal').classList.contains('hidden')) return;
      if (st.llm_model && st.mode === 'ollama') {
        $('llm-ollama-model').value = st.llm_model;
      } else if (st.mode && st.mode !== 'rule' && st.mode !== 'ollama') {
        if ($('llm-api-provider')) $('llm-api-provider').value = st.mode;
        if (st.llm_model) $('llm-api-model').value = st.llm_model;
        if (st.llm_base_url) $('llm-api-base-url').value = st.llm_base_url;
      }
      if (!_llmModalUserInteracted) {
        selectLlmModalMode(st.mode || 'rule');
      }
      if (st.mode && st.mode !== 'rule' && st.mode !== 'ollama') {
        fetchLiveApiModels(true).catch(() => {});
      }
    } catch (_) {
      if (!_llmModalUserInteracted) selectLlmModalMode('rule');
    }
  }

  function closeLlmModal() {
    $('llm-config-modal').classList.add('hidden');
  }

  async function applyLlmModalConfig() {
    const tabMode = state.llmModalMode || 'rule';
    const applyBtn = $('btn-llm-apply');
    const msgEl = $('llm-modal-msg');
    msgEl.classList.add('hidden');
    applyBtn.disabled = true;
    applyBtn.textContent = t('llm.applying');
    try {
      const payload = { mode: tabMode };
      if (tabMode === 'ollama') {
        payload.model = $('llm-ollama-model').value.trim();
        const rawUrl = $('llm-ollama-base-url').value.trim();
        if (rawUrl) payload.base_url = rawUrl;
      } else if (tabMode === 'api') {
        payload.mode = ($('llm-api-provider') && $('llm-api-provider').value) || 'custom';
        payload.api_key = $('llm-api-key').value.trim();
        payload.model = $('llm-api-model').value.trim();
        const apiUrl = $('llm-api-base-url').value.trim();
        if (apiUrl) payload.base_url = apiUrl;
      }
      const res = await apiJson('/api/v1/llm/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      state.health = {
        ...(state.health || {}),
        version: res.version || (state.health && state.health.version) || '1.1.0',
        llm_enabled: Boolean(res.llm_enabled),
        llm_model: res.llm_model || null,
        llm_base_url: res.llm_base_url || null,
      };
      renderHealthPill();
      $('use-llm').checked = Boolean(res.llm_enabled);
      $('use-llm').dispatchEvent(new Event('change'));
      closeLlmModal();
    } catch (err) {
      msgEl.textContent = err.message;
      msgEl.classList.remove('hidden');
    } finally {
      applyBtn.disabled = false;
      applyBtn.textContent = t('llm.apply');
    }
  }

    return {
      applyApiProviderPreset,
      fetchLiveApiModels,
      selectLlmModalMode,
      refreshOllamaModelsList,
      openLlmModal,
      closeLlmModal,
      applyLlmModalConfig,
    };
  };
})(window);
