import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';

const STATIC_DIR = path.resolve(process.cwd(), 'src/archsim/api/static');

function createClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...names) => names.forEach((n) => set.add(n)),
    remove: (...names) => names.forEach((n) => set.delete(n)),
    toggle: (name, force) => {
      if (force === undefined) {
        if (set.has(name)) { set.delete(name); return false; }
        set.add(name); return true;
      }
      if (force) set.add(name); else set.delete(name);
      return Boolean(force);
    },
    contains: (name) => set.has(name),
    toArray: () => Array.from(set),
  };
}

function createElement(id, tag = 'div', initialClasses = []) {
  const listeners = new Map();
  const children = new Map();
  const el = {
    id,
    tagName: tag.toUpperCase(),
    value: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    checked: false,
    options: [],
    style: {},
    clientWidth: 900,
    clientHeight: 600,
    classList: createClassList(initialClasses),
    attributes: new Map(),
    setAttribute(k, v) { this.attributes.set(k, String(v)); },
    getAttribute(k) { return this.attributes.get(k) ?? null; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      const list = listeners.get(evt.type) || [];
      for (const fn of list) fn(evt);
    },
    querySelector(sel) {
      if (sel.startsWith('#')) {
        const key = sel.slice(1);
        if (!children.has(key)) children.set(key, createElement(key));
        return children.get(key);
      }
      if (sel.startsWith('.topo-node[data-node-id="')) {
        const m = sel.match(/data-node-id="([^"]+)"/);
        const key = m ? `node:${m[1]}` : sel;
        if (!children.has(key)) children.set(key, createElement(key));
        return children.get(key);
      }
      return null;
    },
    querySelectorAll() { return []; },
    getBoundingClientRect() { return { left: 0, top: 0, width: 900, height: 600 }; },
    getCTM() { return { a: 1, d: 1, e: 0, f: 0 }; },
    childrenMap: children,
  };
  return el;
}

function makeSandbox() {
  const elements = new Map();
  const storage = new Map();
  const $ = (id) => {
    if (!elements.has(id)) elements.set(id, createElement(id));
    return elements.get(id);
  };
  const windowObj = {
    location: { origin: 'http://127.0.0.1:8000' },
    localStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    addEventListener: () => {},
    requestAnimationFrame: () => 1,
    cancelAnimationFrame: () => {},
    setTimeout: () => 1,
    clearTimeout: () => {},
    devicePixelRatio: 1,
  };
  windowObj.window = windowObj;
  const context = vm.createContext({
    window: windowObj,
    document: {
      getElementById: $,
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: (tag) => createElement('', tag),
      createElementNS: (_ns, tag) => createElement('', tag),
      body: createElement('body', 'body'),
    },
    localStorage: windowObj.localStorage,
    console,
    setTimeout: () => 1,
    clearTimeout: () => {},
    requestAnimationFrame: () => 1,
    cancelAnimationFrame: () => {},
    URL: { createObjectURL: () => 'blob:mock', revokeObjectURL: () => {} },
    Event: class Event { constructor(type) { this.type = type; } },
    Map,
    Set,
    JSON,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Math,
    Date,
    Promise,
  });
  return { context, windowObj, $, storage };
}

function loadScript(context, relPath) {
  const full = path.join(STATIC_DIR, relPath);
  const code = fs.readFileSync(full, 'utf8');
  vm.runInContext(code, context, { filename: full });
}

const escapeHtml = (s) => String(s ?? '')
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;');

test('i18n.js provides Bundle C keys in both en and ko', () => {
  const { context, windowObj } = makeSandbox();
  loadScript(context, 'js/i18n.js');
  const I18N = windowObj.ARCHSIM_DATA && windowObj.ARCHSIM_DATA.I18N;
  assert.ok(I18N && I18N.en && I18N.ko, 'I18N en/ko dictionaries should exist');
  for (const key of [
    'refine.undo',
    'scope.queue_custom_sc',
    'scope.queued_label',
    'scope.clear_queue',
    'graph.planned_path',
    'graph.role.planned',
    'live.aar_gen',
    'live.aar_dl',
    'live.aar_history_title',
    'live.aar_history_empty',
    'live.aar_view',
    'live.aar_delete',
    'live.adaptive_evasion',
  ]) {
    assert.ok(I18N.en[key], `Missing en i18n key: ${key}`);
    assert.ok(I18N.ko[key], `Missing ko i18n key: ${key}`);
  }
});

test('scenario_studio.js supports Refine Undo/Diff, Multi-Scenario Queue, and Planned Path sync', async () => {
  const { context, windowObj, $ } = makeSandbox();
  loadScript(context, 'js/scenario_studio.js');
  const state = {
    lang: 'en',
    architecture: { name: 'Demo', components: [{ id: 'waf' }], edges: [] },
    customScenarioYaml: 'scenarios:\n  - id: sc_one\n',
    customScenarioId: 'sc_one',
    customScenarioSteps: 3,
    lastScenarioObj: {
      id: 'sc_one',
      steps: [
        { target_component: 'edge_waf' },
        { target_component: 'prod_eks' },
        { target_component: 'prod_s3' },
      ],
    },
    showPlannedPath: true,
    plannedPathHops: [],
  };
  let overlayCalls = 0;
  let restoredArch = null;
  let restoredYaml = null;
  const studio = windowObj.createArchSimScenarioStudio({
    state,
    $,
    t: (k) => k,
    escapeHtml,
    renderCustomScenarioBar: () => {},
    saveDraft: () => {},
    syncContextPill: () => {},
    renderPlannedPathOverlay: () => { overlayCalls += 1; },
    onTopologyRestored: (arch) => { restoredArch = arch; },
    onScenarioRestored: async (yml) => { restoredYaml = yml; },
  });

  // 1. Diff HTML escaping & badges
  const diffHtml = studio.formatTopologyDiffHtml(
    { added_components: ['cache'], removed_components: ['old_fw'], modified_components: ['db'], added_edges: ['a->b'], removed_edges: [] },
    'Updated <db>',
    true,
  );
  assert.ok(diffHtml.includes('+cache'));
  assert.ok(diffHtml.includes('-old_fw'));
  assert.ok(diffHtml.includes('~db'));
  assert.ok(diffHtml.includes('&lt;db&gt;'));

  // 2. Topology Undo
  studio.pushTopoUndo({ content: 'name: Before\n', format: 'topology', architecture: { name: 'Before', components: [] } });
  assert.equal($('btn-undo-topo-refine').disabled, false);
  assert.equal(studio.undoTopologyRefine(), true);
  assert.equal($('arch-input').value, 'name: Before\n');
  assert.equal(restoredArch.name, 'Before');
  assert.equal($('btn-undo-topo-refine').disabled, true);

  // 3. Scenario Undo
  studio.pushScenarioUndo({ yaml: 'scenarios:\n  - id: prev_sc\n', id: 'prev_sc', steps: 2 });
  assert.equal($('btn-undo-sc-refine').disabled, false);
  assert.equal(await studio.undoScenarioRefine(), true);
  assert.equal(state.customScenarioId, 'prev_sc');
  assert.equal(restoredYaml, 'scenarios:\n  - id: prev_sc\n');

  // 4. Multi-Scenario Queue add / dedupe / getCustomScenarioYamlList / clear
  state.customScenarioYaml = 'scenarios:\n  - id: sc_a\n';
  state.customScenarioId = 'sc_a';
  state.customScenarioSteps = 2;
  assert.equal(studio.queueActiveCustomScenario(), true);
  state.customScenarioYaml = 'scenarios:\n  - id: sc_b\n';
  state.customScenarioId = 'sc_b';
  state.customScenarioSteps = 4;
  assert.equal(studio.queueActiveCustomScenario(), true);
  // Active sc_b excluded from extra list
  assert.deepEqual(Array.from(studio.getCustomScenarioYamlList()), ['scenarios:\n  - id: sc_a']);
  studio.removeQueuedCustomScenario('sc_a');
  assert.equal(state.queuedCustomScenarios.length, 1);
  studio.clearQueuedCustomScenarios();
  assert.equal(state.queuedCustomScenarios.length, 0);

  // 5. Planned Path sync & toggle
  const hops = studio.syncPlannedPathFromUI();
  assert.deepEqual(Array.from(hops), ['edge_waf', 'prod_eks', 'prod_s3']);
  assert.ok(overlayCalls >= 1);
  $('sc-gen-attack-path').value = 'edge_waf|public_alb|prod_rds';
  assert.deepEqual(Array.from(studio.syncPlannedPathFromUI()), ['edge_waf', 'public_alb', 'prod_rds']);
  assert.equal(studio.togglePlannedPathOverlay(), false);
  assert.equal(state.showPlannedPath, false);
});

test('topology.js renders and clears planned path SVG overlay', () => {
  const { context, windowObj, $ } = makeSandbox();
  loadScript(context, 'js/topology.js');
  const state = {
    lang: 'en',
    showPlannedPath: true,
    plannedPathHops: ['waf', 'eks', 'db'],
    topoNodePos: new Map([
      ['waf', { x: 100, y: 100 }],
      ['eks', { x: 350, y: 100 }],
      ['db', { x: 600, y: 100 }],
    ]),
  };
  const topo = windowObj.createArchSimTopology({
    state,
    $,
    t: (k) => k,
    escapeHtml,
    apiJson: async () => ({}),
    ZONE_ORDER: ['dmz', 'private_app', 'data'],
    ZONE_LABELS: { dmz: 'DMZ', private_app: 'App', data: 'Data' },
    getTechniqueInfo: () => ({}),
    getTacticLabel: (x) => x,
    getAssetTypeInfo: () => ({ badge: 'SRV', tier: 'srv' }),
    formatComponentLabel: (c) => c.name || c.id,
  });

  topo.renderPlannedPathOverlay();
  const layer = $('topology-svg').querySelector('#topo-planned-layer');
  assert.ok(layer.innerHTML.includes('topo-planned-edge'));
  assert.ok(layer.innerHTML.includes('topo-planned-badge'));
  assert.equal($('topology-svg').querySelector('.topo-node[data-node-id="waf"]').classList.contains('is-planned-hop'), true);

  state.showPlannedPath = false;
  topo.renderPlannedPathOverlay();
  assert.equal(layer.innerHTML, '');
});

test('llm_modal.js switches modes and applies provider presets', () => {
  const { context, windowObj, $ } = makeSandbox();
  loadScript(context, 'js/llm_modal.js');
  const state = {
    lang: 'en',
    llmModalMode: 'rule',
    health: { version: '1.3.0', llm_enabled: false },
    llmProviders: {
      gemini: {
        base_url: 'https://generativelanguage.googleapis.com/v1beta/openai',
        default_model: 'gemini-2.5-flash',
        models: ['gemini-2.5-flash', 'gemini-2.5-pro'],
      },
    },
  };
  const modal = windowObj.createArchSimLlmModal({
    state,
    $,
    t: (k) => k,
    escapeHtml,
    apiJson: async () => ({}),
    renderHealthPill: () => {},
  });
  modal.selectLlmModalMode('api');
  assert.equal(state.llmModalMode, 'api');
  modal.applyApiProviderPreset('gemini');
  assert.ok($('llm-api-base-url').value.includes('generativelanguage.googleapis.com'));
  assert.ok($('llm-api-model').value.includes('gemini'));
});

test('live_lab.js populates queued custom scenarios into #live-inject-scenario', () => {
  const { context, windowObj, $ } = makeSandbox();
  loadScript(context, 'js/live_lab.js');
  const state = {
    lang: 'en',
    customScenarioId: 'sc_primary',
    customScenarioYaml: 'scenarios:\n  - id: sc_primary\n',
    queuedCustomScenarios: [
      { id: 'sc_queued_1', yaml: 'scenarios:\n  - id: sc_queued_1\n' },
      { id: 'sc_primary', yaml: 'scenarios:\n  - id: sc_primary\n' },
    ],
    catalog: {
      attack_scenarios: {
        firewall_vpn_exploit_lateral: { name: 'VPN Exploit' },
      },
    },
  };
  const liveLab = windowObj.createArchSimLiveLab({
    state,
    $,
    t: (k) => k,
    escapeHtml,
    apiJson: async () => ({}),
    buildScalePayload: () => ({}),
    switchView: () => {},
  });
  liveLab.syncScenarioOptions();
  const html = $('live-inject-scenario').innerHTML;
  assert.ok(html.includes('value="sc_primary"'));
  assert.ok(html.includes('value="sc_queued_1"'));
  assert.ok(html.includes('value="firewall_vpn_exploit_lateral"'));
  // Deduplicated primary scenario
  assert.equal((html.match(/value="sc_primary"/g) || []).length, 1);
});
