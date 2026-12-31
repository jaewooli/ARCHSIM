(function (global) {
  'use strict';

  global.createArchSimTopology = function createArchSimTopology(ctx) {
    const {
      state, $, t, escapeHtml, apiJson, ZONE_ORDER, ZONE_LABELS,
      getTechniqueInfo, getTacticLabel, getAssetTypeInfo, formatComponentLabel,
    } = ctx;
    let lastLiveOverlaySig = '';

    function buildLiveBadgesMarkup(compId, overlay) {
      if (!overlay || !overlay.running) return '';
      const hits = (overlay.hits_by_component && overlay.hits_by_component[compId]) || 0;
      const isIso = Array.isArray(overlay.isolated_components) && overlay.isolated_components.includes(compId);
      const parts = [];
      if (isIso) {
        const w = 62;
        const x = TOPO_NODE_W - w - 8;
        parts.push(`<rect class="topo-badge-isolated" x="${x}" y="-9" width="${w}" height="15" rx="5"/>`);
        parts.push(`<text class="topo-badge-isolated-text" x="${x + w / 2}" y="1.5" text-anchor="middle">ISOLATED</text>`);
      } else if (hits > 0) {
        const txt = `ALERT ×${hits}`;
        const w = Math.max(48, txt.length * 5.6 + 10);
        const x = TOPO_NODE_W - w - 8;
        parts.push(`<rect class="topo-badge-live-hit" x="${x.toFixed(1)}" y="-9" width="${w.toFixed(1)}" height="15" rx="5"/>`);
        parts.push(`<text class="topo-badge-live-hit-text" x="${(x + w / 2).toFixed(1)}" y="1.5" text-anchor="middle">${escapeHtml(txt)}</text>`);
      }
      return parts.join('');
    }

    function applyLiveOverlay(overlay) {
      const normalized = overlay && overlay.running ? overlay : null;
      const prev = state.liveOverlay;
      state.liveOverlay = normalized;
      const sig = JSON.stringify(normalized);
      if (sig === lastLiveOverlaySig) return;
      lastLiveOverlaySig = sig;
      const svg = $('topology-svg');
      if (svg) {
        const hitsMap = (normalized && normalized.hits_by_component) || {};
        const isoSet = new Set((normalized && normalized.isolated_components) || []);
        svg.querySelectorAll('.topo-node[data-node-id]').forEach((nodeEl) => {
          const cid = nodeEl.getAttribute('data-node-id') || '';
          const isIso = Boolean(normalized && isoSet.has(cid));
          const isHit = Boolean(normalized && !isIso && (hitsMap[cid] || 0) > 0);
          nodeEl.classList.toggle('live-isolated', isIso);
          nodeEl.classList.toggle('live-hit', isHit);
          const badgeGroup = nodeEl.querySelector('.topo-live-badges');
          if (badgeGroup) {
            badgeGroup.innerHTML = buildLiveBadgesMarkup(cid, normalized);
          }
        });
      }
      if (state.selectedNodeId) {
        const prevHit = (prev && prev.hits_by_component && prev.hits_by_component[state.selectedNodeId]) || 0;
        const curHit = (normalized && normalized.hits_by_component && normalized.hits_by_component[state.selectedNodeId]) || 0;
        const prevIso = Boolean(prev && Array.isArray(prev.isolated_components) && prev.isolated_components.includes(state.selectedNodeId));
        const curIso = Boolean(normalized && Array.isArray(normalized.isolated_components) && normalized.isolated_components.includes(state.selectedNodeId));
        if (Boolean(prev) !== Boolean(normalized) || prevHit !== curHit || prevIso !== curIso) {
          renderNodeInspector();
        }
      }
    }

  function renderZoneFilters() {
    const container = $('zone-filter-pills');
    const arch = state.architecture;
    if (!arch || !Array.isArray(arch.components)) {
      container.innerHTML = '';
      return;
    }
    const zones = Array.from(new Set(arch.components.map((c) => c.zone))).sort(
      (a, b) => ZONE_ORDER.indexOf(a) - ZONE_ORDER.indexOf(b)
    );
    const pills = ['all', ...zones];
    container.innerHTML = pills
      .map((z) => {
        const label = z === 'all' ? t('graph.all_zones') : (ZONE_LABELS[z] || z);
        const active = state.selectedZoneFilter === z ? 'active' : '';
        return `<button type="button" class="zone-pill ${active}" data-zone-pill="${escapeHtml(z)}">${escapeHtml(label)}</button>`;
      })
      .join('');
    container.querySelectorAll('.zone-pill').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedZoneFilter = btn.getAttribute('data-zone-pill');
        state.topoNodePos.clear();
        state.topoNeedsFit = true;
        renderZoneFilters();
        renderTopology({ resetLayout: true, fit: true });
      });
    });
  }

  const TOPO_NODE_W = 216;
  const TOPO_NODE_H = 84;
  const TOPO_COL_GAP = 76;
  const TOPO_ROW_GAP = 28;

  const ZONE_STYLE = {
    internet: { tag: 'EXT', glyph: 'W', color: '#64748b', bg: 'rgba(100, 116, 139, 0.14)' },
    dmz: { tag: 'DMZ', glyph: 'D', color: 'var(--amber)', bg: 'var(--amber-bg)' },
    private_app: { tag: 'APP', glyph: 'A', color: 'var(--accent)', bg: 'var(--accent-soft)' },
    data: { tag: 'DATA', glyph: 'S', color: 'var(--violet)', bg: 'var(--violet-bg)' },
    corporate: { tag: 'CORP', glyph: 'E', color: 'var(--emerald)', bg: 'var(--emerald-bg)' },
    management: { tag: 'MGMT', glyph: 'M', color: '#14b8a6', bg: 'rgba(20, 184, 166, 0.14)' },
    cloud_control_plane: { tag: 'CLOUD', glyph: 'C', color: '#6366f1', bg: 'rgba(99, 102, 241, 0.14)' },
  };

  function getVisibleTopologyComponents() {
    const arch = state.architecture;
    if (!arch || !Array.isArray(arch.components)) return [];
    return state.selectedZoneFilter === 'all'
      ? arch.components
      : arch.components.filter((c) => c.zone === state.selectedZoneFilter);
  }

  const DEVICE_ROLE_BY_TYPE = {
    waf: 'network',
    cdn: 'network',
    load_balancer: 'network',
    api_gateway: 'network',
    firewall: 'network',
    vpn: 'network',
    dns: 'network',
    email_gateway: 'network',
    workstation: 'endpoint',
    web_app: 'workload',
    kubernetes: 'workload',
    vm_server: 'workload',
    serverless: 'workload',
    microservice: 'workload',
    bastion: 'workload',
    database: 'data',
    object_storage: 'data',
    data_warehouse: 'data',
    cache: 'data',
    secrets_manager: 'data',
    idp_sso: 'security_identity',
    iam: 'security_identity',
    active_directory: 'security_identity',
    edr: 'security_identity',
    siem: 'security_identity',
    dlp: 'security_identity',
    cicd: 'security_identity',
    git_repo: 'security_identity',
    container_registry: 'security_identity',
  };

  const DEVICE_ROLE_STYLE = {
    network: { tag: 'NET', glyph: 'N', color: 'var(--amber)', bg: 'var(--amber-bg)', label: { ko: '네트워크 · 경계 장비', en: 'Network / Edge Appliance', ja: 'ネットワーク・境界機器' } },
    workload: { tag: 'SRV', glyph: 'S', color: 'var(--accent)', bg: 'var(--accent-soft)', label: { ko: '서버 · 워크로드', en: 'Server / Workload', ja: 'サーバ・ワークロード' } },
    endpoint: { tag: 'END', glyph: 'E', color: 'var(--emerald)', bg: 'var(--emerald-bg)', label: { ko: '단말 · 엔드포인트', en: 'Endpoint / Workstation', ja: '端末・エンドポイント' } },
    data: { tag: 'DATA', glyph: 'D', color: 'var(--violet)', bg: 'var(--violet-bg)', label: { ko: '데이터 · 저장소', en: 'Data / Storage', ja: 'データ・ストレージ' } },
    security_identity: { tag: 'SEC', glyph: 'K', color: '#14b8a6', bg: 'rgba(20, 184, 166, 0.14)', label: { ko: '보안 · 인증 · 운영', en: 'Security / Identity / Ops', ja: 'セキュリティ・認証・運用' } },
  };

  const SIEM_MANAGER_TYPES = new Set(['siem']);
  const WAZUH_AGENT_OS_TYPES = new Set([
    'workstation', 'vm_server', 'web_app', 'microservice', 'kubernetes',
    'bastion', 'active_directory', 'database', 'data_warehouse', 'cache', 'cicd',
  ]);

  const MANAGED_AGENTLESS_VENDORS = new Set([
    'aws_rds', 'rds', 'gcp_cloudsql', 'azure_sql', 'aws_dynamodb', 'dynamodb',
    'snowflake', 'gcp_bigquery', 'bigquery', 'aws_redshift', 'redshift',
    'aws_elasticache', 'github_actions', 'circleci', 'aws_lambda',
    'gcp_cloud_functions', 'azure_functions', 'aws_fargate',
  ]);

  function getWazuhCollectionRole(comp) {
    if (!comp) return 'agentless_collector';
    const tp = String(comp.type || '').toLowerCase();
    if (tp.startsWith('endpoint:')) return 'wazuh_agent';
    if (SIEM_MANAGER_TYPES.has(tp)) return 'siem_manager';
    const vd = String(comp.vendor || '').toLowerCase();
    if (vd && MANAGED_AGENTLESS_VENDORS.has(vd)) return 'agentless_collector';
    if (WAZUH_AGENT_OS_TYPES.has(tp)) return 'wazuh_agent';
    return 'agentless_collector';
  }

  function getDeviceRole(comp) {
    const fleetEntry = state.fleet && state.fleet.by_component && state.fleet.by_component[comp.id];
    if (fleetEntry && fleetEntry.role) return fleetEntry.role;
    return DEVICE_ROLE_BY_TYPE[comp.type] || 'workload';
  }

  function getComponentFleetCount(compId) {
    const fleetEntry = state.fleet && state.fleet.by_component && state.fleet.by_component[compId];
    return (fleetEntry && fleetEntry.count) || 1;
  }

  const TIER_ORDER = ['external', 'dmz', 'internal_app', 'corporate', 'internal_data'];
  const EXTERNAL_EDGE_SAAS_TYPES = new Set(['cdn', 'email_gateway', 'idp_sso']);
  const DMZ_PERIMETER_TYPES = new Set(['firewall', 'waf', 'vpn', 'load_balancer', 'api_gateway']);
  const CORPORATE_TYPES = new Set(['workstation', 'active_directory', 'edr', 'dlp']);
  const DATA_CONTROL_TYPES = new Set([
    'database', 'object_storage', 'data_warehouse', 'cache',
    'secrets_manager', 'siem', 'iam', 'bastion', 'cicd', 'git_repo', 'container_registry',
  ]);

  function classifySecurityTier(comp) {
    const zone = comp.zone || '';
    const tp = comp.type || '';
    const isPublic = comp.exposure === 'public';

    // 1. External / Global Edge / Public SaaS (outside org perimeter)
    if (zone === 'internet') {
      return 'external';
    }
    if (isPublic && (EXTERNAL_EDGE_SAAS_TYPES.has(tp) || tp === 'dns')) {
      return 'external';
    }

    // 2. DMZ / Perimeter (org boundary appliances & public web tier)
    if (zone === 'dmz') {
      return 'dmz';
    }
    if (isPublic && (DMZ_PERIMETER_TYPES.has(tp) || tp === 'web_app')) {
      return 'dmz';
    }

    // 3. Corporate / Employee Endpoints & Office Security
    if (zone === 'corporate' || CORPORATE_TYPES.has(tp)) {
      return 'corporate';
    }

    // 4. Internal Data, Identity Control & Management Plane
    if (zone === 'data' || zone === 'management' || zone === 'cloud_control_plane' || DATA_CONTROL_TYPES.has(tp)) {
      return 'internal_data';
    }

    // 5. Internal App & Workload Tier (private_app)
    return 'internal_app';
  }

  function computeDefaultNodePositions(visibleComps, forceReset = false) {
    if (forceReset) state.topoNodePos.clear();
    const grouped = new Map();
    for (const tier of TIER_ORDER) grouped.set(tier, []);
    for (const comp of visibleComps) {
      const tier = classifySecurityTier(comp);
      grouped.get(tier).push(comp);
    }

    const activeTiers = Array.from(grouped.entries()).filter(([, list]) => list.length > 0);
    const maxRows = Math.max(1, ...activeTiers.map(([, list]) => list.length));
    const maxColH = maxRows * TOPO_NODE_H + Math.max(0, maxRows - 1) * TOPO_ROW_GAP;
    const laneMeta = [];

    activeTiers.forEach(([tierKey, comps], colIdx) => {
      const x = colIdx * (TOPO_NODE_W + TOPO_COL_GAP);
      const colH = comps.length * TOPO_NODE_H + Math.max(0, comps.length - 1) * TOPO_ROW_GAP;
      const yOffset = Math.round((maxColH - colH) / 2);
      comps.forEach((comp, rowIdx) => {
        if (forceReset || !state.topoNodePos.has(comp.id)) {
          state.topoNodePos.set(comp.id, {
            x,
            y: yOffset + rowIdx * (TOPO_NODE_H + TOPO_ROW_GAP),
          });
        }
      });
      laneMeta.push({
        tierKey,
        x: x - 16,
        y: -42,
        w: TOPO_NODE_W + 32,
        h: maxColH + 62,
      });
    });
    state.topoLanesMeta = laneMeta;
  }

  function getMalHitsByComponent() {
    if (state.summary && state.summary.malicious_hits_by_component) {
      const serverMap = state.summary.malicious_hits_by_component;
      if (Object.keys(serverMap).length > 0 || state.summary.malicious_events === 0) {
        return { ...serverMap };
      }
    }
    const counts = {};
    for (const ev of state.events) {
      if (ev.isMalicious && ev.target && ev.target !== '-') {
        counts[ev.target] = (counts[ev.target] || 0) + 1;
      }
    }
    return counts;
  }

  function computeEdgeGeometry(srcPos, dstPos, curveOffset = 0) {
    let x0;
    let y0;
    let cx1;
    let cy1;
    let cx2;
    let cy2;
    let x3;
    let y3;

    if (dstPos.x > srcPos.x + TOPO_NODE_W * 0.45) {
      x0 = srcPos.x + TOPO_NODE_W;
      y0 = srcPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      x3 = dstPos.x;
      y3 = dstPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      const dx = Math.max(46, Math.abs(x3 - x0) * 0.48);
      cx1 = x0 + dx;
      cy1 = y0 + curveOffset;
      cx2 = x3 - dx;
      cy2 = y3 + curveOffset;
    } else if (srcPos.x > dstPos.x + TOPO_NODE_W * 0.45) {
      x0 = srcPos.x;
      y0 = srcPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      x3 = dstPos.x + TOPO_NODE_W;
      y3 = dstPos.y + TOPO_NODE_H / 2 + curveOffset * 0.25;
      const dx = Math.max(46, Math.abs(x0 - x3) * 0.48);
      cx1 = x0 - dx;
      cy1 = y0 + curveOffset;
      cx2 = x3 + dx;
      cy2 = y3 + curveOffset;
    } else if (curveOffset < 0) {
      x0 = srcPos.x;
      y0 = srcPos.y + TOPO_NODE_H / 2;
      x3 = dstPos.x;
      y3 = dstPos.y + TOPO_NODE_H / 2;
      const bulge = Math.min(95, 36 + Math.abs(y3 - y0) * 0.16 + Math.abs(curveOffset) * 0.7);
      cx1 = x0 - bulge;
      cy1 = y0;
      cx2 = x3 - bulge;
      cy2 = y3;
    } else {
      x0 = srcPos.x + TOPO_NODE_W;
      y0 = srcPos.y + TOPO_NODE_H / 2;
      x3 = dstPos.x + TOPO_NODE_W;
      y3 = dstPos.y + TOPO_NODE_H / 2;
      const bulge = Math.min(95, 36 + Math.abs(y3 - y0) * 0.16 + Math.abs(curveOffset) * 0.7);
      cx1 = x0 + bulge;
      cy1 = y0;
      cx2 = x3 + bulge;
      cy2 = y3;
    }

    const d = `M ${x0.toFixed(1)} ${y0.toFixed(1)} C ${cx1.toFixed(1)} ${cy1.toFixed(1)}, ${cx2.toFixed(1)} ${cy2.toFixed(1)}, ${x3.toFixed(1)} ${y3.toFixed(1)}`;
    const lx = 0.125 * x0 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x3;
    const ly = 0.125 * y0 + 0.375 * cy1 + 0.375 * cy2 + 0.125 * y3;
    return { d, lx, ly };
  }

  function updateConnectedEdges(compId) {
    for (const meta of state.topoEdgesMeta) {
      if (meta.srcId !== compId && meta.dstId !== compId) continue;
      const srcPos = state.topoNodePos.get(meta.srcId);
      const dstPos = state.topoNodePos.get(meta.dstId);
      if (!srcPos || !dstPos) continue;
      const geom = computeEdgeGeometry(srcPos, dstPos, meta.curveOffset || 0);
      if (meta.pathEl) meta.pathEl.setAttribute('d', geom.d);
      if (meta.labelGroupEl) {
        meta.labelGroupEl.setAttribute('transform', `translate(${geom.lx.toFixed(1)}, ${geom.ly.toFixed(1)})`);
      }
    }
  }

  function focusTopologyNode(compId) {
    const pos = state.topoNodePos.get(compId);
    const container = $('topology-container');
    if (!pos || !container) return;
    const cw = container.clientWidth || 900;
    const ch = container.clientHeight || 600;
    state.topoZoom = Math.min(2.0, Math.max(0.85, state.topoZoom || 1.0));
    const cx = pos.x + TOPO_NODE_W / 2;
    const cy = pos.y + TOPO_NODE_H / 2;
    state.topoTx = cw / 2 - cx * state.topoZoom;
    state.topoTy = ch / 2 - cy * state.topoZoom;
    applyTopologyTransform();
  }

  function renderMiniMap() {
    const mm = $('topo-minimap');
    const container = $('topology-container');
    if (!mm) return;
    const visibleComps = getVisibleTopologyComponents();
    if (visibleComps.length === 0) {
      mm.innerHTML = '';
      state.topoMinimapBounds = null;
      return;
    }

    const cw = (container && container.clientWidth) || 900;
    const ch = (container && container.clientHeight) || 600;
    const k = state.topoZoom || 1;
    const vx0 = -state.topoTx / k;
    const vy0 = -state.topoTy / k;
    const vw = cw / k;
    const vh = ch / k;

    let minX = vx0;
    let minY = vy0;
    let maxX = vx0 + vw;
    let maxY = vy0 + vh;
    for (const comp of visibleComps) {
      const p = state.topoNodePos.get(comp.id);
      if (!p) continue;
      minX = Math.min(minX, p.x - 18);
      minY = Math.min(minY, p.y - 46);
      maxX = Math.max(maxX, p.x + TOPO_NODE_W + 18);
      maxY = Math.max(maxY, p.y + TOPO_NODE_H + 20);
    }

    const pad = 60;
    minX -= pad;
    minY -= pad;
    maxX += pad;
    maxY += pad;
    const mmW = 180;
    const mmH = 116;
    const spanX = Math.max(1, maxX - minX);
    const spanY = Math.max(1, maxY - minY);
    const scale = Math.min((mmW - 12) / spanX, (mmH - 12) / spanY);
    const offX = (mmW - spanX * scale) / 2;
    const offY = (mmH - spanY * scale) / 2;

    state.topoMinimapBounds = { minX, minY, scale, offX, offY, mmW, mmH };

    const malHits = getMalHitsByComponent();
    const parts = [];
    for (const comp of visibleComps) {
      const p = state.topoNodePos.get(comp.id);
      if (!p) continue;
      const rx = offX + (p.x - minX) * scale;
      const ry = offY + (p.y - minY) * scale;
      const rw = Math.max(5, TOPO_NODE_W * scale);
      const rh = Math.max(3, TOPO_NODE_H * scale);
      const st = ZONE_STYLE[comp.zone] || ZONE_STYLE.private_app;
      const fill = (malHits[comp.id] || 0) > 0 ? 'var(--rose)' : st.color;
      parts.push(`<rect x="${rx.toFixed(1)}" y="${ry.toFixed(1)}" width="${rw.toFixed(1)}" height="${rh.toFixed(1)}" rx="2" fill="${fill}" opacity="0.82"/>`);
    }

    const vrx = offX + (vx0 - minX) * scale;
    const vry = offY + (vy0 - minY) * scale;
    const vrw = Math.max(8, vw * scale);
    const vrh = Math.max(6, vh * scale);
    parts.push(`<rect class="minimap-viewport" x="${vrx.toFixed(1)}" y="${vry.toFixed(1)}" width="${vrw.toFixed(1)}" height="${vrh.toFixed(1)}" rx="2"/>`);
    mm.innerHTML = parts.join('');
  }

  function applyTopologyTransform() {
    const svg = $('topology-svg');
    const container = $('topology-container');
    state.topoZoom = Math.min(3.0, Math.max(0.25, state.topoZoom));
    const vp = svg ? svg.querySelector('#topo-viewport') : null;
    if (vp) {
      vp.setAttribute(
        'transform',
        `translate(${state.topoTx.toFixed(1)}, ${state.topoTy.toFixed(1)}) scale(${state.topoZoom.toFixed(4)})`
      );
    }
    const zoomLabel = $('topo-zoom-label');
    if (zoomLabel) {
      zoomLabel.textContent = `${Math.round(state.topoZoom * 100)}%`;
    }
    if (container) {
      const step = Math.max(8, Math.min(56, 20 * state.topoZoom));
      container.style.backgroundSize = `${step.toFixed(1)}px ${step.toFixed(1)}px`;
      container.style.backgroundPosition = `${(state.topoTx % step).toFixed(1)}px ${(state.topoTy % step).toFixed(1)}px`;
    }
    renderMiniMap();
  }

  function fitTopologyView() {
    const container = $('topology-container');
    const visibleComps = getVisibleTopologyComponents();
    if (visibleComps.length === 0) {
      state.topoZoom = 1.0;
      state.topoTx = 0;
      state.topoTy = 0;
      applyTopologyTransform();
      return;
    }

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const comp of visibleComps) {
      const p = state.topoNodePos.get(comp.id);
      if (!p) continue;
      minX = Math.min(minX, p.x - 18);
      minY = Math.min(minY, p.y - 46);
      maxX = Math.max(maxX, p.x + TOPO_NODE_W + 18);
      maxY = Math.max(maxY, p.y + TOPO_NODE_H + 20);
    }
    if (!Number.isFinite(minX)) return;

    const cw = (container && container.clientWidth > 0) ? container.clientWidth : 900;
    const ch = (container && container.clientHeight > 0) ? container.clientHeight : 600;
    const contentW = Math.max(100, maxX - minX);
    const contentH = Math.max(100, maxY - minY);
    const padW = 96;
    const padH = 128;
    const scale = Math.min(1.1, Math.max(0.35, Math.min((cw - padW) / contentW, (ch - padH) / contentH)));
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    state.topoZoom = scale;
    state.topoTx = cw / 2 - cx * scale;
    state.topoTy = ch / 2 - cy * scale;
    applyTopologyTransform();
  }

  function zoomTopologyAt(factor, clientX = null, clientY = null) {
    const container = $('topology-container');
    const rect = container ? container.getBoundingClientRect() : null;
    const cw = rect && rect.width > 0 ? rect.width : 900;
    const ch = rect && rect.height > 0 ? rect.height : 600;
    const mx = (clientX !== null && rect) ? (clientX - rect.left) : cw / 2;
    const my = (clientY !== null && rect) ? (clientY - rect.top) : ch / 2;

    const prevK = state.topoZoom || 1.0;
    const nextK = Math.min(3.0, Math.max(0.25, prevK * factor));
    const wx = (mx - state.topoTx) / prevK;
    const wy = (my - state.topoTy) / prevK;
    state.topoZoom = nextK;
    state.topoTx = mx - wx * nextK;
    state.topoTy = my - wy * nextK;
    applyTopologyTransform();
  }

  function renderTopology(options = {}) {
    const svg = $('topology-svg');
    const container = $('topology-container');
    const arch = state.architecture;
    state.topoEdgesMeta = [];
    if (!arch || !Array.isArray(arch.components) || arch.components.length === 0) {
      svg.innerHTML = '<text x="50%" y="50%" fill="var(--text-muted)" text-anchor="middle" font-size="14">No topology components parsed yet.</text>';
      renderMiniMap();
      return;
    }

    const visibleComps = getVisibleTopologyComponents();
    computeDefaultNodePositions(visibleComps, Boolean(options.resetLayout));

    const malHitsByComp = getMalHitsByComponent();

    const compById = new Map(visibleComps.map((c) => [c.id, c]));
    const defsHtml = `
      <defs>
        <filter id="node-shadow" x="-10%" y="-10%" width="120%" height="125%">
          <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#09090b" flood-opacity="0.08"/>
        </filter>
        <marker id="arrow-default" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--edge-arrow)"/>
        </marker>
        <marker id="arrow-public" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--amber)"/>
        </marker>
        <marker id="arrow-app" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--accent)"/>
        </marker>
        <marker id="arrow-internal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--emerald)"/>
        </marker>
        <marker id="arrow-threat" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--rose)"/>
        </marker>
        <marker id="arrow-trust" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--violet)"/>
        </marker>
      </defs>
    `;

    const edgeParts = [];
    const pendingEdges = [];
    const pairCounts = new Map();
    for (const edge of arch.edges || []) {
      if (edge.source === edge.target) continue;
      if (!compById.has(edge.source) || !compById.has(edge.target)) continue;
      const pairKey = [edge.source, edge.target].sort().join('||');
      pairCounts.set(pairKey, (pairCounts.get(pairKey) || 0) + 1);
    }
    const pairSeen = new Map();

    (arch.edges || []).forEach((edge, idx) => {
      const srcPos = state.topoNodePos.get(edge.source);
      const dstPos = state.topoNodePos.get(edge.target);
      const srcComp = compById.get(edge.source);
      const dstComp = compById.get(edge.target);
      if (!srcPos || !dstPos || !srcComp || !dstComp || edge.source === edge.target) return;

      const pairKey = [edge.source, edge.target].sort().join('||');
      const totalPair = pairCounts.get(pairKey) || 1;
      const seenIdx = pairSeen.get(pairKey) || 0;
      pairSeen.set(pairKey, seenIdx + 1);
      const curveOffset = totalPair > 1 ? (seenIdx - (totalPair - 1) / 2) * 32 : 0;

      const isThreatEdge = (malHitsByComp[edge.source] || 0) > 0 && (malHitsByComp[edge.target] || 0) > 0;
      const isTrustEdge = edge.edge_type === 'identity_trust';
      let edgeKind = 'default';
      if (isThreatEdge) edgeKind = 'threat';
      else if (isTrustEdge) edgeKind = 'trust';
      else if (srcComp.zone === 'dmz' || srcComp.exposure === 'public') edgeKind = 'public';
      else if (srcComp.zone === 'private_app' || dstComp.zone === 'data') edgeKind = 'app';
      else if (srcComp.zone === 'corporate' || srcComp.zone === 'management') edgeKind = 'internal';

      const geom = computeEdgeGeometry(srcPos, dstPos, curveOffset);
      const edgeCls = edgeKind === 'default' ? 'topo-edge' : `topo-edge edge-${edgeKind}`;
      edgeParts.push(
        `<path id="topo-edge-path-${idx}" class="${edgeCls}" d="${geom.d}" marker-end="url(#arrow-${edgeKind})"/>`
      );
      if (edge.protocol) {
        const labelTxt = isTrustEdge ? `IAM · ${edge.protocol}` : String(edge.protocol);
        const pillW = Math.max(28, labelTxt.length * 6.5 + 12);
        const pillCls = isTrustEdge ? 'topo-edge-pill pill-trust' : 'topo-edge-pill';
        const txtCls = isTrustEdge ? 'topo-edge-label label-trust' : 'topo-edge-label';
        edgeParts.push(
          `<g id="topo-edge-label-${idx}" transform="translate(${geom.lx.toFixed(1)}, ${geom.ly.toFixed(1)})">` +
            `<rect class="${pillCls}" x="${(-pillW / 2).toFixed(1)}" y="-9" width="${pillW.toFixed(1)}" height="18" rx="9"/>` +
            `<text class="${txtCls}" x="0" y="3.5" text-anchor="middle">${escapeHtml(labelTxt)}</text>` +
          '</g>'
        );
      }
      pendingEdges.push({ idx, srcId: edge.source, dstId: edge.target, curveOffset, hasLabel: Boolean(edge.protocol), isThreatEdge });
    });

    const nodeParts = [];
    for (const comp of visibleComps) {
      const pos = state.topoNodePos.get(comp.id);
      if (!pos) continue;
      const hits = malHitsByComp[comp.id] || 0;
      const isSelected = state.selectedNodeId === comp.id;
      const isPublic = comp.exposure === 'public';
      const role = getDeviceRole(comp);
      const wazuhRole = getWazuhCollectionRole(comp);
      const isSiemMgr = wazuhRole === 'siem_manager';
      const roleSt = DEVICE_ROLE_STYLE[role] || DEVICE_ROLE_STYLE.workload;
      const isAppliance = role === 'network';
      const fleetCount = getComponentFleetCount(comp.id);
      const tier = classifySecurityTier(comp, null);
      const isCloudSaasManaged = (c) => {
        if (!c || c.type === 'workstation' || c.type === 'vm_server' || c.type === 'bastion') return false;
        if (c.metadata && c.metadata.hosting_model === 'managed_saas') return true;
        const v = String(c.vendor || '').toLowerCase();
        return [
          'okta', 'aws_iam', 'crowdstrike_falcon', 'github_actions', 'github', 'proofpoint',
          'aws_s3', 'aws_waf', 'aws_apigw', 'aws_rds', 'aws_ecr', 'aws_kms', 'aws_secrets_manager',
          'azure_ad', 'entra_id', 'google_workspace', 'microsoft_365', 'cloudflare', 'cloudflare_waf',
          'aws_cloudfront', 'aws_lambda',
        ].includes(v);
      };
      const getSiemVendorTag = (c) => {
        const v = String((c && c.vendor) || '').toLowerCase();
        if (v.includes('splunk')) return { tag: 'SIEM · SPLUNK', pill: 'SIEM MGR' };
        if (v.includes('elastic')) return { tag: 'SIEM · ELASTIC', pill: 'SIEM MGR' };
        if (v.includes('sentinel')) return { tag: 'SIEM · SENTINEL', pill: 'SIEM MGR' };
        if (v.includes('qradar')) return { tag: 'SIEM · QRADAR', pill: 'SIEM MGR' };
        if (v.includes('wazuh')) return { tag: 'SIEM · WAZUH', pill: 'WAZUH #000' };
        return { tag: 'SIEM · MGR', pill: 'SIEM MGR' };
      };
      const siemInfo = isSiemMgr ? getSiemVendorTag(comp) : null;
      const tagText = isSiemMgr
        ? siemInfo.tag
        : isAppliance
          ? (tier === 'external' ? 'NET · EXT' : 'NET · DMZ')
          : `${roleSt.tag} · ${(ZONE_STYLE[comp.zone] || ZONE_STYLE.private_app).tag}`;
      const zoneCls = comp.zone ? `zone-${escapeHtml(comp.zone)}` : '';
      const liveOv = state.liveOverlay && state.liveOverlay.running ? state.liveOverlay : null;
      const isLiveIso = Boolean(liveOv && Array.isArray(liveOv.isolated_components) && liveOv.isolated_components.includes(comp.id));
      const isLiveHit = Boolean(liveOv && !isLiveIso && liveOv.hits_by_component && (liveOv.hits_by_component[comp.id] || 0) > 0);
      const cls = [
        'topo-node',
        zoneCls,
        isAppliance ? 'topo-node-appliance' : '',
        isSiemMgr ? 'topo-node-siem' : '',
        isPublic ? 'exposed' : '',
        hits > 0 ? 'threatened' : '',
        isLiveHit ? 'live-hit' : '',
        isLiveIso ? 'live-isolated' : '',
        isSelected ? 'selected' : '',
      ]
        .filter(Boolean)
        .join(' ');
      const typeInfo = getAssetTypeInfo ? getAssetTypeInfo(comp.type) : { label: comp.type, desc: '' };
      const rawName = typeInfo.label || comp.name || comp.id;
      const label = rawName.length > 18 ? `${rawName.slice(0, 17)}…` : rawName;
      const isManagedSaas = isCloudSaasManaged(comp);
      const rawSub = isManagedSaas ? `${comp.id} · SaaS / Managed` : `${comp.id} · ${comp.ip_address || '-'}`;
      const sub = rawSub.length > 29 ? `${rawSub.slice(0, 28)}…` : rawSub;
      const hoverDesc = typeInfo.desc ? ` — ${typeInfo.desc}` : '';

      nodeParts.push(`<g class="${cls}" data-node-id="${escapeHtml(comp.id)}" transform="translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})">`);
      nodeParts.push(`<title>${escapeHtml(rawName)} [${escapeHtml(comp.id)}]${escapeHtml(hoverDesc)} (${escapeHtml(roleSt.tag)} ×${fleetCount})</title>`);
      if (fleetCount > 1) {
        nodeParts.push(`<rect class="topo-node-stack" x="5" y="5" width="${TOPO_NODE_W}" height="${TOPO_NODE_H}" rx="10"/>`);
      }
      nodeParts.push(`<rect class="node-box topo-node-bg" x="0" y="0" width="${TOPO_NODE_W}" height="${TOPO_NODE_H}" rx="${isAppliance ? '4' : '10'}" filter="url(#node-shadow)"/>`);
      nodeParts.push(`<rect x="10" y="10" width="22" height="22" rx="${isAppliance ? '3' : '6'}" fill="${roleSt.bg}" stroke="${roleSt.color}" stroke-width="1.2"/>`);
      nodeParts.push(`<text x="21" y="24.5" fill="${roleSt.color}" font-size="11" font-weight="800" text-anchor="middle">${escapeHtml(roleSt.glyph)}</text>`);
      nodeParts.push(`<text class="node-zone-tag" x="38" y="24.5" fill="${roleSt.color}">${escapeHtml(tagText)}</text>`);

      if (isSiemMgr) {
        const mgrW = 72;
        const mgrX = TOPO_NODE_W - mgrW - 10;
        nodeParts.push(`<rect class="topo-siem-pill" x="${mgrX.toFixed(1)}" y="12" width="${mgrW}" height="17" rx="5"/>`);
        nodeParts.push(`<text class="topo-siem-text" x="${(mgrX + mgrW / 2).toFixed(1)}" y="23.5" text-anchor="middle">${escapeHtml(siemInfo.pill)}</text>`);
      } else {
        const fleetStr = `×${fleetCount}`;
        const fleetW = Math.max(28, fleetStr.length * 6.5 + 10);
        const fleetX = TOPO_NODE_W - fleetW - 10;
        const scaledCls = fleetCount > 1 ? ' is-scaled' : '';
        nodeParts.push(`<rect class="topo-fleet-pill${scaledCls}" x="${fleetX.toFixed(1)}" y="12" width="${fleetW.toFixed(1)}" height="17" rx="5"/>`);
        nodeParts.push(`<text class="topo-fleet-text${scaledCls}" x="${(fleetX + fleetW / 2).toFixed(1)}" y="23.5" text-anchor="middle">${escapeHtml(fleetStr)}</text>`);
      }

      if (hits > 0) {
        const atkW = 46;
        const atkX = TOPO_NODE_W - atkW - 10;
        nodeParts.push(`<rect class="topo-badge-atk" x="${atkX}" y="38" width="${atkW}" height="16" rx="5"/>`);
        nodeParts.push(`<text class="topo-badge-atk-text" x="${atkX + atkW / 2}" y="49" text-anchor="middle">${hits} ATK</text>`);
      }
      nodeParts.push(`<text class="topo-title" x="12" y="51">${escapeHtml(label)}</text>`);
      nodeParts.push(`<text class="topo-sub" x="12" y="70">${escapeHtml(sub)}</text>`);
      nodeParts.push(`<g class="topo-live-badges">${buildLiveBadgesMarkup(comp.id, liveOv)}</g>`);
      nodeParts.push(`<circle class="node-handle" cx="0" cy="${TOPO_NODE_H / 2}" r="4.5"/>`);
      nodeParts.push(`<circle class="node-handle" cx="${TOPO_NODE_W}" cy="${TOPO_NODE_H / 2}" r="4.5"/>`);
      nodeParts.push('</g>');
    }

    const laneParts = (state.topoLanesMeta || []).map((lane) => {
      const title = t(`graph.lane.${lane.tierKey}`);
      return (
        `<g class="topo-lane">` +
          `<rect class="topo-lane-bg lane-${escapeHtml(lane.tierKey)}" x="${lane.x.toFixed(1)}" y="${lane.y.toFixed(1)}" width="${lane.w.toFixed(1)}" height="${lane.h.toFixed(1)}" rx="14"/>` +
          `<text class="topo-lane-title" x="${(lane.x + 14).toFixed(1)}" y="${(lane.y + 22).toFixed(1)}">${escapeHtml(title)}</text>` +
        '</g>'
      );
    });

    stopTopologyFlowAnimation();
    svg.innerHTML = `${defsHtml}<g id="topo-viewport"><g id="topo-lanes">${laneParts.join('')}</g><g id="topo-edges">${edgeParts.join('')}</g><g id="topo-nodes">${nodeParts.join('')}</g><g id="topo-planned-layer"></g><g id="topo-anim-layer"></g></g>`;

    state.topoEdgesMeta = pendingEdges.map((p) => ({
      srcId: p.srcId,
      dstId: p.dstId,
      curveOffset: p.curveOffset || 0,
      isThreatEdge: Boolean(p.isThreatEdge),
      pathEl: svg.querySelector(`#topo-edge-path-${p.idx}`),
      labelGroupEl: p.hasLabel ? svg.querySelector(`#topo-edge-label-${p.idx}`) : null,
    }));

    applySelectionFocus();
    renderPlannedPathOverlay();

    svg.querySelectorAll('.topo-node').forEach((el) => {
      el.addEventListener('click', (ev) => {
        ev.stopPropagation();
        if (state.topoSuppressClick) return;
        const nodeId = el.getAttribute('data-node-id');
        state.selectedNodeId = state.selectedNodeId === nodeId ? null : nodeId;
        applySelectionFocus();
    renderPlannedPathOverlay();
        renderNodeInspector();
      });
    });

    svg.onclick = (ev) => {
      if (state.topoSuppressClick) return;
      if (ev.target === svg || (ev.target && ev.target.classList && ev.target.classList.contains('topo-lane-bg'))) {
        if (state.selectedNodeId) {
          state.selectedNodeId = null;
          applySelectionFocus();
    renderPlannedPathOverlay();
          renderNodeInspector();
        }
      }
    };

    if (options.fit || (state.topoNeedsFit && container && container.clientWidth > 0)) {
      state.topoNeedsFit = false;
      fitTopologyView();
    } else {
      applyTopologyTransform();
    }
    renderNodeInspector();
  }

  function stopTopologyFlowAnimation(hideHud = true) {
    if (state.topoFlowAnimId !== null) {
      cancelAnimationFrame(state.topoFlowAnimId);
      state.topoFlowAnimId = null;
    }
    if (state.pbTimer !== null) {
      clearTimeout(state.pbTimer);
      state.pbTimer = null;
    }
    state.pbPaused = false;
    const svg = $('topology-svg');
    if (svg) {
      const layer = svg.querySelector('#topo-anim-layer');
      if (layer && hideHud) layer.innerHTML = '';
      svg.querySelectorAll('.topo-edge.sim-edge-active').forEach((el) => el.classList.remove('sim-edge-active'));
      svg.querySelectorAll('.topo-node.sim-node-active-hit').forEach((el) => el.classList.remove('sim-node-active-hit'));
    }
    if (hideHud) {
      const hud = $('topo-playback-hud');
      if (hud) hud.classList.add('hidden');
      state.pbSteps = [];
      state.pbIdx = -1;
    }
    const replayBtn = $('btn-replay-flow');
    if (replayBtn) {
      replayBtn.classList.remove('is-playing');
      replayBtn.textContent = t('graph.replay');
    }
    const pauseBtn = $('btn-pb-pause');
    if (pauseBtn) pauseBtn.innerHTML = '&#9208;';
  }

  function buildAttackPlaybackSteps() {
    const malEvents = (state.events || [])
      .filter((ev) => ev.isMalicious && ev.target && state.topoNodePos.has(ev.target))
      .slice()
      .sort((a, b) => (a.tsMs || 0) - (b.tsMs || 0));

    const steps = [];
    const lastNodeByActor = new Map();
    const seenDedup = new Set();

    for (const ev of malEvents) {
      const prevNode = lastNodeByActor.get(ev.actor) || null;
      const dedupKey = `${ev.actor}|${prevNode || 'START'}|${ev.target}|${ev.mitre || ev.action}`;
      if (seenDedup.has(dedupKey)) {
        lastNodeByActor.set(ev.actor, ev.target);
        continue;
      }
      seenDedup.add(dedupKey);
      steps.push({
        stepNum: steps.length + 1,
        actor: ev.actor,
        srcId: prevNode,
        dstId: ev.target,
        isOrigin: prevNode === null,
        tsStr: ev.tsStr ? ev.tsStr.slice(11, 19) : '--:--:--',
        mitre: ev.mitre || '',
        tactic: ev.tactic || '',
        action: ev.action || '',
        source: ev.source || '',
      });
      lastNodeByActor.set(ev.actor, ev.target);
      if (steps.length >= 18) break;
    }
    return steps;
  }

  function buildPlaybackPathD(srcPos, dstPos, isOrigin) {
    if (isOrigin || !srcPos) {
      const x1 = dstPos.x;
      const y1 = dstPos.y + TOPO_NODE_H / 2;
      const x0 = x1 - 76;
      const y0 = y1;
      return `M ${x0.toFixed(1)} ${y0.toFixed(1)} L ${x1.toFixed(1)} ${y1.toFixed(1)}`;
    }
    if (srcPos.x === dstPos.x && srcPos.y === dstPos.y) return null;
    const geom = computeEdgeGeometry(srcPos, dstPos, -18);
    return geom.d;
  }

  function renderPlaybackUpToStep(targetIdx, animateCurrent = true) {
    const svg = $('topology-svg');
    const steps = state.pbSteps;
    if (!svg || !steps || steps.length === 0) return;
    const layer = svg.querySelector('#topo-anim-layer');
    if (!layer) return;

    if (state.topoFlowAnimId !== null) {
      cancelAnimationFrame(state.topoFlowAnimId);
      state.topoFlowAnimId = null;
    }

    const SVG_NS = 'http://www.w3.org/2000/svg';
    layer.innerHTML = '';
    svg.querySelectorAll('.topo-node.sim-node-active-hit').forEach((el) => el.classList.remove('sim-node-active-hit'));

    const idx = Math.max(0, Math.min(steps.length - 1, targetIdx));
    state.pbIdx = idx;
    const cur = steps[idx];

    const badgeCountPerNode = new Map();
    let activeTrailEl = null;

    for (let i = 0; i <= idx; i++) {
      const s = steps[i];
      const srcPos = s.srcId ? state.topoNodePos.get(s.srcId) : null;
      const dstPos = state.topoNodePos.get(s.dstId);
      if (!dstPos) continue;
      const isCurrent = i === idx;

      const d = buildPlaybackPathD(srcPos, dstPos, s.isOrigin);
      if (d) {
        const trail = document.createElementNS(SVG_NS, 'path');
        trail.setAttribute('d', d);
        trail.setAttribute('class', isCurrent ? 'sim-attack-trail' : 'sim-attack-trail is-past');
        trail.setAttribute('marker-end', 'url(#arrow-threat)');
        layer.appendChild(trail);
        if (isCurrent) activeTrailEl = trail;

        if (s.isOrigin) {
          const ox = dstPos.x - 76;
          const oy = dstPos.y + TOPO_NODE_H / 2;
          const pillW = 64;
          const originRect = document.createElementNS(SVG_NS, 'rect');
          originRect.setAttribute('x', (ox - pillW / 2).toFixed(1));
          originRect.setAttribute('y', (oy - 22).toFixed(1));
          originRect.setAttribute('width', String(pillW));
          originRect.setAttribute('height', '16');
          originRect.setAttribute('rx', '8');
          originRect.setAttribute('class', 'sim-origin-pill');
          layer.appendChild(originRect);

          const originTxt = document.createElementNS(SVG_NS, 'text');
          originTxt.setAttribute('x', ox.toFixed(1));
          originTxt.setAttribute('y', (oy - 11).toFixed(1));
          originTxt.setAttribute('text-anchor', 'middle');
          originTxt.setAttribute('class', 'sim-origin-text');
          originTxt.textContent = t('graph.pb_origin');
          layer.appendChild(originTxt);
        }
      }

      const prevBadges = badgeCountPerNode.get(s.dstId) || 0;
      badgeCountPerNode.set(s.dstId, prevBadges + 1);
      const bx = dstPos.x + 10 + prevBadges * 22;
      const by = dstPos.y - 2;

      const circ = document.createElementNS(SVG_NS, 'circle');
      circ.setAttribute('cx', bx.toFixed(1));
      circ.setAttribute('cy', by.toFixed(1));
      circ.setAttribute('r', '10');
      circ.setAttribute('class', s.isOrigin ? 'sim-step-badge-bg is-origin' : 'sim-step-badge-bg');
      layer.appendChild(circ);

      const numTxt = document.createElementNS(SVG_NS, 'text');
      numTxt.setAttribute('x', bx.toFixed(1));
      numTxt.setAttribute('y', (by + 3.5).toFixed(1));
      numTxt.setAttribute('text-anchor', 'middle');
      numTxt.setAttribute('class', 'sim-step-badge-text');
      numTxt.textContent = String(s.stepNum);
      layer.appendChild(numTxt);
    }

    const dstNodeEl = svg.querySelector(`.topo-node[data-node-id="${CSS.escape(cur.dstId)}"]`);
    if (dstNodeEl) dstNodeEl.classList.add('sim-node-active-hit');

    const hud = $('topo-playback-hud');
    if (hud) hud.classList.remove('hidden');
    $('pb-step-badge').textContent = `STEP ${idx + 1} / ${steps.length}`;
    $('pb-time').textContent = `${cur.tsStr} UTC`;
    const techInfo = cur.mitre ? getTechniqueInfo(cur.mitre) : null;
    $('pb-mitre').textContent = cur.mitre
      ? `${cur.mitre} · ${techInfo ? techInfo.name : cur.tactic}`
      : (cur.tactic || cur.source);

    const dstLabel = formatComponentLabel ? formatComponentLabel(cur.dstId) : cur.dstId;
    const srcLabel = formatComponentLabel ? formatComponentLabel(cur.srcId) : cur.srcId;
    if (cur.isOrigin) {
      $('pb-route').textContent = `[${t('graph.pb_origin')}]  →  #${cur.stepNum} ${dstLabel}`;
    } else if (cur.srcId === cur.dstId) {
      $('pb-route').textContent = `#${cur.stepNum} ${dstLabel}  ${t('graph.pb_same_host')}`;
    } else {
      $('pb-route').textContent = `${srcLabel}  →  #${cur.stepNum} ${dstLabel}`;
    }
    $('pb-desc').textContent = `${cur.actor} · ${cur.action} (${cur.source})`;
    $('pb-bar').style.width = `${Math.round(((idx + 1) / steps.length) * 100)}%`;

    const dstPos = state.topoNodePos.get(cur.dstId);
    const spawnRing = () => {
      if (!dstPos) return;
      const ring = document.createElementNS(SVG_NS, 'circle');
      ring.setAttribute('cx', (dstPos.x + TOPO_NODE_W / 2).toFixed(1));
      ring.setAttribute('cy', (dstPos.y + TOPO_NODE_H / 2).toFixed(1));
      ring.setAttribute('r', '34');
      ring.setAttribute('class', 'sim-impact-ring');
      layer.appendChild(ring);
      setTimeout(() => ring.remove(), 860);
    };

    if (animateCurrent && activeTrailEl && typeof activeTrailEl.getTotalLength === 'function') {
      const len = activeTrailEl.getTotalLength();
      if (Number.isFinite(len) && len > 1) {
        const dot = document.createElementNS(SVG_NS, 'circle');
        dot.setAttribute('r', '6');
        dot.setAttribute('class', 'sim-packet-threat');
        layer.appendChild(dot);

        const startT = performance.now();
        const dur = 720;
        const tick = (now) => {
          const p = Math.min(1, (now - startT) / dur);
          const eased = p < 0.5 ? 2 * p * p : 1 - Math.pow(-2 * p + 2, 2) / 2;
          const pt = activeTrailEl.getPointAtLength(eased * len);
          dot.setAttribute('cx', pt.x.toFixed(1));
          dot.setAttribute('cy', pt.y.toFixed(1));
          if (p < 1) {
            state.topoFlowAnimId = requestAnimationFrame(tick);
          } else {
            state.topoFlowAnimId = null;
            dot.remove();
            spawnRing();
          }
        };
        state.topoFlowAnimId = requestAnimationFrame(tick);
      } else {
        spawnRing();
      }
    } else if (animateCurrent) {
      spawnRing();
    }
  }

  function scheduleNextPlaybackStep() {
    if (state.pbTimer !== null) {
      clearTimeout(state.pbTimer);
      state.pbTimer = null;
    }
    if (state.pbPaused || state.pbSteps.length === 0) return;
    if (state.pbIdx >= state.pbSteps.length - 1) {
      const replayBtn = $('btn-replay-flow');
      if (replayBtn) {
        replayBtn.classList.remove('is-playing');
        replayBtn.textContent = t('graph.replay');
      }
      const pauseBtn = $('btn-pb-pause');
      if (pauseBtn) pauseBtn.innerHTML = '&#9654;';
      return;
    }
    state.pbTimer = setTimeout(() => {
      state.pbTimer = null;
      if (state.pbPaused) return;
      renderPlaybackUpToStep(state.pbIdx + 1, true);
      scheduleNextPlaybackStep();
    }, 1150);
  }

  function playTopologyFlowAnimation() {
    stopTopologyFlowAnimation(true);
    const steps = buildAttackPlaybackSteps();
    if (steps.length === 0) {
      const hud = $('topo-playback-hud');
      if (hud) {
        hud.classList.remove('hidden');
        $('pb-step-badge').textContent = '0 / 0';
        $('pb-time').textContent = '';
        $('pb-mitre').textContent = '';
        $('pb-route').textContent = t('graph.pb_no_attack');
        $('pb-desc').textContent = '';
        $('pb-bar').style.width = '0%';
      }
      return;
    }

    state.pbSteps = steps;
    state.pbPaused = false;
    const replayBtn = $('btn-replay-flow');
    if (replayBtn) {
      replayBtn.classList.add('is-playing');
      replayBtn.textContent = t('graph.replaying');
    }
    const pauseBtn = $('btn-pb-pause');
    if (pauseBtn) pauseBtn.innerHTML = '&#9208;';

    renderPlaybackUpToStep(0, true);
    scheduleNextPlaybackStep();
  }

  let inspSelectedNodeId = null;
  let inspFilterQuery = '';
  let inspFilterSubnet = '';
  let inspFilterGroup = '';
  let inspFilterCategory = '';

  const FALLBACK_ZONE_PREFIX = {
    dmz: '10.10',
    corporate: '10.20',
    private_app: '10.30',
    data: '10.40',
    management: '10.50',
    cloud_control_plane: '10.60',
    internet: '198.51.100',
  };

  function ipToSubnet24(ip) {
    if (!ip) return '';
    const parts = String(ip).trim().split('.');
    return parts.length === 4 && parts.every((p) => /^\d+$/.test(p))
      ? `${parts[0]}.${parts[1]}.${parts[2]}.0/24`
      : '';
  }

  function applySelectionFocus() {
    const svg = $('topology-svg');
    if (!svg) return;
    const selId = state.selectedNodeId;
    const connectedNodes = new Set();
    if (selId) {
      connectedNodes.add(selId);
      (state.topoEdgesMeta || []).forEach((em) => {
        if (em.srcId === selId || em.dstId === selId) {
          connectedNodes.add(em.srcId);
          connectedNodes.add(em.dstId);
        }
      });
    }
    svg.querySelectorAll('.topo-node').forEach((n) => {
      const nid = n.getAttribute('data-node-id');
      n.classList.toggle('selected', Boolean(selId && nid === selId));
      n.classList.toggle('is-flow-connected', Boolean(selId && connectedNodes.has(nid)));
      n.classList.toggle('is-dimmed', Boolean(selId && !connectedNodes.has(nid)));
    });
    (state.topoEdgesMeta || []).forEach((em) => {
      const isConn = Boolean(selId && (em.srcId === selId || em.dstId === selId));
      if (em.pathEl) {
        em.pathEl.classList.toggle('is-flow-connected', isConn);
        em.pathEl.classList.toggle('is-dimmed', Boolean(selId && !isConn));
      }
      if (em.labelGroupEl) {
        em.labelGroupEl.classList.toggle('is-dimmed', Boolean(selId && !isConn));
      }
    });
  }

  function renderNodeInspector() {
    const pane = $('node-inspector');
    const arch = state.architecture;
    if (!arch || !state.selectedNodeId) {
      inspSelectedNodeId = null;
      inspFilterQuery = '';
      inspFilterSubnet = '';
      inspFilterGroup = '';
      inspFilterCategory = '';
      pane.innerHTML = `<p class="muted">${escapeHtml(t('graph.inspector_empty'))}</p>`;
      return;
    }
    if (inspSelectedNodeId !== state.selectedNodeId) {
      inspSelectedNodeId = state.selectedNodeId;
      inspFilterQuery = '';
      inspFilterSubnet = '';
      inspFilterGroup = '';
      inspFilterCategory = '';
    }
    const comp = (arch.components || []).find((c) => c.id === state.selectedNodeId);
    if (!comp) return;
    const fmtComp = (cid) => (formatComponentLabel ? formatComponentLabel(cid) : cid);
    const inbound = (arch.edges || []).filter((e) => e.target === comp.id).map((e) => `${fmtComp(e.source)} (${e.protocol})`);
    const outbound = (arch.edges || []).filter((e) => e.source === comp.id).map((e) => `${fmtComp(e.target)} (${e.protocol})`);
    const malHits = getMalHitsByComponent();
    const malCount = malHits[comp.id] || 0;
    const role = getDeviceRole(comp);
    const wazuhRole = getWazuhCollectionRole(comp);
    const wazuhRoleLabel = wazuhRole === 'siem_manager'
      ? t('insp.wazuh_siem_manager')
      : (wazuhRole === 'wazuh_agent' ? t('insp.wazuh_agent') : t('insp.wazuh_agentless'));
    const wazuhRoleColor = wazuhRole === 'siem_manager'
      ? '#0d9488'
      : (wazuhRole === 'wazuh_agent' ? '#16a34a' : '#d97706');
    const roleSt = DEVICE_ROLE_STYLE[role] || DEVICE_ROLE_STYLE.workload;
    const roleLabel = (roleSt.label && (roleSt.label[state.lang] || roleSt.label.en)) || roleSt.tag;
    const fleetEntry = (state.fleet && state.fleet.by_component && state.fleet.by_component[comp.id]) || null;
    const fleetCount = (fleetEntry && fleetEntry.count) || 1;
    const presetName = (state.fleet && state.fleet.preset) || $('scale-preset').value || 'tiny';
    const typeInfo = getAssetTypeInfo ? getAssetTypeInfo(comp.type) : { label: comp.type, desc: '' };
    const rarityKey = (fleetEntry && fleetEntry.rarity) || (fleetCount === 1 ? 'singleton' : (fleetCount === 2 ? 'ha_pair' : 'scaled_fleet'));
    const rarityLabel = state.lang === 'ko'
      ? (rarityKey === 'singleton' ? '단일 핵심 자산 (희소)' : (rarityKey === 'ha_pair' ? '이중화 (HA ×2)' : `확장 플릿 (×${fleetCount})`))
      : (rarityKey === 'singleton' ? 'Singleton Core' : (rarityKey === 'ha_pair' ? 'HA Pair (×2)' : `Scaled Fleet (×${fleetCount})`));
    const instances = (fleetEntry && Array.isArray(fleetEntry.instances)) ? fleetEntry.instances : [];
    const fallbackSn = ipToSubnet24(comp.ip_address);
    const fallbackPrefix = FALLBACK_ZONE_PREFIX[comp.zone] || '10.30';
    const fallbackZoneCidr = fallbackPrefix.split('.').length === 3 ? `${fallbackPrefix}.0/24` : `${fallbackPrefix}.0.0/16`;
    const internalNet = (fleetEntry && fleetEntry.internal_network) || {
      zone: comp.zone,
      zone_cidr: fallbackZoneCidr,
      subnets: fallbackSn ? [fallbackSn] : [],
      subnet_count: fallbackSn ? 1 : 0,
    };
    const netSubnets = (internalNet && Array.isArray(internalNet.subnets)) ? internalNet.subnets : [];
    const internalNetHtml = internalNet
      ? `<div style="margin-top:8px; padding-top:8px; border-top:1px solid var(--border)">` +
          `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">` +
            `<div class="kv-key">${escapeHtml(t('insp.internal_net'))}</div>` +
            ((inspFilterSubnet || inspFilterGroup || inspFilterCategory || inspFilterQuery)
              ? `<button type="button" class="btn-link" data-insp-reset="1" style="font-size:10.5px;">${escapeHtml(t('insp.filter_reset'))}</button>`
              : '') +
          `</div>` +
          `<div class="kv-row" style="margin-bottom:4px;"><span class="kv-key">${escapeHtml(t('insp.zone_cidr'))}</span><span class="mono" style="font-weight:700;">${escapeHtml(internalNet.zone_cidr || '-')}</span></div>` +
          (netSubnets.length > 0
            ? `<div class="kv-key" style="margin-bottom:3px;font-size:10.5px;">${escapeHtml(t('insp.subnets'))} (${internalNet.subnet_count || netSubnets.length})</div>` +
              `<div style="display:flex;flex-wrap:wrap;gap:4px;">` +
                netSubnets.map((sn) => {
                  const isActiveSn = inspFilterSubnet === sn;
                  const snStyle = isActiveSn
                    ? 'font-size:10px;padding:1px 6px;cursor:pointer;border-color:var(--accent);background:var(--accent-soft);color:var(--accent);font-weight:700;'
                    : 'font-size:10px;padding:1px 6px;cursor:pointer;';
                  return `<button type="button" class="pill mono" data-insp-subnet="${escapeHtml(sn)}" style="${snStyle}" title="${escapeHtml(t('insp.click_filter_hint'))}">${escapeHtml(sn)}</button>`;
                }).join('') +
              `</div>`
            : '') +
        `</div>`
      : '';

    const classifications = (fleetEntry && Array.isArray(fleetEntry.classifications)) ? fleetEntry.classifications : [];
    const roleBreakdown = (fleetEntry && Array.isArray(fleetEntry.role_breakdown)) ? fleetEntry.role_breakdown : [];
    const osBreakdown = (fleetEntry && fleetEntry.os_breakdown && typeof fleetEntry.os_breakdown === 'object') ? fleetEntry.os_breakdown : {};
    const osEntries = Object.entries(osBreakdown);
    const hasGroupDetails = classifications.length > 0 && (fleetCount > 1 || comp.type === 'workstation' || roleBreakdown.length > 0);
    const groupTitle = comp.type === 'workstation' ? t('insp.group_dept') : t('insp.group_breakdown');
    const osBarHtml = osEntries.length > 0
      ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:6px;">` +
          `<span class="muted" style="font-size:10.5px;align-self:center;margin-right:2px;">${escapeHtml(t('insp.os_mix'))}:</span>` +
          osEntries.map(([osName, osCnt]) => `<span class="badge mono" style="font-size:10px;">${escapeHtml(osName)} ×${escapeHtml(osCnt)}</span>`).join('') +
        `</div>`
      : '';
    const roleBarHtml = roleBreakdown.length > 0
      ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:6px;">` +
          roleBreakdown.map((rb) => {
            const isActCat = inspFilterCategory === rb.category;
            const catStyle = isActCat
              ? 'font-size:10px;padding:1px 6px;cursor:pointer;border-color:var(--accent);background:var(--accent-soft);color:var(--accent);font-weight:700;'
              : 'font-size:10px;padding:1px 6px;cursor:pointer;';
            return `<button type="button" class="pill mono" data-insp-category="${escapeHtml(rb.category)}" style="${catStyle}" title="${escapeHtml(t('insp.click_filter_hint'))}">${escapeHtml(rb.label)} ×${escapeHtml(rb.count)}</button>`;
          }).join('') +
        `</div>`
      : '';
    const groupHtml = hasGroupDetails
      ? `<div style="margin-top:8px; padding-top:8px; border-top:1px solid var(--border)">` +
          `<div class="kv-key" style="margin-bottom:5px">${escapeHtml(groupTitle)} (${classifications.length})</div>` +
          osBarHtml +
          roleBarHtml +
          `<div style="max-height:170px; overflow-y:auto; display:flex; flex-direction:column; gap:4px;">` +
            classifications.map((cls) => {
              const isAct = inspFilterGroup === cls.name;
              const bg = isAct ? 'var(--accent-soft)' : 'var(--surface-2, rgba(148,163,184,0.1))';
              const bd = isAct ? '1px solid var(--accent)' : '1px solid transparent';
              return (
                `<button type="button" data-insp-group="${escapeHtml(cls.name)}" title="${escapeHtml(t('insp.click_filter_hint'))}" ` +
                `style="text-align:left;width:100%;font-size:11px;padding:4px 6px;border-radius:5px;background:${bg};border:${bd};cursor:pointer;color:inherit;">` +
                  `<div style="display:flex; justify-content:space-between; gap:8px;">` +
                    `<strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(cls.name)}</strong>` +
                    `<span class="mono" style="font-weight:700;color:var(--accent);">×${escapeHtml(cls.count)}</span>` +
                  `</div>` +
                  `<div class="muted mono" style="font-size:10px; display:flex; justify-content:space-between; gap:6px; margin-top:2px;">` +
                    `<span>${escapeHtml(cls.subnet || '-')}</span>` +
                    (cls.os_mix ? `<span>${escapeHtml(cls.os_mix)}</span>` : '') +
                  `</div>` +
                `</button>`
              );
            }).join('') +
          `</div>` +
        `</div>`
      : '';

    const getFilteredInstances = () => {
      const q = inspFilterQuery.trim().toLowerCase();
      return instances.filter((inst) => {
        if (inspFilterSubnet && (inst.subnet_cidr || ipToSubnet24(inst.ip_address)) !== inspFilterSubnet) return false;
        if (inspFilterGroup && inst.department !== inspFilterGroup && inst.sub_role !== inspFilterGroup) return false;
        if (inspFilterCategory && inst.category !== inspFilterCategory) return false;
        if (q) {
          const hay = `${inst.instance_id || ''} ${inst.ip_address || ''} ${inst.department || ''} ${inst.sub_role || ''} ${inst.os_type || ''} ${inst.username || ''} ${inst.category || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    };

    const buildFilteredInstancesHtml = (filtered) => {
      const q = inspFilterQuery.trim().toLowerCase();
      if (filtered.length === 0) {
        return `<div class="muted" style="font-size:10.5px;padding:4px;">${escapeHtml(t('insp.instances_empty'))}</div>`;
      }
      return filtered.map((inst) => {
        const tagParts = [];
        if (inst.department) tagParts.push(inst.department);
        else if (inst.sub_role) tagParts.push(inst.sub_role);
        if (inst.os_type) tagParts.push(inst.os_type);
        const tagTxt = tagParts.join(' · ');
        return (
          `<div class="mono" style="font-size:10.5px; display:flex; justify-content:space-between; align-items:center; gap:6px; padding:3px 6px; border-radius:4px; background:var(--surface-2, rgba(148,163,184,0.1));">` +
            `<div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(inst.fqdn || '')}">` +
              `<span>${escapeHtml(inst.instance_id)}</span>` +
              (tagTxt ? ` <span class="muted" style="font-size:9.5px;">[${escapeHtml(tagTxt)}]</span>` : '') +
            `</div>` +
            `<span class="muted" style="flex-shrink:0;">${escapeHtml(inst.ip_address)}</span>` +
          `</div>`
        );
      }).join('') + (fleetEntry && fleetEntry.instances_truncated && !q && !inspFilterSubnet && !inspFilterGroup && !inspFilterCategory
        ? `<div class="muted mono" style="font-size:10.5px; padding-left:4px;">+ ${fleetCount - instances.length} more…</div>`
        : '');
    };

    const initialFiltered = getFilteredInstances();
    const instHtml = instances.length > 0
      ? `<div style="margin-top:8px; padding-top:8px; border-top:1px solid var(--border)">` +
          `<div class="kv-key insp-inst-count" style="margin-bottom:4px">${escapeHtml(t('insp.instances_title'))} (${initialFiltered.length}/${fleetCount})</div>` +
          (instances.length > 6
            ? `<input type="search" class="input input-sm insp-inst-search" value="${escapeHtml(inspFilterQuery)}" placeholder="${escapeHtml(t('insp.inst_search_ph'))}" style="width:100%;margin-bottom:5px;font-size:11px;padding:4px 8px;">`
            : '') +
          `<div class="insp-inst-list" style="max-height:180px; overflow-y:auto; display:flex; flex-direction:column; gap:3px;">` +
            buildFilteredInstancesHtml(initialFiltered) +
          `</div>` +
        `</div>`
      : '';

    const liveOv = state.liveOverlay && state.liveOverlay.running ? state.liveOverlay : null;
    const liveHitCnt = liveOv && liveOv.hits_by_component ? (liveOv.hits_by_component[comp.id] || 0) : 0;
    const liveIso = Boolean(liveOv && Array.isArray(liveOv.isolated_components) && liveOv.isolated_components.includes(comp.id));
    const liveStatusRow = liveOv
      ? `<div class="kv-row" style="align-items:center;">` +
        `<span class="kv-key">${escapeHtml(t('insp.live_status'))}</span>` +
        `<span style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;justify-content:flex-end;">` +
        (liveIso
          ? `<span class="pill mono" style="font-size:10px;border-color:#0d9488;color:#0d9488;font-weight:700;">${escapeHtml(t('insp.live_isolated_tag'))}</span>`
          : (liveHitCnt > 0
            ? `<span class="pill mono" style="font-size:10px;border-color:#dc2626;color:#dc2626;font-weight:700;">${escapeHtml(t('insp.live_hit_tag', { n: liveHitCnt }))}</span>`
            : `<span class="muted mono" style="font-size:10px;">LIVE</span>`)) +
        `<button type="button" class="btn btn-secondary btn-mini" data-insp-live-ar="${liveIso ? 'revoke' : 'isolate'}" style="padding:1px 7px;font-size:10px;">` +
        `${escapeHtml(liveIso ? t('insp.live_revoke') : t('insp.live_isolate'))}</button>` +
        `</span></div>`
      : '';

    const ASSET_WHY_KO = {
      bastion: '내부 앱·K8s·DB 서버의 SSH(22) 포트를 외부에 직접 열지 않고, MFA와 세션 녹화가 적용된 단 하나의 통제 경유지로 관리 접속을 집중시켜 공격 표면을 최소화하기 위해 필요합니다.',
      waf: '외부 사용자의 HTTP/HTTPS 요청이 웹/앱 서버에 닿기 전에 SQLi·XSS·SSRF·봇 공격을 1차 차단하기 위해 경계에 배치합니다.',
      cdn: '전 세계 엣지에서 정적 콘텐츠를 캐싱해 속도를 높이고, 대규모 DDoS 트래픽이 원본 서버까지 도달하지 않도록 흡수합니다.',
      load_balancer: '외부 트래픽을 여러 내부 서버로 분산하고 장애 노드를 자동 제외하며, 내부 서버의 실제 사설 IP를 외부에 숨깁니다.',
      api_gateway: '다수의 백엔드 API 진입점을 하나로 통합해 JWT 인증, 호출량 제한(Rate Limit), 로깅을 일관되게 강제합니다.',
      web_app: '외부·내부 사용자의 실제 웹/비즈니스 요청을 처리하는 핵심 서버로, DMZ 뒤쪽 사설망에서 DB/캐시와 통신합니다.',
      firewall: '인터넷·DMZ·내부망·데이터망 사이의 허용 포트와 프로토콜만 통과시켜 침해 시 측면 이동(Lateral Movement)을 막습니다.',
      vpn: '재택근무자나 외부 운영자가 암호화 터널과 MFA를 거쳐 안전하게 사내망·관리망에 접속할 수 있게 합니다.',
      dns: '내부/외부 도메인 이름을 IP로 변환하며, 악성 C2 비코닝이나 DNS 터널링 유출을 탐지하는 핵심 로그원입니다.',
      kubernetes: '컨테이너 기반 마이크로서비스를 자동 배포·확장·복구하며, 네임스페이스와 NetworkPolicy로 워크로드를 격리합니다.',
      vm_server: '독립 OS 위에서 레거시 애플리케이션, 배치 작업, 내부 관리 도구를 실행하는 범용 서버입니다.',
      serverless: '상시 서버 없이 이벤트 발생 시 코드만 실행해 운영 부담을 줄이며, IAM 실행 역할의 최소 권한 관리가 핵심입니다.',
      microservice: '결제·인증·주문 등 특정 도메인 기능만 독립적으로 처리해 장애 격리와 개별 확장을 가능하게 합니다.',
      idp_sso: '임직원과 관리자의 통합 로그인(SSO)과 MFA 정책을 중앙에서 통제해 계정 탈취 피해를 막습니다.',
      iam: '클라우드 리소스 접근 권한과 임시 자격증명(STS)을 제어하는 최상위 권한 평면입니다.',
      active_directory: '사내 Windows PC와 서버의 계정·그룹·보안 정책(GPO)을 중앙 관리하는 Tier-0 디렉터리 서버입니다.',
      secrets_manager: 'DB 비밀번호·API 키·인증서를 소스코드에 넣지 않고 암호화 보관·자동 순환하기 위해 필요합니다.',
      workstation: '임직원·개발자·관리자가 업무를 수행하는 물리 PC로, 피싱·악성코드 등 초기 침투가 가장 빈번한 지점입니다.',
      edr: '사내 단말과 서버의 프로세스·파일·네트워크 행위를 실시간 감시하고 침해 시 원격 격리를 수행합니다.',
      siem: '전체 인프라와 단말의 보안 로그를 격리된 관리망(#000)으로 모아 상관분석·탐지·침해대응을 수행하는 관제 핵심입니다.',
      dlp: '개인정보·기밀 문서가 이메일·웹·스토리지로 무단 반출되는 것을 탐지·차단합니다.',
      email_gateway: '사내 메일함에 도달하기 전에 피싱 링크·악성 첨부파일·스푸핑 메일을 1차 검사·격리합니다.',
      database: '고객·결제·업무 핵심 데이터를 저장하는 최상위 보호 자산(Crown Jewel)으로, 앱 티어 지정 포트 외 접근을 차단합니다.',
      object_storage: '대용량 파일·백업·로그를 저장하며, 퍼블릭 버킷 오설정이나 IAM 탈취 시 대량 유출 표적이 됩니다.',
      data_warehouse: '전사 분석·정산 데이터를 집약하는 저장소로, 내부자 대량 조회/반출 감시가 필수입니다.',
      cache: '세션 토큰과 빈번한 조회 데이터를 메모리에 보관해 DB 부하를 줄이고 응답 속도를 높입니다.',
      cicd: '코드 빌드·테스트·배포를 자동화하는 핵심 파이프라인으로, 변조 시 프로덕션 전체에 악성 코드가 배포될 수 있습니다.',
      git_repo: '소스코드와 인프라 코드(IaC)의 원본을 관리하며, 브랜치 보호·코드 리뷰로 공급망 변조를 방지합니다.',
      container_registry: '검증된 컨테이너 이미지를 보관·배포하며, 취약점 스캔과 이미지 서명으로 악성 컨테이너 유입을 막습니다.',
    };

    const compMeta = (comp.metadata && typeof comp.metadata === 'object') ? comp.metadata : {};
    const hostingKey = String(compMeta.hosting_model || '').trim();
    const hostingLabels = {
      dedicated_server: t('insp.host_dedicated'),
      cluster: t('insp.host_cluster'),
      managed_saas: t('insp.host_managed'),
      appliance: t('insp.host_appliance'),
      endpoint_fleet: t('insp.host_fleet'),
    };
    const runningSvcs = Array.isArray(compMeta.running_services) ? compMeta.running_services.filter(Boolean) : [];
    const internalArch = typeof compMeta.internal_architecture === 'string' ? compMeta.internal_architecture.trim() : '';
    const secRole = state.lang === 'ko' && ASSET_WHY_KO[comp.type]
      ? ASSET_WHY_KO[comp.type]
      : (typeof compMeta.security_role === 'string' ? compMeta.security_role.trim() : '');

    // Upstream / Downstream connected flow summary
    const upEdges = [];
    const downEdges = [];
    const seenUp = new Set();
    const seenDown = new Set();
    (state.architecture && state.architecture.edges || []).forEach((e) => {
      const isTrust = e.edge_type === 'identity_trust';
      if (e.target === comp.id && !seenUp.has(e.source)) {
        seenUp.add(e.source);
        upEdges.push({ id: e.source, isTrust });
      }
      if (e.source === comp.id && !seenDown.has(e.target)) {
        seenDown.add(e.target);
        downEdges.push({ id: e.target, isTrust });
      }
    });
    const jumpBtnStyle = 'font-size:10px;cursor:pointer;background:var(--bg-card);border:1px solid var(--border-strong);color:var(--text);padding:2px 7px;border-radius:999px;';
    const trustBtnStyle = 'font-size:10px;cursor:pointer;background:var(--violet-bg);border:1px dashed var(--violet);color:var(--violet);padding:2px 7px;border-radius:999px;font-weight:600;';
    const renderJumpChip = (item) => `<button type="button" class="pill mono" data-insp-jump="${escapeHtml(item.id)}" title="${item.isTrust ? 'Identity/IAM Trust' : 'Network Flow'}" style="${item.isTrust ? trustBtnStyle : jumpBtnStyle}">${item.isTrust ? 'IAM ' : ''}${escapeHtml(item.id)}</button>`;
    const flowLinksHtml = (upEdges.length > 0 || downEdges.length > 0)
      ? `<div><div class="kv-key" style="margin-bottom:3px;">${state.lang === 'ko' ? '연결된 네트워크 · 권한 신뢰 흐름 (클릭 이동)' : 'Connected Network & Trust Flow (click to jump)'}</div>` +
        `<div style="font-size:10.5px;display:flex;flex-wrap:wrap;gap:4px;align-items:center;">` +
          (upEdges.length > 0 ? `<span class="muted">${state.lang === 'ko' ? '유입:' : 'In:'}</span>` + upEdges.map(renderJumpChip).join('') + `<span class="muted">→</span>` : '') +
          `<strong class="mono" style="color:var(--accent);">${escapeHtml(comp.id)}</strong>` +
          (downEdges.length > 0 ? `<span class="muted">→</span>` + downEdges.map(renderJumpChip).join('') : '') +
        `</div></div>`
      : '';
    function buildInternalArchitectureSvg(compId, hostLabel, stages, svcs) {
      const stageList = stages.slice(0, 4);
      const svcList = svcs.slice(0, 5);
      const w = 360;
      const stageY = 28;
      const stageH = 26;
      const svcY = stageList.length > 0 ? 74 : 30;
      const h = svcList.length > 0 ? svcY + 34 : (stageList.length > 0 ? stageY + stageH + 16 : 64);
      const parts = [];
      parts.push(`<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto;display:block;" role="img" aria-label="Internal asset diagram">`);
      parts.push(`<rect x="2" y="2" width="${w - 4}" height="${h - 4}" rx="8" fill="var(--bg-card)" stroke="var(--border-strong)" stroke-dasharray="4 3" stroke-width="1"/>`);
      parts.push(`<text x="10" y="16" font-size="9.5" font-weight="700" fill="var(--text-muted)" font-family="var(--font-mono)">${escapeHtml(compId)} · ${escapeHtml(hostLabel)}</text>`);
      if (stageList.length > 0) {
        const gap = 12;
        const pad = 10;
        const boxW = Math.floor((w - pad * 2 - gap * (stageList.length - 1)) / stageList.length);
        stageList.forEach((st, i) => {
          const x = pad + i * (boxW + gap);
          const short = st.length > 17 ? `${st.slice(0, 16)}…` : st;
          parts.push(`<rect x="${x}" y="${stageY}" width="${boxW}" height="${stageH}" rx="5" fill="var(--accent-soft)" stroke="var(--accent-border)" stroke-width="1"/>`);
          parts.push(`<text x="${x + boxW / 2}" y="${stageY + 16}" font-size="8.2" font-weight="600" fill="var(--text)" text-anchor="middle">${escapeHtml(short)}</text>`);
          if (i < stageList.length - 1) {
            const ax1 = x + boxW + 2;
            const ax2 = x + boxW + gap - 2;
            const ay = stageY + stageH / 2;
            parts.push(`<line x1="${ax1}" y1="${ay}" x2="${ax2}" y2="${ay}" stroke="var(--accent)" stroke-width="1.3"/>`);
            parts.push(`<polygon points="${ax2},${ay} ${ax2 - 3.5},${ay - 2.5} ${ax2 - 3.5},${ay + 2.5}" fill="var(--accent)"/>`);
          }
        });
      }
      if (svcList.length > 0) {
        const pad = 10;
        const gap = 6;
        const pillW = Math.floor((w - pad * 2 - gap * (svcList.length - 1)) / svcList.length);
        svcList.forEach((svc, i) => {
          const x = pad + i * (pillW + gap);
          const short = svc.length > 13 ? `${svc.slice(0, 12)}…` : svc;
          parts.push(`<rect x="${x}" y="${svcY}" width="${pillW}" height="22" rx="4" fill="var(--bg-elevated)" stroke="var(--border)" stroke-width="1"/>`);
          parts.push(`<text x="${x + pillW / 2}" y="${svcY + 14}" font-size="8.2" font-family="var(--font-mono)" fill="var(--text-secondary)" text-anchor="middle">${escapeHtml(short)}</text>`);
        });
      }
      parts.push('</svg>');
      return parts.join('');
    }

    const archStages = internalArch ? internalArch.split(/\s*(?:→|->)\s*/).filter(Boolean) : [];
    const internalSvg = (archStages.length > 0 || runningSvcs.length > 0)
      ? `<div style="margin:2px 0;">${buildInternalArchitectureSvg(comp.id, hostingLabels[hostingKey] || hostingKey || comp.type, archStages, runningSvcs)}</div>`
      : '';

    const internalHtml = (hostingKey || runningSvcs.length > 0 || internalArch || secRole || flowLinksHtml)
      ? `<div style="margin:8px 0 10px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg-subtle);display:flex;flex-direction:column;gap:6px;">` +
          `<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px;">` +
            `<strong style="font-size:11.5px;white-space:nowrap;">${escapeHtml(t('insp.internal_title'))}</strong>` +
            (hostingKey ? `<span class="badge mono" style="font-size:10px;white-space:nowrap;">${escapeHtml(hostingLabels[hostingKey] || hostingKey)}</span>` : '') +
          `</div>` +
          internalSvg +
          flowLinksHtml +
          (runningSvcs.length > 0
            ? `<div><div class="kv-key" style="margin-bottom:3px;">${escapeHtml(t('insp.running_services'))}</div><div style="display:flex;flex-wrap:wrap;gap:4px;">${runningSvcs.map((s) => `<span class="pill mono" style="font-size:10px;">${escapeHtml(String(s))}</span>`).join('')}</div></div>`
            : '') +
          (internalArch
            ? `<div><div class="kv-key">${escapeHtml(t('insp.internal_arch'))}</div><div class="mono" style="font-size:10.5px;color:var(--text);">${escapeHtml(internalArch)}</div></div>`
            : '') +
          (secRole
            ? `<div><div class="kv-key">${escapeHtml(t('insp.security_role'))}</div><div style="font-size:11.5px;color:var(--text-secondary);">${escapeHtml(secRole)}</div></div>`
            : '') +
        `</div>`
      : '';

    pane.innerHTML = `
      ${typeInfo.desc ? `<div class="sim-narrative" style="margin-bottom:10px"><strong>${escapeHtml(typeInfo.label)}</strong><div style="margin-top:3px">${escapeHtml(typeInfo.desc)}</div></div>` : ''}
      ${internalHtml}
      ${liveStatusRow}
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.comp_id'))}</span><strong class="mono">${escapeHtml(comp.id)}</strong></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.role'))}</span><strong>${escapeHtml(roleSt.tag)} · ${escapeHtml(roleLabel)}</strong></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.wazuh_role'))}</span><strong style="color:${wazuhRoleColor};font-size:11.5px;">${escapeHtml(wazuhRoleLabel)}</strong></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.fleet'))}</span><strong class="mono">${escapeHtml(t('insp.fleet_val', { n: fleetCount, preset: presetName }))}</strong></div>
      <div class="kv-row"><span class="kv-key">${state.lang === 'ko' ? '배치 형태' : 'Topology Tier'}</span><span class="badge">${escapeHtml(rarityLabel)}</span></div>
      ${fleetEntry && fleetEntry.subnet_cidr ? `<div class="kv-row"><span class="kv-key">${state.lang === 'ko' ? '대표 서브넷' : 'Primary Subnet'}</span><span class="mono">${escapeHtml(fleetEntry.subnet_cidr)}</span></div>` : ''}
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.type'))}</span><span>${escapeHtml(typeInfo.label)} <span class="muted mono">(${escapeHtml(comp.type)})</span></span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.zone'))}</span><span>${escapeHtml(comp.zone)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.ip'))}</span><span class="mono">${escapeHtml(hostingKey === 'managed_saas' ? (state.lang === 'ko' ? 'SaaS / Managed (외부 관리형)' : 'SaaS / Managed') : (comp.ip_address || '-'))}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.fqdn'))}</span><span class="mono">${escapeHtml(comp.fqdn || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.vendor'))}</span><span>${escapeHtml(comp.vendor || '-')}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.exposure'))}</span><span>${comp.exposure === 'public' ? escapeHtml(t('insp.public')) : escapeHtml(comp.exposure)}</span></div>
      <div class="kv-row"><span class="kv-key">${escapeHtml(t('insp.hits'))}</span><strong class="mono">${malCount}</strong></div>
      <div><span class="kv-key">${escapeHtml(t('insp.sources'))}</span><div class="muted mono">${escapeHtml((comp.log_sources || []).join(', ') || '-')}</div></div>
      <div><span class="kv-key">${escapeHtml(t('insp.inbound'))}</span><div class="muted">${escapeHtml(inbound.join(', ') || t('insp.none'))}</div></div>
      <div><span class="kv-key">${escapeHtml(t('insp.outbound'))}</span><div class="muted">${escapeHtml(outbound.join(', ') || t('insp.none'))}</div></div>
      ${internalNetHtml}
      ${groupHtml}
      ${instHtml}
    `;

    pane.querySelectorAll('[data-insp-jump]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-insp-jump');
        if (targetId) {
          state.selectedNodeId = targetId;
          inspFilterSubnet = '';
          inspFilterGroup = '';
          applySelectionFocus();
    renderPlannedPathOverlay();
          renderNodeInspector();
        }
      });
    });

    pane.querySelectorAll('[data-insp-subnet]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const sn = btn.getAttribute('data-insp-subnet') || '';
        inspFilterSubnet = inspFilterSubnet === sn ? '' : sn;
        renderNodeInspector();
      });
    });
    pane.querySelectorAll('[data-insp-group]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const gp = btn.getAttribute('data-insp-group') || '';
        inspFilterGroup = inspFilterGroup === gp ? '' : gp;
        renderNodeInspector();
      });
    });
    pane.querySelectorAll('[data-insp-category]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const cat = btn.getAttribute('data-insp-category') || '';
        inspFilterCategory = inspFilterCategory === cat ? '' : cat;
        renderNodeInspector();
      });
    });
    const resetBtn = pane.querySelector('[data-insp-reset]');
    if (resetBtn) {
      resetBtn.addEventListener('click', () => {
        inspFilterQuery = '';
        inspFilterSubnet = '';
        inspFilterGroup = '';
        inspFilterCategory = '';
        renderNodeInspector();
      });
    }
    const liveArBtn = pane.querySelector('[data-insp-live-ar]');
    if (liveArBtn && typeof apiJson === 'function') {
      liveArBtn.addEventListener('click', async () => {
        const mode = liveArBtn.getAttribute('data-insp-live-ar');
        liveArBtn.disabled = true;
        try {
          const endpoint = mode === 'revoke' ? '/api/v1/live/actions/revoke' : '/api/v1/live/actions';
          await apiJson(endpoint, {
            method: 'POST',
            body: JSON.stringify({
              action_type: 'isolate_host',
              target: comp.id,
              reason: mode === 'revoke' ? 'Revoked from Topology Graph' : 'Isolated from Topology Graph',
            }),
          });
          const st = await apiJson('/api/v1/live/status');
          applyLiveOverlay(st && st.live_overlay ? st.live_overlay : null);
        } catch (_) {
          liveArBtn.disabled = false;
        }
      });
    }
    const searchEl = pane.querySelector('.insp-inst-search');
    if (searchEl) {
      searchEl.addEventListener('input', () => {
        inspFilterQuery = searchEl.value || '';
        const filtered = getFilteredInstances();
        const listEl = pane.querySelector('.insp-inst-list');
        if (listEl) listEl.innerHTML = buildFilteredInstancesHtml(filtered);
        const cntEl = pane.querySelector('.insp-inst-count');
        if (cntEl) cntEl.textContent = `${t('insp.instances_title')} (${filtered.length}/${fleetCount})`;
      });
    }
  }

  function renderPlannedPathOverlay() {
    const svg = $('topology-svg');
    if (!svg) return;
    const layer = svg.querySelector('#topo-planned-layer');
    svg.querySelectorAll('.topo-node.is-planned-hop').forEach((el) => {
      el.classList.remove('is-planned-hop');
    });
    if (!layer) return;
    layer.innerHTML = '';
    if (!state.showPlannedPath || !Array.isArray(state.plannedPathHops) || state.plannedPathHops.length < 2) {
      return;
    }
    const hops = state.plannedPathHops.filter((id) => id && state.topoNodePos && state.topoNodePos.has(id));
    if (hops.length < 2) return;
    const parts = [];
    for (let i = 0; i < hops.length - 1; i++) {
      const srcPos = state.topoNodePos.get(hops[i]);
      const dstPos = state.topoNodePos.get(hops[i + 1]);
      if (!srcPos || !dstPos) continue;
      const geom = computeEdgeGeometry(srcPos, dstPos, 18);
      parts.push(`<path class="topo-planned-edge" d="${geom.d}" marker-end="url(#arrow-threat)"/>`);
    }
    hops.forEach((hopId, idx) => {
      const nodeEl = svg.querySelector(`.topo-node[data-node-id="${hopId}"]`);
      if (nodeEl) nodeEl.classList.add('is-planned-hop');
      const pos = state.topoNodePos.get(hopId);
      if (pos) {
        const bx = pos.x + 4;
        const by = pos.y + 4;
        parts.push(
          `<g class="topo-planned-hop-badge">` +
            `<circle class="topo-planned-badge" cx="${bx}" cy="${by}" r="9"/>` +
            `<text class="topo-planned-badge-text" x="${bx}" y="${by + 3.2}" text-anchor="middle">${idx + 1}</text>` +
          `</g>`
        );
      }
    });
    layer.innerHTML = parts.join('');
  }

    return {
      DEVICE_ROLE_STYLE,
      getDeviceRole,
      getWazuhCollectionRole,
      getComponentFleetCount,
      renderZoneFilters,
      renderTopology,
      renderPlannedPathOverlay,
      applyLiveOverlay,
      renderNodeInspector,
      updateConnectedEdges,
      renderMiniMap,
      applyTopologyTransform,
      fitTopologyView,
      zoomTopologyAt,
      focusTopologyNode,
      stopTopologyFlowAnimation,
      renderPlaybackUpToStep,
      scheduleNextPlaybackStep,
      playTopologyFlowAnimation,
    };
  };
})(window);
