/* ==========================================================================
   BayesGuard v4.1 · Interfaz Analítica Serena + Demostraciones Matemáticas
   Incluye Diagramas de Árbol de Probabilidades (SVG), Diagramas de Venn,
   Matrices de Frecuencia Natural y Desarrollo Paso a Paso en Ventanas.
   ========================================================================== */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const STORAGE_KEY = 'bayesguard.prefs.v4';

  const nf2 = new Intl.NumberFormat('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const nf4 = new Intl.NumberFormat('es-PE', { minimumFractionDigits: 4, maximumFractionDigits: 4 });
  const nf1 = new Intl.NumberFormat('es-PE', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const nf0 = new Intl.NumberFormat('es-PE', { maximumFractionDigits: 0 });

  const fmt = (v) => (v === null || v === undefined || Number.isNaN(Number(v)) ? '—' : nf2.format(Number(v)));
  const fmt4 = (v) => (v === null || v === undefined || Number.isNaN(Number(v)) ? '—' : nf4.format(Number(v)));
  const fmt1 = (v) => (v === null || v === undefined || Number.isNaN(Number(v)) ? '—' : nf1.format(Number(v)));
  const fmtInt = (v) => (v === null || v === undefined || Number.isNaN(Number(v)) ? '—' : nf0.format(Number(v)));
  const pct = (v) => `${fmt(v)}%`;

  const VIEW_META = {
    dashboard: { crumb: 'Panorama general', title: 'Actividad del laboratorio e inferencia bayesiana' },
    register: { crumb: 'Registro de accesos', title: 'Captura guiada con evaluación matemática en vivo' },
    events: { crumb: 'Bitácora de eventos', title: 'Consulta de accesos almacenados y proceso' },
    statistics: { crumb: 'Modelos estadísticos', title: 'Teorema de Bayes, árbol de probabilidad, conteo y simulación' },
    alerts: { crumb: 'Alertas y reglas', title: 'Seguimiento de alertas y reglas de detección' },
    reports: { crumb: 'Reportes ejecutivos', title: 'Resumen técnico exportable e imprimible' },
  };

  const EVENT_PRESETS = {
    normal: {
      event_type: 'Inicio de sesión',
      outcome: 'Exitoso',
      username: 'alu.fernandez',
      lab_ip: '192.168.56.106',
      device: 'WS-LAB-06 · Windows 11',
      failed_attempts: 0,
      off_hours: false,
      notes: 'Sesión ordinaria durante práctica supervisada de laboratorio.',
    },
    bruteforce: {
      event_type: 'Intento por fuerza bruta',
      outcome: 'Bloqueado',
      username: 'admin.redes',
      lab_ip: '198.51.100.54',
      device: 'Terminal externa no registrada · Kali Linux',
      failed_attempts: 8,
      off_hours: true,
      notes: 'Ráfaga de autenticación fallida desde segmento externo de prueba.',
    },
    unregistered: {
      event_type: 'Autenticación MFA',
      outcome: 'MFA requerido',
      username: 'docente.salinas',
      lab_ip: '203.0.113.28',
      device: 'Laptop personal BYOD · macOS',
      failed_attempts: 2,
      off_hours: false,
      notes: 'Acceso desde equipo no inventariado con segundo factor pendiente.',
    },
    priv: {
      event_type: 'Elevación de privilegios',
      outcome: 'Exitoso',
      username: 'root.lab',
      lab_ip: '10.10.20.14',
      device: 'SRV-LAB-01 · Debian 12',
      failed_attempts: 0,
      off_hours: true,
      notes: 'Escalamiento administrativo ejecutado fuera de horario académico (03:15).',
    },
  };

  const BAYES_TEST_CASES = [
    {
      name: 'Caso 01 · Múltiples fallos de contraseña',
      evidence: 'Cinco intentos fallidos consecutivos antes de lograr autenticación.',
      prior: 5,
      suspicious: 80,
      legitimate: 10,
    },
    {
      name: 'Caso 02 · Fuerza bruta desde red externa',
      evidence: 'Ocho fallos en dos minutos desde IP 198.51.100.42 no catalogada.',
      prior: 8,
      suspicious: 92,
      legitimate: 4,
    },
    {
      name: 'Caso 03 · Dispositivo nuevo en horario lectivo',
      evidence: 'Ingreso válido con equipo no registrado previamente en el inventario.',
      prior: 10,
      suspicious: 65,
      legitimate: 18,
    },
    {
      name: 'Caso 04 · Sesión regular en estación docente',
      evidence: 'IP 192.168.56.104, estación WS-LAB-04 inventariada y 0 fallos previos.',
      prior: 4,
      suspicious: 15,
      legitimate: 84,
    },
    {
      name: 'Caso 05 · Falacia de tasa base (tráfico masivo)',
      evidence: 'Regla con 95% de sensibilidad y 5% de falsos positivos cuando solo el 1% son ataques.',
      prior: 1,
      suspicious: 95,
      legitimate: 5,
    },
  ];

  const SEQ_PRESETS = {
    stuffing: {
      prior: 4,
      items: [
        { name: 'Cuatro contraseñas erróneas seguidas', suspicious: 78, legitimate: 9 },
        { name: 'Dirección IP fuera de subred docente', suspicious: 70, legitimate: 12 },
        { name: 'Agente de navegador automatizado', suspicious: 85, legitimate: 5 },
      ],
    },
    travel: {
      prior: 12,
      items: [
        { name: 'Conexión desde red doméstica externa', suspicious: 55, legitimate: 30 },
        { name: 'Certificado institucional instalado', suspicious: 12, legitimate: 82 },
        { name: 'Aprobación MFA criptográfica al primer intento', suspicious: 8, legitimate: 90 },
      ],
    },
    insider: {
      prior: 6,
      items: [
        { name: 'Inicio de sesión a las 02:50 (madrugada)', suspicious: 62, legitimate: 14 },
        { name: 'Elevación de privilegios en servidor BD', suspicious: 76, legitimate: 8 },
        { name: 'Exportación masiva de 1,8 GB de registros', suspicious: 91, legitimate: 6 },
      ],
    },
  };

  function loadPrefs() {
    try {
      const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
      let med = Number(raw.thresholdMedium ?? 20);
      let high = Number(raw.thresholdHigh ?? 50);
      if (!Number.isFinite(med) || med < 1 || med >= 95) med = 20;
      if (!Number.isFinite(high) || high <= med || high > 99) high = Math.max(med + 10, 50);
      const theme = raw.theme === 'dark' ? 'dark' : 'light';
      const sidebarCollapsed = Boolean(raw.sidebarCollapsed);
      return { thresholdMedium: med, thresholdHigh: high, theme, sidebarCollapsed };
    } catch {
      return { thresholdMedium: 20, thresholdHigh: 50, theme: 'light', sidebarCollapsed: false };
    }
  }

  function savePrefs() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state.prefs));
    } catch {
      /* sin bloqueo */
    }
  }

  const state = {
    view: 'dashboard',
    statTab: 'bayes',
    prefs: loadPrefs(),
    health: null,
    events: [],
    eventStats: null,
    history: [],
    stats: null,
    rulesCatalog: [],
    charts: {},
    dashSource: 'events',
    dashRange: 0,
    selectedEventId: null,
    selectedAlertId: null,
    alertFilter: 'all',
    bayesCaseIdx: 0,
    compoundMode: 'independent',
    distKind: 'binomial',
    seqItems: SEQ_PRESETS.stuffing.items.map((x) => ({ ...x })),
    lastSeqData: null,
    simData: null,
    simChartMode: 'convergence',
    lastPreviewEvent: null,
    lastSavedEvent: null,
    demoSteps: [],
    demoStepIdx: 0,
    demoShowAll: false,
    formulaLabTab: 'bayes',
    previewTimer: null,
    seqTimer: null,
  };

  // -------------------------------------------------------------------------
  // Utilidades y paleta analítica serena para Chart.js
  // -------------------------------------------------------------------------
  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function riskSlug(level) {
    if (level === 'Alto') return 'alto';
    if (level === 'Moderado') return 'moderado';
    return 'bajo';
  }

  function riskForScore(val) {
    const { thresholdMedium, thresholdHigh } = state.prefs;
    if (val >= thresholdHigh) return 'Alto';
    if (val >= thresholdMedium) return 'Moderado';
    return 'Bajo';
  }

  function palette() {
    const light = state.prefs.theme === 'light';
    return {
      accent: light ? '#2a58c8' : '#6c96f6',
      accentFill: light ? 'rgba(42, 88, 200, 0.10)' : 'rgba(108, 150, 246, 0.15)',
      low: light ? '#17794e' : '#4ade80',
      med: light ? '#a8580c' : '#fbbf24',
      high: light ? '#b83b3b' : '#f87171',
      teal: light ? '#0f766e' : '#5eead4',
      grid: light ? 'rgba(100, 116, 139, 0.11)' : 'rgba(148, 163, 184, 0.09)',
      tick: light ? '#5c6b87' : '#94a3c0',
      tooltipBg: light ? '#182235' : '#0f1626',
    };
  }

  function riskHex(level) {
    const p = palette();
    if (level === 'Alto') return p.high;
    if (level === 'Moderado') return p.med;
    return p.low;
  }

  function renderScoreRing(valuePct, level) {
    const clamped = Math.max(0, Math.min(100, Number(valuePct) || 0));
    const r = 17;
    const circ = 2 * Math.PI * r;
    const offset = circ * (1 - clamped / 100);
    const stroke = riskHex(level);
    const label = clamped >= 10 ? `${Math.round(clamped)}%` : `${fmt1(clamped)}`;
    return `<div class="score-ring" title="P(S|E) = ${pct(clamped)}">
      <svg viewBox="0 0 42 42">
        <circle class="ring-bg" cx="21" cy="21" r="${r}"></circle>
        <circle class="ring-fg" cx="21" cy="21" r="${r}" stroke="${stroke}" stroke-dasharray="${circ.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"></circle>
      </svg>
      <span>${label}</span>
    </div>`;
  }

  function eventCodeTag(eventType) {
    if (eventType.includes('fuerza')) return 'BRUT';
    if (eventType.includes('MFA')) return 'MFA';
    if (eventType.includes('VPN')) return 'VPN';
    if (eventType.includes('datos')) return 'SQL';
    if (eventType.includes('Transferencia')) return 'XFER';
    if (eventType.includes('privilegios')) return 'PRIV';
    return 'AUTH';
  }

  async function api(path, options = {}) {
    const cfg = { method: options.method || 'GET', headers: {} };
    if (options.body !== undefined) {
      cfg.headers['Content-Type'] = 'application/json';
      cfg.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, cfg);
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (!res.ok || data.ok === false) {
      throw new Error(data.message || `Error HTTP ${res.status}`);
    }
    return data;
  }

  function toast(text, tone = 'ok') {
    const region = $('toastStack');
    if (!region) return;
    const el = document.createElement('div');
    el.className = 'toast';
    const icon = tone === 'err' ? 'alert' : 'check';
    const color = tone === 'err' ? 'var(--status-high)' : 'var(--status-low)';
    el.innerHTML = `<svg class="icon" style="color:${color}"><use href="#i-${icon}"/></svg><span>${esc(text)}</span>`;
    region.appendChild(el);
    window.setTimeout(() => {
      el.classList.add('is-leaving');
      window.setTimeout(() => el.remove(), 170);
    }, 3400);
  }

  function configureChartDefaults() {
    if (typeof Chart === 'undefined') return;
    const p = palette();
    Chart.defaults.font.family = '"IBM Plex Mono", monospace';
    Chart.defaults.font.size = 11;
    Chart.defaults.color = p.tick;
    Chart.defaults.borderColor = p.grid;
    Chart.defaults.plugins.tooltip.backgroundColor = p.tooltipBg;
    Chart.defaults.plugins.tooltip.titleFont = { family: '"Plus Jakarta Sans", sans-serif', size: 12, weight: '700' };
    Chart.defaults.plugins.tooltip.bodyFont = { family: '"IBM Plex Mono", monospace', size: 11 };
    Chart.defaults.plugins.tooltip.padding = 10;
    Chart.defaults.plugins.tooltip.cornerRadius = 9;
    Chart.defaults.plugins.tooltip.displayColors = false;
  }

  function mountChart(id, config) {
    const canvas = $(id);
    if (!canvas || typeof Chart === 'undefined') return null;
    if (state.charts[id]) {
      state.charts[id].destroy();
      delete state.charts[id];
    }
    state.charts[id] = new Chart(canvas, config);
    return state.charts[id];
  }

  // -------------------------------------------------------------------------
  // Diagramas demostrativos SVG: Árbol de Probabilidad y Diagrama de Venn
  // -------------------------------------------------------------------------
  function buildProbabilityTreeSvg(priorPct, suspPct, legitPct) {
    const pS = priorPct / 100;
    const pNotS = 1 - pS;
    const pES = suspPct / 100;
    const pNotES = 1 - pES;
    const pEL = legitPct / 100;
    const pNotEL = 1 - pEL;

    const se = pS * pES * 100;
    const sne = pS * pNotES * 100;
    const nse = pNotS * pEL * 100;
    const nsne = pNotS * pNotEL * 100;
    const totalE = se + nse;

    const dark = state.prefs.theme === 'dark';
    const ink = dark ? '#e2e8f0' : '#1e293b';
    const muted = dark ? '#94a3b8' : '#64748b';
    const lineMain = dark ? '#64748b' : '#94a3b8';
    const boxBg = dark ? '#222b3e' : '#f8fafc';
    const boxBd = dark ? '#334155' : '#cbd5e1';
    const hiTpBg = dark ? 'rgba(248,113,113,0.16)' : '#fdf1f1';
    const hiTpBd = dark ? '#f87171' : '#e29898';
    const hiFpBg = dark ? 'rgba(251,191,36,0.15)' : '#fef7eb';
    const hiFpBd = dark ? '#fbbf24' : '#ebca8a';

    return `
      <div class="tree-caption">
        <span>Diagrama de Árbol de Probabilidad</span>
        <span style="font-family:var(--font-mono);font-size:11px;color:var(--teal-ink)">Ramas sombreadas suman P(E) = ${pct(totalE)}</span>
      </div>
      <svg class="prob-tree-svg" viewBox="0 0 640 218" role="img" aria-label="Árbol de probabilidad bayesiana">
        <!-- Líneas de primer nivel -->
        <path d="M88 109 L210 56" stroke="#c24141" stroke-width="2"/>
        <path d="M88 109 L210 162" stroke="#2a58c8" stroke-width="2"/>

        <!-- Líneas de segundo nivel -->
        <path d="M316 56 L418 30" stroke="#c24141" stroke-width="2.2"/>
        <path d="M316 56 L418 82" stroke="${lineMain}" stroke-width="1.3" stroke-dasharray="3,3"/>
        <path d="M316 162 L418 136" stroke="#d97706" stroke-width="2.2"/>
        <path d="M316 162 L418 188" stroke="${lineMain}" stroke-width="1.3" stroke-dasharray="3,3"/>

        <!-- Nodo raíz -->
        <rect x="8" y="90" width="80" height="38" rx="9" fill="${boxBg}" stroke="${boxBd}"/>
        <text x="48" y="107" text-anchor="middle" fill="${ink}" font-size="11" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">Acceso</text>
        <text x="48" y="121" text-anchor="middle" fill="${muted}" font-size="10" font-family="IBM Plex Mono, monospace">100%</text>

        <!-- Etiquetas rama 1 -->
        <text x="142" y="72" text-anchor="middle" fill="#c24141" font-size="10.5" font-weight="600" font-family="IBM Plex Mono, monospace">P(S)=${fmt1(priorPct)}%</text>
        <text x="142" y="152" text-anchor="middle" fill="#2a58c8" font-size="10.5" font-weight="600" font-family="IBM Plex Mono, monospace">P(¬S)=${fmt1(100 - priorPct)}%</text>

        <!-- Nodos intermedios S y ¬S -->
        <rect x="210" y="37" width="106" height="38" rx="9" fill="${hiTpBg}" stroke="${hiTpBd}"/>
        <text x="263" y="54" text-anchor="middle" fill="${ink}" font-size="11" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">Sospechoso (S)</text>
        <text x="263" y="68" text-anchor="middle" fill="${muted}" font-size="10" font-family="IBM Plex Mono, monospace">${fmt4(pS)}</text>

        <rect x="210" y="143" width="106" height="38" rx="9" fill="${boxBg}" stroke="${boxBd}"/>
        <text x="263" y="160" text-anchor="middle" fill="${ink}" font-size="11" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">Legítimo (¬S)</text>
        <text x="263" y="174" text-anchor="middle" fill="${muted}" font-size="10" font-family="IBM Plex Mono, monospace">${fmt4(pNotS)}</text>

        <!-- Etiquetas rama 2 -->
        <text x="366" y="36" text-anchor="middle" fill="#c24141" font-size="10" font-family="IBM Plex Mono, monospace">${fmt1(suspPct)}%</text>
        <text x="366" y="84" text-anchor="middle" fill="${muted}" font-size="10" font-family="IBM Plex Mono, monospace">${fmt1(100 - suspPct)}%</text>
        <text x="366" y="142" text-anchor="middle" fill="#d97706" font-size="10" font-family="IBM Plex Mono, monospace">${fmt1(legitPct)}%</text>
        <text x="366" y="190" text-anchor="middle" fill="${muted}" font-size="10" font-family="IBM Plex Mono, monospace">${fmt1(100 - legitPct)}%</text>

        <!-- Hojas conjuntas -->
        <rect x="418" y="11" width="214" height="36" rx="8" fill="${hiTpBg}" stroke="${hiTpBd}" stroke-width="1.5"/>
        <text x="428" y="27" fill="${ink}" font-size="10.5" font-weight="700" font-family="IBM Plex Mono, monospace">P(S ∩ E) = ${pct(se)}</text>
        <text x="428" y="40" fill="${muted}" font-size="9.5" font-family="Plus Jakarta Sans, sans-serif">Ataque con evidencia (Numerador)</text>

        <rect x="418" y="63" width="214" height="34" rx="8" fill="${boxBg}" stroke="${boxBd}"/>
        <text x="428" y="84" fill="${muted}" font-size="10.5" font-family="IBM Plex Mono, monospace">P(S ∩ ¬E) = ${pct(sne)}</text>

        <rect x="418" y="117" width="214" height="36" rx="8" fill="${hiFpBg}" stroke="${hiFpBd}" stroke-width="1.5"/>
        <text x="428" y="133" fill="${ink}" font-size="10.5" font-weight="700" font-family="IBM Plex Mono, monospace">P(¬S ∩ E) = ${pct(nse)}</text>
        <text x="428" y="146" fill="${muted}" font-size="9.5" font-family="Plus Jakarta Sans, sans-serif">Falso positivo (Suma en P(E))</text>

        <rect x="418" y="169" width="214" height="34" rx="8" fill="${boxBg}" stroke="${boxBd}"/>
        <text x="428" y="190" fill="${muted}" font-size="10.5" font-family="IBM Plex Mono, monospace">P(¬S ∩ ¬E) = ${pct(nsne)}</text>
      </svg>
    `;
  }

  function buildVennSvg(pA, pB, inter, mode) {
    const onlyA = Math.max(0, pA - inter) * 100;
    const onlyB = Math.max(0, pB - inter) * 100;
    const both = inter * 100;
    const outside = Math.max(0, 1 - (pA + pB - inter)) * 100;
    const cxA = mode === 'exclusive' ? 175 : 215;
    const cxB = mode === 'exclusive' ? 345 : 305;
    const dark = state.prefs.theme === 'dark';
    const ink = dark ? '#e2e8f0' : '#1e293b';

    return `
      <svg viewBox="0 0 520 175" style="width:100%;max-width:520px;margin:0 auto;display:block" role="img" aria-label="Diagrama de Venn">
        <rect x="4" y="4" width="512" height="167" rx="14" fill="${dark ? '#1b2232' : '#f8fafc'}" stroke="${dark ? '#334155' : '#cbd5e1'}"/>
        <text x="18" y="24" fill="${ink}" font-size="11" font-family="IBM Plex Mono, monospace">Espacio muestral Ω (100%) · Exterior ¬(A∪B): ${pct(outside)}</text>
        <circle cx="${cxA}" cy="96" r="56" fill="rgba(42, 88, 200, 0.20)" stroke="#2a58c8" stroke-width="2"/>
        <circle cx="${cxB}" cy="96" r="56" fill="rgba(15, 118, 110, 0.20)" stroke="#0f766e" stroke-width="2"/>
        <text x="${cxA - 24}" y="92" text-anchor="middle" fill="${ink}" font-size="11" font-weight="700">Solo A</text>
        <text x="${cxA - 24}" y="108" text-anchor="middle" fill="${ink}" font-size="11" font-family="IBM Plex Mono, monospace">${pct(onlyA)}</text>
        <text x="${cxB + 24}" y="92" text-anchor="middle" fill="${ink}" font-size="11" font-weight="700">Solo B</text>
        <text x="${cxB + 24}" y="108" text-anchor="middle" fill="${ink}" font-size="11" font-family="IBM Plex Mono, monospace">${pct(onlyB)}</text>
        ${
          mode !== 'exclusive'
            ? `<text x="260" y="92" text-anchor="middle" fill="${ink}" font-size="10.5" font-weight="700">A ∩ B</text>
               <text x="260" y="108" text-anchor="middle" fill="${ink}" font-size="10.5" font-family="IBM Plex Mono, monospace">${pct(both)}</text>`
            : `<text x="260" y="100" text-anchor="middle" fill="${ink}" font-size="10.5" font-family="IBM Plex Mono, monospace">A ∩ B = 0%</text>`
        }
      </svg>
    `;
  }

  function buildWaffleHtml(priorPct, suspPct, legitPct) {
    const pS = priorPct / 100;
    const pES = suspPct / 100;
    const pEL = legitPct / 100;

    const tp = Math.round(100 * pS * pES);
    const fn = Math.max(0, Math.round(100 * pS) - tp);
    const fp = Math.round(100 * (1 - pS) * pEL);
    const tn = Math.max(0, 100 - tp - fn - fp);

    const cells = [];
    for (let i = 0; i < tp; i += 1) cells.push('<span class="waffle-cell tp" title="Alerta real (Ataque detectado)"></span>');
    for (let i = 0; i < fp; i += 1) cells.push('<span class="waffle-cell fp" title="Falsa alarma (Usuario legítimo con señal)"></span>');
    for (let i = 0; i < fn; i += 1) cells.push('<span class="waffle-cell fn" title="Ataque no alertado"></span>');
    for (let i = 0; i < tn; i += 1) cells.push('<span class="waffle-cell tn" title="Acceso legítimo normal"></span>');
    return { html: cells.slice(0, 100).join(''), tp, fp, fn, tn };
  }

  // -------------------------------------------------------------------------
  // Tema, Sidebar, Umbrales y Navegación
  // -------------------------------------------------------------------------
  function applyTheme() {
    document.documentElement.dataset.theme = state.prefs.theme;
    const iconUse = $('themeIcon')?.querySelector('use');
    if (iconUse) {
      iconUse.setAttribute('href', state.prefs.theme === 'dark' ? '#i-sun' : '#i-moon');
    }
    $('workspaceShell')?.classList.toggle('is-collapsed', Boolean(state.prefs.sidebarCollapsed));
    configureChartDefaults();
  }

  function syncThresholdLabels() {
    const { thresholdMedium, thresholdHigh } = state.prefs;
    $$('.js-med-lbl').forEach((el) => { el.textContent = String(thresholdMedium); });
    $$('.js-high-lbl').forEach((el) => { el.textContent = String(thresholdHigh); });
    if ($('sidebarThresholdLabel')) {
      $('sidebarThresholdLabel').textContent = `Política ${thresholdMedium}% / ${thresholdHigh}%`;
    }
    if ($('polMedRange')) $('polMedRange').value = String(thresholdMedium);
    if ($('polHighRange')) $('polHighRange').value = String(thresholdHigh);
    if ($('polMedVal')) $('polMedVal').textContent = `${thresholdMedium}%`;
    if ($('polHighVal')) $('polHighVal').textContent = `${thresholdHigh}%`;

    const qs = `?threshold_medium=${thresholdMedium}&threshold_high=${thresholdHigh}`;
    $$('a[href^="/api/export/"]').forEach((a) => {
      const base = a.getAttribute('href').split('?')[0];
      a.setAttribute('href', `${base}${qs}`);
    });
  }

  function setView(name) {
    if (!VIEW_META[name]) return;
    state.view = name;
    $$('.view').forEach((sec) => sec.classList.toggle('is-active', sec.id === `view-${name}`));
    $$('.nav-link[data-view]').forEach((btn) => btn.classList.toggle('is-active', btn.dataset.view === name));
    $('viewEyebrow').textContent = VIEW_META[name].crumb;
    $('viewTitle').textContent = VIEW_META[name].title;
    window.scrollTo({ top: 0, behavior: 'auto' });

    if (name === 'dashboard') renderDashboard();
    if (name === 'register') triggerEventPreview();
    if (name === 'events') renderEventsTable();
    if (name === 'statistics') renderActiveStatTab();
    if (name === 'alerts') renderAlertsModule();
    if (name === 'reports') renderReportsModule();
  }

  function setStatTab(tab) {
    state.statTab = tab;
    $$('#statsSubnav .pill-tab').forEach((b) => b.classList.toggle('is-active', b.dataset.statTab === tab));
    $$('.stat-pane').forEach((p) => p.classList.toggle('is-active', p.id === `stat-${tab}`));
    renderActiveStatTab();
  }

  function renderActiveStatTab() {
    if (state.statTab === 'bayes') {
      updateBayesLive();
      renderAnalysesTable();
    } else if (state.statTab === 'probcount') {
      updateCompoundEvents();
      updateCombinatoricsLive();
      updateDistributionLive();
    } else if (state.statTab === 'sequential') {
      runSequentialCalc(false);
    } else if (state.statTab === 'montecarlo') {
      if (!state.simData) runMonteCarlo();
      else renderSimChart();
    }
  }

  // -------------------------------------------------------------------------
  // Carga inicial y refresco global
  // -------------------------------------------------------------------------
  async function fetchOverview() {
    const { thresholdMedium, thresholdHigh } = state.prefs;
    try {
      const data = await api(`/api/overview?threshold_medium=${thresholdMedium}&threshold_high=${thresholdHigh}`);
      state.health = data.health;
      state.events = data.events || [];
      state.eventStats = data.event_stats;
      state.history = data.history || [];
      state.stats = data.stats;
      state.rulesCatalog = data.rules_catalog || [];
      renderGlobalIndicators();
      setView(state.view);
    } catch (err) {
      toast(`Error cargando datos: ${err.message}`, 'err');
    }
  }

  function renderGlobalIndicators() {
    const h = state.health;
    const chip = $('dbChip');
    if (h && chip) {
      chip.className = `profile-avatar ${h.status === 'ok' ? 'is-ok' : 'is-error'}`;
      $('dbChipText').textContent = h.backend_label;
      $('dbCountText').textContent = `${fmtInt(h.counts.events)} eventos · ${fmtInt(h.counts.analyses)} casos`;
      if ($('polDbLabel')) $('polDbLabel').textContent = h.backend_label;
      if ($('polDbDetail')) $('polDbDetail').textContent = h.detail;
    }

    if ($('navEventsCount')) {
      $('navEventsCount').textContent = fmtInt(state.events.length);
    }
    const badge = $('navAlertsBadge');
    const pending = state.eventStats ? state.eventStats.pending_alerts : 0;
    const totalAlerts = state.eventStats ? state.eventStats.total_alerts : 0;
    if (badge) {
      const countToShow = pending || totalAlerts;
      badge.hidden = countToShow === 0;
      badge.textContent = String(countToShow);
    }
  }

  // -------------------------------------------------------------------------
  // MÓDULO 1: PANORAMA / DASHBOARD
  // -------------------------------------------------------------------------
  function renderDashboard() {
    const es = state.eventStats;
    if (!es) return;

    $('heroMainHeadline').textContent =
      es.count > 0
        ? `Inferencia sobre ${fmtInt(es.count)} accesos registrados en laboratorio`
        : 'Laboratorio listo para registrar y demostrar eventos';
    $('heroSubText').textContent =
      `Posterior medio P(S|E): ${pct(es.average)} · Mediana: ${pct(es.median)} · ${fmtInt(es.total_alerts)} eventos superaron umbral o activaron regla.`;

    const sampleEv = state.events.find((e) => e.requires_review) || state.events[0];
    if (sampleEv && $('heroPendingText')) {
      $('heroPendingText').textContent = `Ejemplo activo (${sampleEv.folio}): P(S)=${fmt1(sampleEv.prior)}% → P(S|E)=${pct(sampleEv.posterior)}`;
    }

    $('heroPendingBig').textContent = `${fmtInt(es.pending_alerts)} alertas pendientes`;
    $('heroWilsonMini').textContent =
      `IC Wilson 95% de riesgo alto: ${fmt1(es.high_risk_ci.low)}–${fmt1(es.high_risk_ci.high)}% (tasa observada ${fmt1(es.high_risk_rate)}%)`;

    $('kpiTotalEvents').textContent = fmtInt(es.count);
    $('kpiFailureRate').textContent = `${fmt1(es.failure_rate)}% fallidos o bloqueados`;
    $('kpiAvgPosterior').textContent = pct(es.average);
    const slopeSign = es.trend_slope >= 0 ? '+' : '';
    $('kpiTrendMeta').textContent = `${es.trend_label} (${slopeSign}${fmt1(es.trend_slope)} pts/ev)`;
    $('kpiActiveAlerts').textContent = fmtInt(es.total_alerts);
    $('kpiPendingMeta').textContent = `${fmtInt(es.pending_alerts)} pendientes de revisión`;
    $('kpiWilsonCi').textContent = `${fmt1(es.high_risk_ci.low)}–${fmt1(es.high_risk_ci.high)}%`;
    $('kpiHighRateMeta').textContent = `Tasa alto riesgo: ${fmt1(es.high_risk_rate)}%`;

    renderDashTimeline();
    renderDashTriageFeed();
    renderDashOutcomes(es);
    renderDashRuleHits(es);
    renderDashQuantiles(es);
  }

  function renderDashTimeline() {
    const empty = $('dashChartEmpty');
    const isEvents = state.dashSource === 'events';
    let rows = (isEvents ? state.events : state.history).slice();
    if (state.dashRange > 0) rows = rows.slice(0, state.dashRange);
    rows.reverse();

    if (!rows.length) {
      if (state.charts.dashTimelineChart) {
        state.charts.dashTimelineChart.destroy();
        delete state.charts.dashTimelineChart;
      }
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;

    const p = palette();
    const labels = rows.map((r) => r.folio);
    const values = rows.map((r) => Number((isEvents ? r.posterior : r.result).toFixed(2)));
    const ptColors = rows.map((r) => riskHex(r.risk_level));

    mountChart('dashTimelineChart', {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'P(S | E)',
            data: values,
            borderColor: p.accent,
            backgroundColor: p.accentFill,
            borderWidth: 2.3,
            fill: true,
            tension: 0.3,
            pointRadius: 4.2,
            pointHoverRadius: 6.5,
            pointBackgroundColor: ptColors,
            pointBorderColor: '#ffffff',
            pointBorderWidth: 1.8,
          },
          {
            label: 'Umbral moderado',
            data: labels.map(() => state.prefs.thresholdMedium),
            borderColor: p.med,
            borderWidth: 1.2,
            borderDash: [5, 5],
            pointRadius: 0,
            fill: false,
          },
          {
            label: 'Umbral alto',
            data: labels.map(() => state.prefs.thresholdHigh),
            borderColor: p.high,
            borderWidth: 1.2,
            borderDash: [5, 5],
            pointRadius: 0,
            fill: false,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: { grid: { display: false } },
          y: { min: 0, max: 100, ticks: { callback: (v) => `${v}%` } },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            filter: (item) => item.datasetIndex === 0,
            callbacks: {
              title: (items) => {
                const r = rows[items[0].dataIndex];
                if (!r) return '';
                return isEvents ? `${r.folio} · ${r.username} (${r.lab_ip})` : `${r.folio} · ${r.case_name}`;
              },
              label: (ctx) => {
                const r = rows[ctx.dataIndex];
                return `P(S|E): ${pct(ctx.parsed.y)} · Riesgo ${r.risk_level}`;
              },
              afterLabel: (ctx) => {
                const r = rows[ctx.dataIndex];
                const lrTxt = r.is_infinite_lr ? '∞' : (r.likelihood_ratio ? `${fmt(r.likelihood_ratio)}×` : '—');
                const extra = isEvents ? ` · Regla: ${r.rule_code}` : '';
                return `Prior P(S): ${fmt1(r.prior)}% · P(E): ${fmt(r.total_evidence)}% · LR: ${lrTxt}${extra}`;
              },
            },
          },
        },
      },
    });
  }

  function renderDashTriageFeed() {
    const box = $('dashAlertsFeed');
    if (!box) return;
    const alerts = state.events.filter((e) => e.requires_review).slice(0, 6);
    if (!alerts.length) {
      box.innerHTML = '<p class="muted-copy">No hay eventos con reglas activadas en este momento.</p>';
      return;
    }
    box.innerHTML = alerts
      .map(
        (a, i) => `<button type="button" class="triage-item" data-demo-ev="${a.id}" title="Abrir ventana demostrativa con árbol y cálculo de ${esc(a.folio)}">
          <span class="queue-idx">${String(i + 1).padStart(2, '0')}</span>
          <span class="item-code-badge ${riskSlug(a.risk_level)}">${eventCodeTag(a.event_type)}</span>
          <div class="triage-main">
            <strong>${esc(a.username)} · ${esc(a.lab_ip)}</strong>
            <span class="triage-rule">${esc(a.rule_code)} · ${esc(a.event_type)}</span>
            <small>${esc(a.folio)} · Ver cálculo paso a paso</small>
          </div>
          ${renderScoreRing(a.posterior, a.risk_level)}
          <svg class="icon row-chevron"><use href="#i-chevron-right"/></svg>
        </button>`
      )
      .join('');
  }

  function renderDashOutcomes(es) {
    const total = Math.max(1, es.count);
    const items = [
      ['Exitoso', es.outcomes['Exitoso'] || 0, 'low'],
      ['MFA requerido', es.outcomes['MFA requerido'] || 0, 'med'],
      ['Fallido', es.outcomes['Fallido'] || 0, 'med'],
      ['Bloqueado', es.outcomes['Bloqueado'] || 0, 'high'],
    ];
    $('dashOutcomeBars').innerHTML = items
      .map(([label, count, cls]) => {
        const w = Math.round((count / total) * 100);
        return `<div class="bar-row">
          <div class="bar-head"><span>${esc(label)}</span><span>${fmtInt(count)} (${w}%)</span></div>
          <div class="bar-track"><div class="bar-fill ${cls}" style="width:${w}%"></div></div>
        </div>`;
      })
      .join('');
  }

  function renderDashRuleHits(es) {
    const hits = es.rule_hits || {};
    $('dashRuleBreakdown').innerHTML = state.rulesCatalog
      .map((r) => {
        const c = hits[r.code] || 0;
        return `<div class="rule-mini-row">
          <span><code>${esc(r.code)}</code> ${esc(r.name)}</span>
          <strong class="mono-val">${fmtInt(c)}</strong>
        </div>`;
      })
      .join('');
  }

  function renderDashQuantiles(es) {
    $('dashQuantiles').innerHTML = `
      <div><dt>Mediana (P50)</dt><dd>${pct(es.median)}</dd></div>
      <div><dt>Rango intercuartil (IQR)</dt><dd>${pct(es.iqr)}</dd></div>
      <div><dt>Desviación estándar (s)</dt><dd>${pct(es.stdev)}</dd></div>
      <div><dt>Mínimo – Máximo</dt><dd>${fmt1(es.minimum)}–${fmt1(es.maximum)}%</dd></div>
    `;
  }

  // -------------------------------------------------------------------------
  // MÓDULO 2: REGISTRO DE EVENTOS
  // -------------------------------------------------------------------------
  function readEventForm() {
    return {
      event_type: $('evType').value,
      outcome: $('evOutcome').value,
      username: $('evUsername').value.trim() || 'usuario.lab',
      lab_ip: $('evLabIp').value.trim() || '192.168.56.101',
      device: $('evDevice').value.trim() || 'WS-LAB-01 · Windows 11',
      failed_attempts: Number($('evFailures').value || 0),
      off_hours: $('evOffHours').checked,
      notes: $('evNotes').value.trim(),
      threshold_medium: state.prefs.thresholdMedium,
      threshold_high: state.prefs.thresholdHigh,
    };
  }

  function fillEventPreset(key) {
    const p = EVENT_PRESETS[key];
    if (!p) return;
    $('evType').value = p.event_type;
    $('evOutcome').value = p.outcome;
    $('evUsername').value = p.username;
    $('evLabIp').value = p.lab_ip;
    $('evDevice').value = p.device;
    $('evFailures').value = p.failed_attempts;
    $('evOffHours').checked = p.off_hours;
    $('evNotes').value = p.notes;
    $('evSaveConfirmation').hidden = true;
    $$('#eventPresetChips .chip').forEach((c) => c.classList.toggle('is-active', c.dataset.evPreset === key));
    triggerEventPreview();
  }

  function triggerEventPreview() {
    window.clearTimeout(state.previewTimer);
    state.previewTimer = window.setTimeout(async () => {
      try {
        const data = await api('/api/events/preview', { method: 'POST', body: readEventForm() });
        state.lastPreviewEvent = data.evaluation;
        renderEventPreview(data.evaluation);
      } catch (err) {
        $('evLiveRuleDetail').textContent = `Validación pendiente: ${err.message}`;
      }
    }, 110);
  }

  function renderEventPreview(ev) {
    const badge = $('evLiveRiskBadge');
    badge.className = `status-pill ${riskSlug(ev.risk_level)}`;
    badge.textContent = ev.risk_level;

    $('evLivePosterior').textContent = pct(ev.posterior);
    $('evLivePosterior').style.color = riskHex(ev.risk_level);
    const meter = $('evLiveMeter');
    meter.style.width = `${Math.max(1.5, Math.min(100, ev.posterior))}%`;
    meter.style.backgroundColor = riskHex(ev.risk_level);

    $('evLivePrior').textContent = pct(ev.prior);
    $('evLiveLr').textContent = ev.likelihood_ratio ? `${fmt(ev.likelihood_ratio)}×` : '—';
    $('evLiveSubnet').textContent = ev.subnet;
    $('evLiveReview').textContent = ev.requires_review ? `Alerta (${ev.rule_code})` : 'No requiere revisión';
    $('evSubnetHint').textContent = `Subred clasificada: ${ev.subnet} (${ev.ip_authorized ? 'autorizada' : 'no catalogada'})`;

    const pS = ev.prior / 100;
    const pES = ev.likelihood_suspicious / 100;
    const pEL = ev.likelihood_legitimate / 100;
    const num = pES * pS;
    const den = num + pEL * (1 - pS);
    $('evLiveFormulaBox').innerHTML = `
      <span class="lf-title">Sustitución instantánea · Teorema de Bayes</span>
      P(S|E) = (${fmt(pES)} × ${fmt(pS)}) / [(${fmt(pES)}×${fmt(pS)}) + (${fmt(pEL)}×${fmt(1 - pS)})]
      = ${fmt4(num)} / ${fmt4(den)} = <strong>${pct(ev.posterior)}</strong>
    `;

    $('evLiveSignals').innerHTML = (ev.signals || [])
      .map(
        (s) => `<div class="signal-row">
          <span>${esc(s.label)}</span>
          <code>P(E|S)=${fmt1(s.p_es)}% · LR=${fmt(s.lr)}×</code>
        </div>`
      )
      .join('');
    $('evLiveRuleDetail').textContent = `${ev.rule_code} · ${ev.rule_detail}`;
  }

  async function submitEventForm(e) {
    e.preventDefault();
    const rawUsername = $('evUsername').value.trim();
    const rawIp = $('evLabIp').value.trim();
    const rawDevice = $('evDevice').value.trim();
    if (!rawUsername || !rawIp || !rawDevice) {
      toast('Completa usuario, IP de laboratorio y dispositivo.', 'err');
      return;
    }

    const btn = $('evSubmitBtn');
    btn.disabled = true;
    try {
      const payload = {
        ...readEventForm(),
        username: rawUsername,
        lab_ip: rawIp,
        device: rawDevice,
      };
      const data = await api('/api/events', { method: 'POST', body: payload });
      state.events = data.events;
      state.eventStats = data.event_stats;
      state.lastSavedEvent = data.event;
      if (state.health) state.health.counts.events = state.events.length;
      renderGlobalIndicators();

      const saved = data.event;
      const box = $('evSaveConfirmation');
      $('evConfirmTitle').textContent = 'Registro almacenado con éxito en la bitácora';
      $('evConfirmMeta').textContent = `${saved.created_at} · Clasificación: Riesgo ${saved.risk_level} (${pct(saved.posterior)})`;
      $('evConfirmFolio').textContent = saved.folio;
      $('evConfirmDetails').innerHTML = `
        <div><span>Tipo</span><strong>${esc(saved.event_type)}</strong></div>
        <div><span>Usuario</span><strong>${esc(saved.username)}</strong></div>
        <div><span>IP de laboratorio</span><strong><code>${esc(saved.lab_ip)}</code></strong></div>
        <div><span>Dispositivo</span><strong>${esc(saved.device)}</strong></div>
        <div><span>Resultado</span><strong>${esc(saved.outcome)}</strong></div>
        <div><span>Regla evaluada</span><strong><code>${esc(saved.rule_code)}</code></strong></div>
      `;
      $('evConfirmAlertLink').hidden = !saved.requires_review;
      box.hidden = false;
      toast(`Evento ${saved.folio} guardado correctamente.`);
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  // -------------------------------------------------------------------------
  // MÓDULO 3: BITÁCORA DE EVENTOS
  // -------------------------------------------------------------------------
  function renderEventsTable() {
    const tbody = $('eventsTableBody');
    if (!tbody) return;
    const q = ($('eventsSearchInput')?.value || '').trim().toLowerCase();
    const tFilter = $('eventsTypeFilter')?.value || 'all';
    const oFilter = $('eventsOutcomeFilter')?.value || 'all';
    const rFilter = $('eventsRiskFilter')?.value || 'all';

    const filtered = state.events.filter((ev) => {
      if (tFilter !== 'all' && ev.event_type !== tFilter) return false;
      if (oFilter !== 'all' && ev.outcome !== oFilter) return false;
      if (rFilter !== 'all' && ev.risk_level !== rFilter) return false;
      if (q) {
        const hay = `${ev.folio} ${ev.username} ${ev.lab_ip} ${ev.device} ${ev.rule_code} ${ev.notes}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="10" style="text-align:center;padding:28px;color:var(--text-tertiary)">
        No se encontraron eventos con los criterios seleccionados.
      </td></tr>`;
    } else {
      tbody.innerHTML = filtered
        .map((ev) => {
          const outTone = ev.outcome === 'Exitoso' ? 'ok' : ev.outcome === 'Bloqueado' ? 'danger' : 'warn';
          return `<tr>
            <td><code>${esc(ev.folio)}</code></td>
            <td>${esc(ev.created_at)}</td>
            <td>${esc(ev.event_type)}</td>
            <td><strong>${esc(ev.username)}</strong></td>
            <td><code>${esc(ev.lab_ip)}</code></td>
            <td>${esc(ev.device)}</td>
            <td><span class="status-pill ${outTone}">${esc(ev.outcome)}</span></td>
            <td class="num"><strong style="color:${riskHex(ev.risk_level)}">${pct(ev.posterior)}</strong></td>
            <td><code>${esc(ev.rule_code)}</code></td>
            <td>
              <div class="row-actions">
                <button type="button" class="icon-action demo-act" data-demo-ev="${ev.id}" title="Abrir ventana con árbol y desarrollo paso a paso">ƒ(x) Proceso</button>
                <button type="button" class="icon-action" data-inspect-ev="${ev.id}" title="Ver ficha rápida" aria-label="Inspeccionar ${esc(ev.folio)}"><svg class="icon"><use href="#i-search"/></svg></button>
                <button type="button" class="icon-action danger" data-del-ev="${ev.id}" title="Eliminar registro" aria-label="Eliminar ${esc(ev.folio)}"><svg class="icon"><use href="#i-trash"/></svg></button>
              </div>
            </td>
          </tr>`;
        })
        .join('');
    }
    $('eventsTableMeta').textContent = `Mostrando ${fmtInt(filtered.length)} de ${fmtInt(state.events.length)} eventos almacenados.`;
  }

  function inspectEventRow(id) {
    const ev = state.events.find((x) => x.id === Number(id));
    if (!ev) return;
    state.selectedEventId = ev.id;
    const drawer = $('eventDetailDrawer');
    $('evDrawerFolio').textContent = `${ev.folio} · ${ev.created_at}`;
    $('evDrawerTitle').textContent = `${ev.event_type} — ${ev.username} (${ev.lab_ip})`;
    $('evDrawerBody').innerHTML = `
      <div class="confirm-grid">
        <div><span>Dispositivo</span><strong>${esc(ev.device)}</strong></div>
        <div><span>Subred</span><strong>${esc(ev.subnet)}</strong></div>
        <div><span>Resultado / Fallos</span><strong>${esc(ev.outcome)} (${ev.failed_attempts} fallos)</strong></div>
        <div><span>Parámetros Bayes</span><strong>P(S)=${fmt1(ev.prior)}% · P(E|S)=${fmt1(ev.likelihood_suspicious)}% · P(E|¬S)=${fmt1(ev.likelihood_legitimate)}%</strong></div>
        <div><span>Posterior P(S|E)</span><strong style="color:${riskHex(ev.risk_level)}">${pct(ev.posterior)} (${esc(ev.risk_level)})</strong></div>
        <div><span>Estado revisión</span><strong>${esc(ev.review_status)}</strong></div>
      </div>
      <p class="mono-block mt-sm"><strong>Regla ${esc(ev.rule_code)}:</strong> ${esc(ev.rule_detail)}${ev.notes ? ` | Nota: ${esc(ev.notes)}` : ''}</p>
    `;
    drawer.hidden = false;
  }

  // -------------------------------------------------------------------------
  // MÓDULO 4A: TEOREMA DE BAYES Y ÁRBOL
  // -------------------------------------------------------------------------
  function renderBayesCaseChips() {
    $('bayesCaseChips').innerHTML = BAYES_TEST_CASES.map(
      (c, i) => `<button type="button" class="chip ${i === state.bayesCaseIdx ? 'is-active' : ''}" data-bcase="${i}">${esc(c.name)}</button>`
    ).join('');
  }

  function loadBayesCase(idx) {
    const c = BAYES_TEST_CASES[idx];
    if (!c) return;
    state.bayesCaseIdx = idx;
    renderBayesCaseChips();
    $('bayesCaseName').value = c.name;
    $('bayesEvidence').value = c.evidence;
    setBayesInputs(c.prior, c.suspicious, c.legitimate);
    $('bayesFormMsg').textContent = '';
  }

  function setBayesInputs(prior, susp, legit) {
    $('bayesPrior').value = prior;
    $('bayesPriorRange').value = prior;
    $('bayesSusp').value = susp;
    $('bayesSuspRange').value = susp;
    $('bayesLegit').value = legit;
    $('bayesLegitRange').value = legit;
    updateBayesLive();
  }

  function updateBayesLive() {
    const prior = Number($('bayesPrior').value);
    const susp = Number($('bayesSusp').value);
    const legit = Number($('bayesLegit').value);
    if ([prior, susp, legit].some((v) => !Number.isFinite(v) || v < 0 || v > 100)) return;

    const pS = prior / 100;
    const pES = susp / 100;
    const pEL = legit / 100;
    const pE = pES * pS + pEL * (1 - pS);
    if (pE <= 0) {
      $('bayesResultVal').textContent = '—';
      return;
    }
    const post = ((pES * pS) / pE) * 100;
    const totalEv = pE * 100;
    const risk = riskForScore(post);
    const isInf = pEL === 0 && pES > 0;
    const lr = isInf ? null : (pEL > 0 ? pES / pEL : 1);
    const db = lr && lr > 0 ? 10 * Math.log10(lr) : null;
    const lift = prior > 0 ? post / prior : null;

    const badge = $('bayesRiskBadge');
    badge.className = `status-pill ${riskSlug(risk)}`;
    badge.textContent = `Riesgo ${risk}`;

    $('bayesResultVal').textContent = pct(post);
    $('bayesResultVal').style.color = riskHex(risk);
    $('bayesTotalEv').textContent = pct(totalEv);
    $('bayesLrVal').textContent = isInf ? '∞' : `${fmt(lr)}×`;
    $('bayesDbVal').textContent = isInf ? '+∞ dB' : (db !== null ? `${db >= 0 ? '+' : ''}${fmt1(db)} dB` : '—');
    $('bayesLiftVal').textContent = lift !== null ? `${fmt(lift)}×` : '—';

    $('bayesMathSteps').innerHTML = `
      <p>1) P(¬S) = 1 − ${fmt(pS)} = <b>${fmt(1 - pS)}</b> (${pct(100 - prior)})</p>
      <p>2) P(E) = (${fmt(pES)} × ${fmt(pS)}) + (${fmt(pEL)} × ${fmt(1 - pS)}) = ${fmt4(pES * pS)} + ${fmt4(pEL * (1 - pS))} = <b>${fmt4(pE)}</b> (${pct(totalEv)})</p>
      <p>3) P(S | E) = ${fmt4(pES * pS)} / ${fmt4(pE)} = <b>${pct(post)}</b></p>
    `;

    if ($('bayesInlineTree')) {
      $('bayesInlineTree').innerHTML = buildProbabilityTreeSvg(prior, susp, legit);
    }

    const attacks = 1000 * pS;
    const normal = 1000 * (1 - pS);
    const tp = attacks * pES;
    const fp = normal * pEL;
    $('bayesFreqTree').innerHTML = `
      <strong>Frecuencias naturales (sobre 1 000 accesos):</strong>
      Ocurren en promedio <b>${fmt1(attacks)}</b> accesos sospechosos y <b>${fmt1(normal)}</b> legítimos.
      La señal E aparece en <b>${fmt1(tp)}</b> ataques reales y en <b>${fmt1(fp)}</b> sesiones legítimas
      (total: <b>${fmt1(tp + fp)}</b> alertas), por lo que <b>${pct(post)}</b> de las alertas corresponden a un ataque real.
    `;

    const waffle = buildWaffleHtml(prior, susp, legit);
    if ($('bayesWaffleGrid')) {
      $('bayesWaffleGrid').innerHTML = waffle.html;
    }

    renderSensitivityChart(prior, pES, pEL);
  }

  function renderSensitivityChart(currentPrior, pES, pEL) {
    const priors = [0.5, 1, 2, 5, 10, 15, 20, 30, 40, 50, 65, 80, 90, 95];
    if (!priors.includes(Number(currentPrior.toFixed(1))) && currentPrior > 0 && currentPrior < 100) {
      priors.push(Number(currentPrior.toFixed(1)));
      priors.sort((a, b) => a - b);
    }
    const postCurve = priors.map((pr) => {
      const ps = pr / 100;
      const pe = pES * ps + pEL * (1 - ps);
      return pe > 0 ? Number((((pES * ps) / pe) * 100).toFixed(2)) : 0;
    });
    const p = palette();
    const activeIdx = priors.findIndex((x) => Math.abs(x - currentPrior) < 0.06);

    mountChart('bayesSensitivityChart', {
      type: 'line',
      data: {
        labels: priors.map((x) => `${x}%`),
        datasets: [
          {
            label: 'P(S | E)',
            data: postCurve,
            borderColor: p.accent,
            backgroundColor: p.accentFill,
            fill: true,
            borderWidth: 2.2,
            tension: 0.3,
            pointRadius: priors.map((_, i) => (i === activeIdx ? 6.5 : 2.5)),
            pointBackgroundColor: priors.map((_, i) => (i === activeIdx ? p.high : p.accent)),
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false }, title: { display: true, text: 'Tasa base P(S)' } },
          y: { min: 0, max: 100, ticks: { callback: (v) => `${v}%` } },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => `Si el prior P(S) = ${items[0].label}`,
              label: (ctx) => `Posterior P(S|E): ${pct(ctx.parsed.y)}`,
            },
          },
        },
      },
    });
  }

  async function saveBayesAnalysis(e) {
    e.preventDefault();
    const msg = $('bayesFormMsg');
    const payload = {
      case_name: $('bayesCaseName').value.trim(),
      evidence: $('bayesEvidence').value.trim(),
      prior: Number($('bayesPrior').value),
      likelihood_suspicious: Number($('bayesSusp').value),
      likelihood_legitimate: Number($('bayesLegit').value),
      threshold_medium: state.prefs.thresholdMedium,
      threshold_high: state.prefs.thresholdHigh,
    };
    try {
      const data = await api('/api/analyze', { method: 'POST', body: payload });
      state.history = data.history;
      state.stats = data.stats;
      if (state.health) state.health.counts.analyses = state.history.length;
      renderGlobalIndicators();
      renderAnalysesTable();
      msg.className = 'inline-feedback ok';
      msg.textContent = `Guardado como ${data.analysis.folio}.`;
      toast(`Caso ${data.analysis.folio} registrado.`);
    } catch (err) {
      msg.className = 'inline-feedback err';
      msg.textContent = err.message;
      toast(err.message, 'err');
    }
  }

  function renderAnalysesTable() {
    const tbody = $('analysesTableBody');
    if (!tbody) return;
    if (!state.history.length) {
      tbody.innerHTML = '<tr><td colspan="11" style="text-align:center;padding:22px;color:var(--text-tertiary)">Sin casos guardados.</td></tr>';
      return;
    }
    tbody.innerHTML = state.history
      .map((r) => {
        const lrTxt = r.is_infinite_lr ? '∞' : (r.likelihood_ratio ? `${fmt(r.likelihood_ratio)}×` : '—');
        return `<tr>
          <td><code>${esc(r.folio)}</code></td>
          <td>${esc(r.created_at)}</td>
          <td title="${esc(r.evidence)}"><strong>${esc(r.case_name)}</strong></td>
          <td class="num">${fmt1(r.prior)}%</td>
          <td class="num">${fmt1(r.likelihood_suspicious)}%</td>
          <td class="num">${fmt1(r.likelihood_legitimate)}%</td>
          <td class="num">${fmt(r.total_evidence)}%</td>
          <td class="num">${lrTxt}</td>
          <td class="num"><strong style="color:${riskHex(r.risk_level)}">${pct(r.result)}</strong></td>
          <td><span class="status-pill ${riskSlug(r.risk_level)}">${esc(r.risk_level)}</span></td>
          <td>
            <div class="row-actions">
              <button type="button" class="icon-action demo-act" data-demo-an="${r.id}" title="Ver árbol y proceso paso a paso">ƒ(x) Proceso</button>
              <button type="button" class="icon-action" data-load-an="${r.id}" title="Cargar en calculadora"><svg class="icon"><use href="#i-refresh"/></svg></button>
              <button type="button" class="icon-action danger" data-del-an="${r.id}" title="Eliminar"><svg class="icon"><use href="#i-trash"/></svg></button>
            </div>
          </td>
        </tr>`;
      })
      .join('');
  }

  // -------------------------------------------------------------------------
  // MÓDULO 4B: PROBABILIDADES, CONTEO Y DISTRIBUCIONES
  // -------------------------------------------------------------------------
  function updateCompoundEvents() {
    const pA = Number($('probA').value);
    const pB = Number($('probB').value);
    const pBA = Number($('probBA').value);
    const mode = state.compoundMode;
    $('probCondWrap').hidden = mode !== 'dependent';

    if ([pA, pB].some((v) => !Number.isFinite(v) || v < 0 || v > 100)) return;
    const a = pA / 100;
    const b = pB / 100;

    if (mode === 'exclusive' && a + b > 1.0001) {
      $('compoundResults').innerHTML = '<div class="stat-tile" style="grid-column:1/-1"><strong style="color:var(--status-high)">Axioma violado: en eventos mutuamente excluyentes P(A) + P(B) ≤ 100%.</strong></div>';
      return;
    }

    let inter = 0;
    if (mode === 'independent') inter = a * b;
    else if (mode === 'dependent') inter = a * (Math.max(0, Math.min(100, pBA)) / 100);
    else inter = 0;

    if (mode === 'dependent' && inter > b + 1e-9) {
      $('compoundResults').innerHTML = `<div class="stat-tile" style="grid-column:1/-1"><strong style="color:var(--status-med)">Inconsistencia: P(A∩B) = ${pct(inter * 100)} supera P(B) = ${pct(pB)}.</strong></div>`;
      return;
    }

    const union = Math.min(1, a + b - inter);
    const condAB = b > 0 ? inter / b : null;
    const condBA = a > 0 ? inter / a : null;
    const symDiff = Math.max(0, union - inter);

    const tiles = [
      ['Intersección P(A ∩ B)', pct(inter * 100), 'Ocurren ambos'],
      ['Unión P(A ∪ B)', pct(union * 100), 'Al menos uno'],
      ['Condicional P(A | B)', condAB !== null ? pct(condAB * 100) : '—', 'Dado B'],
      ['Condicional P(B | A)', condBA !== null ? pct(condBA * 100) : '—', 'Dado A'],
      ['Complemento P(¬A)', pct((1 - a) * 100), 'No ocurre A'],
      ['Exactamente uno P(A △ B)', pct(symDiff * 100), 'Solo A o solo B'],
    ];

    $('compoundResults').innerHTML = tiles
      .map(([lbl, val, sub]) => `<div class="stat-tile"><small>${lbl}</small><strong>${val}</strong><span>${sub}</span></div>`)
      .join('');

    $('compoundFormulaBox').textContent =
      mode === 'independent'
        ? `Independientes: P(A ∩ B) = P(A)·P(B) = ${fmt(a)} × ${fmt(b)} = ${fmt4(inter)} · P(A ∪ B) = P(A)+P(B)−P(A∩B) = ${fmt4(union)}`
        : mode === 'dependent'
          ? `Regla de multiplicación: P(A ∩ B) = P(A)·P(B|A) = ${fmt(a)} × ${fmt(pBA / 100)} = ${fmt4(inter)} · P(A | B) = P(A∩B)/P(B)`
          : `Mutuamente excluyentes: P(A ∩ B) = 0 · P(A ∪ B) = P(A) + P(B) = ${pct(union * 100)}`;
  }

  function factBig(n) {
    let res = 1n;
    for (let i = 2n; i <= BigInt(n); i += 1n) res *= i;
    return res;
  }

  function permBig(n, r) {
    if (r > n || r < 0) return 0n;
    let res = 1n;
    for (let i = 0n; i < BigInt(r); i += 1n) res *= BigInt(n) - i;
    return res;
  }

  function combBig(n, r) {
    if (r > n || r < 0) return 0n;
    const k = Math.min(r, n - r);
    return permBig(n, k) / factBig(k);
  }

  function fmtBig(b) {
    const s = b.toString();
    if (s.length > 12) return `${s[0]}.${s.slice(1, 4)}e+${s.length - 1}`;
    return Number(s).toLocaleString('es-PE');
  }

  function updateCombinatoricsLive() {
    const n = Math.max(0, Math.min(60, Math.trunc(Number($('combN').value) || 0)));
    const r = Math.max(0, Math.min(n, Math.trunc(Number($('combR').value) || 0)));
    const stagesRaw = ($('combStages').value || '4, 3')
      .split(/[,×x\s]+/)
      .map((x) => Math.max(1, Math.min(500, Math.trunc(Number(x)))))
      .filter((x) => Number.isFinite(x));
    const stages = stagesRaw.length ? stagesRaw : [4, 3];
    const mult = stages.reduce((acc, v) => acc * v, 1);

    const pnr = permBig(n, r);
    const cnr = combBig(n, r);
    const rep = BigInt(n) ** BigInt(r);
    const crep = n > 0 ? combBig(n + r - 1, r) : (r === 0 ? 1n : 0n);
    const fn = factBig(n);

    const tiles = [
      ['Principio multiplicativo', fmtInt(mult), stages.join(' × ')],
      [`Permutaciones P(${n},${r})`, fmtBig(pnr), 'Importa el orden'],
      [`Combinaciones C(${n},${r})`, fmtBig(cnr), 'Sin orden (subconjuntos)'],
      [`Variación con rep. ${n}^${r}`, fmtBig(rep), 'Secuencias con reemplazo'],
      [`Comb. con rep. CR(${n},${r})`, fmtBig(crep), 'Multiconjuntos'],
      [`Factorial ${n}!`, fmtBig(fn), 'Permutar todos'],
    ];

    $('combinatoricsResults').innerHTML = tiles
      .map(([lbl, val, sub]) => `<div class="stat-tile"><small>${lbl}</small><strong>${val}</strong><span>${sub}</span></div>`)
      .join('');
    $('combinatoricsNote').textContent = `Aplicación en auditoría: elegir ${r} alertas de ${n} sin orden ofrece ${fmtBig(cnr)} muestras posibles; priorizarlas en cola ordenada produce ${fmtBig(pnr)} secuencias.`;
  }

  function binomPmfJs(n, p, k) {
    if (p <= 0) return k === 0 ? 1 : 0;
    if (p >= 1) return k === n ? 1 : 0;
    const c = Number(combBig(n, k));
    return c * (p ** k) * ((1 - p) ** (n - k));
  }

  function updateDistributionLive() {
    const kind = state.distKind;
    $('binomialControls').hidden = kind !== 'binomial';
    $('poissonControls').hidden = kind !== 'poisson';

    let labels = [];
    let pmf = [];
    let k = 0;
    let mean = 0;
    let variance = 0;
    let title = '';

    if (kind === 'binomial') {
      const n = Number($('binomN').value);
      const pPct = Number($('binomP').value);
      const kIn = Math.min(n, Number($('binomK').value));
      $('binomK').max = String(n);
      $('binomK').value = String(kIn);
      $('binomNVal').textContent = String(n);
      $('binomPVal').textContent = `${pPct}%`;
      $('binomKVal').textContent = String(kIn);

      const p = pPct / 100;
      k = kIn;
      labels = Array.from({ length: n + 1 }, (_, i) => i);
      pmf = labels.map((x) => binomPmfJs(n, p, x) * 100);
      mean = n * p;
      variance = n * p * (1 - p);
      title = `B(n=${n}, p=${fmt(p)}) · Media μ = ${fmt(mean)} · σ = ${fmt(Math.sqrt(variance))}`;
    } else {
      const lam = Number($('poissonLambda').value);
      const kIn = Number($('poissonK').value);
      $('poisLamVal').textContent = String(lam);
      $('poisKVal').textContent = String(kIn);
      k = kIn;
      const maxX = Math.max(k + 6, Math.ceil(lam + 4 * Math.sqrt(lam)));
      labels = Array.from({ length: maxX + 1 }, (_, i) => i);
      let cur = Math.exp(-lam);
      pmf = [cur * 100];
      for (let x = 1; x <= maxX; x += 1) {
        cur = (cur * lam) / x;
        pmf.push(cur * 100);
      }
      mean = lam;
      variance = lam;
      title = `Poisson(λ=${lam}) · μ = σ² = ${fmt(lam)} · σ = ${fmt(Math.sqrt(lam))}`;
    }

    const pAtK = pmf[k] || 0;
    const cdf = pmf.slice(0, k + 1).reduce((s, v) => s + v, 0);
    const sf = Math.max(0, 100 - cdf);

    $('distMetricsGrid').innerHTML = [
      [`P(X = ${k})`, pct(pAtK), 'Masa puntual'],
      [`P(X ≤ ${k})`, pct(cdf), 'Acumulada hasta k'],
      [`P(X > ${k})`, pct(sf), 'Cola superior'],
      ['Esperanza μ / σ', `${fmt(mean)} / ${fmt(Math.sqrt(variance))}`, 'Centro y dispersión'],
    ]
      .map(([l, v, s]) => `<div class="stat-tile"><small>${l}</small><strong>${v}</strong><span>${s}</span></div>`)
      .join('');

    $('distFormulaSummary').textContent = title;

    const pal = palette();
    mountChart('distChart', {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'P(X = x)',
            data: pmf.map((v) => Number(v.toFixed(3))),
            backgroundColor: labels.map((x) => (x === k ? pal.high : pal.accent)),
            borderRadius: 5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false } },
          y: { beginAtZero: true, ticks: { callback: (v) => `${v}%` } },
        },
        plugins: { legend: { display: false } },
      },
    });
  }

  // -------------------------------------------------------------------------
  // MÓDULO 4C: ACTUALIZACIÓN SECUENCIAL
  // -------------------------------------------------------------------------
  function renderSeqInputs() {
    $('seqItemsContainer').innerHTML = state.seqItems
      .map(
        (it, i) => `<div class="seq-row-card">
          <span class="seq-idx">E${i + 1}</span>
          <div class="seq-inputs">
            <input type="text" class="js-seq-name" value="${esc(it.name)}" placeholder="Evidencia" aria-label="Nombre evidencia ${i + 1}">
            <input type="number" class="js-seq-susp mono-input" min="0" max="100" step="0.5" value="${it.suspicious}" title="P(E|S) %" aria-label="P(E|S)">
            <input type="number" class="js-seq-legit mono-input" min="0" max="100" step="0.5" value="${it.legitimate}" title="P(E|¬S) %" aria-label="P(E|¬S)">
          </div>
          <button type="button" class="icon-action danger" data-rm-seq="${i}" aria-label="Eliminar paso"><svg class="icon"><use href="#i-x"/></svg></button>
        </div>`
      )
      .join('');
  }

  function syncSeqFromDom() {
    const rows = $$('#seqItemsContainer .seq-row-card');
    if (!rows.length) return;
    state.seqItems = rows.map((r, i) => ({
      name: r.querySelector('.js-seq-name').value.trim() || `Señal ${i + 1}`,
      suspicious: Number(r.querySelector('.js-seq-susp').value),
      legitimate: Number(r.querySelector('.js-seq-legit').value),
    }));
  }

  async function runSequentialCalc(save = false) {
    syncSeqFromDom();
    const prior = Number($('seqPriorInput').value);
    try {
      const data = await api('/api/sequential', {
        method: 'POST',
        body: {
          prior,
          save,
          evidence: state.seqItems.map((x) => ({
            name: x.name,
            likelihood_suspicious: x.suspicious,
            likelihood_legitimate: x.legitimate,
          })),
          threshold_medium: state.prefs.thresholdMedium,
          threshold_high: state.prefs.thresholdHigh,
        },
      });
      state.lastSeqData = data;
      if (save && data.history) {
        state.history = data.history;
        state.stats = data.stats;
        if (state.health) state.health.counts.analyses = state.history.length;
        renderGlobalIndicators();
        toast('Cadena secuencial guardada en el repositorio de casos.');
      }
      renderSequentialOutput(data);
    } catch (err) {
      if (save) toast(err.message, 'err');
    }
  }

  function renderSequentialOutput(data) {
    const badge = $('seqFinalBadge');
    badge.className = `status-pill ${riskSlug(data.final_risk)}`;
    badge.textContent = `${pct(data.final)} · ${data.final_risk}`;

    $('seqStepsSummary').innerHTML = data.steps
      .map((s) => {
        const lrTxt = s.is_infinite_lr ? '∞' : `${fmt(s.likelihood_ratio)}×`;
        const dbTxt = s.decibans !== null ? `${s.decibans >= 0 ? '+' : ''}${fmt1(s.decibans)} dB` : '';
        return `<div class="seq-step-row">
          <div><strong>E${s.step} · ${esc(s.name)}</strong><br><small style="color:var(--text-tertiary)">LR: ${lrTxt} (${esc(s.strength)}) ${dbTxt ? `· ${dbTxt}` : ''}</small></div>
          <strong class="mono-val" style="color:${riskHex(riskForScore(s.posterior))}">${fmt1(s.prior_before)}% → ${pct(s.posterior)}</strong>
        </div>`;
      })
      .join('');

    const pal = palette();
    const labels = ['Prior', ...data.steps.map((s) => `E${s.step}`)];
    const values = [data.prior, ...data.steps.map((s) => Number(s.posterior.toFixed(2)))];

    mountChart('seqTrajectoryChart', {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Posterior P(S|E)',
            data: values,
            borderColor: pal.accent,
            backgroundColor: pal.accentFill,
            fill: true,
            borderWidth: 2.3,
            tension: 0.25,
            pointRadius: 5,
            pointBackgroundColor: values.map((v) => riskHex(riskForScore(v))),
            pointBorderColor: '#ffffff',
            pointBorderWidth: 1.8,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false } },
          y: { min: 0, max: 100, ticks: { callback: (v) => `${v}%` } },
        },
        plugins: { legend: { display: false } },
      },
    });
  }

  // -------------------------------------------------------------------------
  // MÓDULO 4D: SIMULACIÓN MONTE CARLO
  // -------------------------------------------------------------------------
  async function runMonteCarlo() {
    const btn = $('runSimBtn');
    const msg = $('simStatusMsg');
    btn.disabled = true;
    msg.textContent = 'Ejecutando ensayos…';
    const rawSeed = $('simSeed').value.trim();
    try {
      const data = await api('/api/simulate', {
        method: 'POST',
        body: {
          runs: Number($('simRuns').value),
          seed: rawSeed === '' ? null : Number(rawSeed),
          attempts: Number($('simAttempts').value),
          alarm_threshold: Number($('simThreshold').value),
          prevalence: Number($('simPrevalence').value),
          p_fail_suspicious: Number($('simSuspicious').value),
          p_fail_legitimate: Number($('simLegit').value),
          threshold_medium: state.prefs.thresholdMedium,
          threshold_high: state.prefs.thresholdHigh,
        },
      });
      state.simData = data;
      renderMonteCarloOutput(data);
      msg.className = 'inline-feedback ok';
      msg.textContent = `${fmtInt(data.inputs.runs)} sesiones simuladas${data.inputs.seed !== null ? ` (semilla ${data.inputs.seed})` : ''}.`;
    } catch (err) {
      msg.className = 'inline-feedback err';
      msg.textContent = err.message;
      toast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  function renderMonteCarloOutput(data) {
    const s = data.simulation;
    const t = data.theory;

    $('simConfusionBox').innerHTML = `
      <div></div><div class="conf-label">Alarma</div><div class="conf-label">Sin alarma</div>
      <div class="conf-label">Ataque real</div>
      <div class="conf-box tp"><small>VP (Acierto)</small><strong>${fmtInt(s.tp)}</strong></div>
      <div class="conf-box fn"><small>FN (Fuga)</small><strong>${fmtInt(s.fn)}</strong></div>
      <div class="conf-label">Legítimo</div>
      <div class="conf-box fp"><small>FP (Falsa alarma)</small><strong>${fmtInt(s.fp)}</strong></div>
      <div class="conf-box"><small>VN (Correcto)</small><strong>${fmtInt(s.tn)}</strong></div>
    `;

    $('simOptTag').textContent = `Óptimo F1: k* = ${t.optimal_f1_k} (${fmt1(t.optimal_f1)}%)`;

    const tiles = [
      ['VPP observado', pct(s.precision), `Teórico: ${pct(t.ppv)}`],
      ['Sensibilidad (TPR)', pct(s.recall), `Teórico: ${pct(t.p_alarm_suspicious)}`],
      ['Especificidad (TNR)', pct(s.specificity), `FPR: ${pct(s.false_positive_rate)}`],
      ['Puntaje F1', pct(s.f1), `Óptimo en k=${t.optimal_f1_k}`],
      ['Exactitud global', pct(s.accuracy), `${fmtInt(s.alarms)} alarmas totales`],
      ['Umbral política alta', t.policy_high_k !== null ? `k ≥ ${t.policy_high_k}` : 'No alcanzable', `Para P(S|E) ≥ ${state.prefs.thresholdHigh}%`],
    ];
    $('simMetricsGrid').innerHTML = tiles
      .map(([l, v, sub]) => `<div class="stat-tile"><small>${l}</small><strong>${v}</strong><span>${sub}</span></div>`)
      .join('');

    renderSimChart();
  }

  function renderSimChart() {
    const data = state.simData;
    if (!data) return;
    const pal = palette();
    const mode = state.simChartMode;

    if (mode === 'convergence') {
      const pts = data.convergence || [];
      mountChart('simMainChart', {
        type: 'line',
        data: {
          labels: pts.map((p) => fmtInt(p.runs)),
          datasets: [
            {
              label: 'VPP observado',
              data: pts.map((p) => p.precision),
              borderColor: pal.accent,
              backgroundColor: pal.accentFill,
              fill: true,
              borderWidth: 2.2,
              pointRadius: 0,
              tension: 0.25,
            },
            {
              label: 'VPP teórico',
              data: pts.map(() => data.theory.ppv),
              borderColor: pal.med,
              borderDash: [5, 5],
              borderWidth: 1.6,
              pointRadius: 0,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { grid: { display: false }, ticks: { maxTicksLimit: 8 } },
            y: { min: 0, max: 100, ticks: { callback: (v) => `${v}%` } },
          },
          plugins: { legend: { display: false } },
        },
      });
    } else if (mode === 'pmf') {
      const labels = data.pmf.suspicious.map((_, i) => i);
      mountChart('simMainChart', {
        type: 'bar',
        data: {
          labels,
          datasets: [
            { label: 'Sospechoso', data: data.pmf.suspicious, backgroundColor: pal.high, borderRadius: 4 },
            { label: 'Legítimo', data: data.pmf.legitimate, backgroundColor: pal.accent, borderRadius: 4 },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { grid: { display: false }, title: { display: true, text: 'Intentos fallidos' } },
            y: { beginAtZero: true, ticks: { callback: (v) => `${v}%` } },
          },
        },
      });
    } else {
      mountChart('simMainChart', {
        type: 'line',
        data: {
          labels: data.curve.map((c) => `k=${c.attempts}`),
          datasets: [
            {
              label: 'Posterior P(S | alarma)',
              data: data.curve.map((c) => c.posterior),
              borderColor: pal.accent,
              borderWidth: 2.2,
              tension: 0.25,
            },
            {
              label: 'Puntaje F1 teórico',
              data: data.curve.map((c) => c.f1),
              borderColor: pal.med,
              borderDash: [4, 4],
              borderWidth: 1.8,
              tension: 0.25,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: { grid: { display: false } },
            y: { min: 0, max: 100, ticks: { callback: (v) => `${v}%` } },
          },
        },
      });
    }
  }

  // -------------------------------------------------------------------------
  // MÓDULO 5: ALERTAS Y REGLAS ACTIVADAS
  // -------------------------------------------------------------------------
  function renderAlertsModule() {
    const allAlerts = state.events.filter((e) => e.requires_review);
    const highCount = allAlerts.filter((e) => e.risk_level === 'Alto').length;
    const medCount = allAlerts.filter((e) => e.risk_level === 'Moderado').length;
    const pendingCount = allAlerts.filter((e) => e.review_status === 'Pendiente' || e.review_status === 'En revisión').length;
    const resolvedCount = allAlerts.length - pendingCount;

    $('alertTotalCount').textContent = fmtInt(allAlerts.length);
    $('alertHighCount').textContent = fmtInt(highCount);
    $('alertMedCount').textContent = fmtInt(medCount);
    $('alertPendingCount').textContent = fmtInt(pendingCount);
    $('alertResolvedMeta').textContent = `${fmtInt(resolvedCount)} contenidas o descartadas`;

    if ($('tabCountAll')) $('tabCountAll').textContent = fmtInt(allAlerts.length);
    if ($('tabCountHigh')) $('tabCountHigh').textContent = fmtInt(highCount);
    if ($('tabCountMed')) $('tabCountMed').textContent = fmtInt(medCount);
    if ($('tabCountPend')) $('tabCountPend').textContent = fmtInt(pendingCount);

    $$('#alertsFilterTabs .pill-tab').forEach((x) => x.classList.toggle('is-active', x.dataset.afilter === state.alertFilter));

    const filtered = allAlerts.filter((a) => {
      if (state.alertFilter === 'Alto') return a.risk_level === 'Alto';
      if (state.alertFilter === 'Moderado') return a.risk_level === 'Moderado';
      if (state.alertFilter === 'Pendiente') return a.review_status === 'Pendiente' || a.review_status === 'En revisión';
      return true;
    });

    if (filtered.length && (!state.selectedAlertId || !filtered.some((a) => a.id === state.selectedAlertId))) {
      state.selectedAlertId = filtered[0].id;
    }

    const listEl = $('alertsMasterList');
    if (!filtered.length) {
      listEl.innerHTML = '<p class="muted-copy">No hay alertas para el filtro seleccionado.</p>';
      $('alertForensicContent').innerHTML = '<p class="muted-copy">Sin alerta seleccionada.</p>';
    } else {
      listEl.innerHTML = filtered
        .map(
          (a) => `<button type="button" class="alert-card-row ${a.id === state.selectedAlertId ? 'is-selected' : ''}" data-select-alert="${a.id}">
            <div class="alert-row-left">
              <span class="item-code-badge ${riskSlug(a.risk_level)}">${eventCodeTag(a.event_type)}</span>
              <div class="alert-row-meta">
                <div><strong>${esc(a.username)}</strong> · <code>${esc(a.lab_ip)}</code></div>
                <div style="font-size:12.5px;color:var(--text-secondary);margin:2px 0">${esc(a.rule_code)} — ${esc(a.rule_name)}</div>
                <small style="color:var(--text-tertiary)">${esc(a.folio)} · ${esc(a.created_at)}</small>
              </div>
            </div>
            <div class="alert-row-right">
              <span class="soft-badge blue">${esc(a.review_status)}</span>
              ${renderScoreRing(a.posterior, a.risk_level)}
              <svg class="icon row-chevron"><use href="#i-chevron-right"/></svg>
            </div>
          </button>`
        )
        .join('');
      renderAlertForensic(filtered.find((a) => a.id === state.selectedAlertId) || filtered[0]);
    }

    const hits = state.eventStats?.rule_hits || {};
    $('rulesCatalogGrid').innerHTML = state.rulesCatalog
      .map(
        (r) => `<div class="rule-spec-card">
          <div class="rule-spec-top">
            <span class="folio-pill">${esc(r.code)}</span>
            <span class="mono-tag">${fmtInt(hits[r.code] || 0)} activaciones</span>
          </div>
          <h4>${esc(r.name)}</h4>
          <code>${esc(r.condition)}</code>
          <p>${esc(r.description)}</p>
        </div>`
      )
      .join('');
  }

  function renderAlertForensic(a) {
    if (!a) return;
    $('alertForensicFolio').textContent = `${a.folio} · ${a.created_at}`;
    $('alertForensicTitle').textContent = `${a.username} desde ${a.lab_ip}`;
    const badge = $('alertForensicRisk');
    badge.className = `status-pill ${riskSlug(a.risk_level)}`;
    badge.textContent = `Severidad ${a.risk_level}`;

    const statuses = ['Pendiente', 'En revisión', 'Contenida', 'Descartada'];
    $('alertForensicContent').innerHTML = `
      <button type="button" class="btn btn-demo-pill" style="width:100%" data-demo-ev="${a.id}">
        <svg class="icon"><use href="#i-tree"/></svg>
        <span>Ver árbol de probabilidad y proceso paso a paso</span>
      </button>

      <div class="rule-evidence-callout">
        <strong>Regla activada: ${esc(a.rule_code)} · ${esc(a.rule_name)}</strong>
        <p>${esc(a.rule_detail)}</p>
      </div>

      <dl class="kv-grid kv-compact">
        <div><dt>Tipo / Resultado</dt><dd>${esc(a.event_type)} · ${esc(a.outcome)}</dd></div>
        <div><dt>Dispositivo</dt><dd>${esc(a.device)}</dd></div>
        <div><dt>Subred evaluada</dt><dd>${esc(a.subnet)}</dd></div>
        <div><dt>Fallos / Horario</dt><dd>${a.failed_attempts} fallos · ${a.off_hours ? 'Nocturno' : 'Regular'}</dd></div>
        <div><dt>Prior P(S) → LR</dt><dd>${fmt1(a.prior)}% → ${a.likelihood_ratio ? `${fmt(a.likelihood_ratio)}×` : '—'}</dd></div>
        <div><dt>Posterior P(S | E)</dt><dd style="color:${riskHex(a.risk_level)}">${pct(a.posterior)}</dd></div>
      </dl>

      <div>
        <span class="subpanel-title">Actualizar dictamen de revisión</span>
        <div class="preset-chips">
          ${statuses
            .map(
              (st) => `<button type="button" class="chip ${a.review_status === st ? 'is-active' : ''}" data-set-review="${st}" data-ev-id="${a.id}">${st}</button>`
            )
            .join('')}
        </div>
      </div>
    `;
  }

  async function updateAlertReviewStatus(eventId, status) {
    try {
      const data = await api(`/api/events/${eventId}/review`, {
        method: 'PATCH',
        body: {
          review_status: status,
          threshold_medium: state.prefs.thresholdMedium,
          threshold_high: state.prefs.thresholdHigh,
        },
      });
      state.events = data.events;
      state.eventStats = data.event_stats;
      renderGlobalIndicators();
      renderAlertsModule();
      toast(`Estado actualizado a "${status}".`);
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  // -------------------------------------------------------------------------
  // MÓDULO 6: REPORTES
  // -------------------------------------------------------------------------
  function renderReportsModule() {
    const es = state.eventStats;
    const as = state.stats;
    if (!es) return;

    $('repTimestamp').textContent = new Date().toLocaleString('es-PE', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
    $('repBackend').textContent = state.health ? state.health.backend_label : 'SQLite local';
    $('repThresholds').textContent = `Moderado ≥ ${state.prefs.thresholdMedium}% · Alto ≥ ${state.prefs.thresholdHigh}%`;

    $('repKpiRow').innerHTML = `
      <div class="stat-tile"><small>Eventos evaluados</small><strong>${fmtInt(es.count)}</strong><span>Fallos/bloqueos: ${fmt1(es.failure_rate)}%</span></div>
      <div class="stat-tile"><small>Posterior medio</small><strong>${pct(es.average)}</strong><span>Mediana: ${pct(es.median)}</span></div>
      <div class="stat-tile"><small>Alertas generadas</small><strong>${fmtInt(es.total_alerts)}</strong><span>Pendientes: ${fmtInt(es.pending_alerts)}</span></div>
      <div class="stat-tile"><small>IC Wilson 95% (Alto)</small><strong>${fmt1(es.high_risk_ci.low)}–${fmt1(es.high_risk_ci.high)}%</strong><span>Casos Bayes: ${fmtInt(as ? as.count : 0)}</span></div>
    `;

    const refCase = state.history[0];
    $('repFormulaBlock').innerHTML = `
      <div><strong>Ecuación fundamental:</strong> P(S | E) = [ P(E | S) · P(S) ] / [ P(E | S)·P(S) + P(E | ¬S)·(1 − P(S)) ]</div>
      ${
        refCase
          ? `<div style="margin-top:6px"><strong>Último caso documentado (${esc(refCase.folio)} — ${esc(refCase.case_name)}):</strong> P(S)=${fmt1(refCase.prior)}%, P(E|S)=${fmt1(refCase.likelihood_suspicious)}%, P(E|¬S)=${fmt1(refCase.likelihood_legitimate)}% ⇒ P(E)=${fmt(refCase.total_evidence)}% ⇒ <strong>P(S|E) = ${pct(refCase.result)} (${esc(refCase.risk_level)})</strong></div>`
          : ''
      }
    `;

    const alerts = state.events.filter((e) => e.requires_review).slice(0, 15);
    $('repAlertsBody').innerHTML = alerts.length
      ? alerts
          .map(
            (a) => `<tr>
              <td><code>${esc(a.folio)}</code></td>
              <td>${esc(a.created_at)}</td>
              <td><strong>${esc(a.username)}</strong><br><small>${esc(a.lab_ip)} · ${esc(a.device)}</small></td>
              <td><code>${esc(a.rule_code)}</code> · ${esc(a.rule_name)}<br><small>${esc(a.rule_detail)}</small></td>
              <td class="num"><strong>${pct(a.posterior)}</strong> (${esc(a.risk_level)})</td>
              <td>${esc(a.review_status)}</td>
            </tr>`
          )
          .join('')
      : '<tr><td colspan="6">Sin alertas registradas.</td></tr>';

    $('repEventsBody').innerHTML = state.events.length
      ? state.events
          .slice(0, 18)
          .map(
            (e) => `<tr>
              <td><code>${esc(e.folio)}</code></td>
              <td>${esc(e.created_at)}</td>
              <td>${esc(e.event_type)}</td>
              <td>${esc(e.username)}</td>
              <td><code>${esc(e.lab_ip)}</code></td>
              <td>${esc(e.device)}</td>
              <td>${esc(e.outcome)}</td>
              <td class="num">${pct(e.posterior)}</td>
            </tr>`
          )
          .join('')
      : '<tr><td colspan="8">Sin eventos registrados.</td></tr>';
  }

  // =========================================================================
  // MOTOR DE VENTANAS DEMOSTRATIVAS (PROCESO PASO A PASO + AULA DE FÓRMULAS)
  // =========================================================================
  function openProcessDemo({ badge, title, subtitle, steps }) {
    state.demoSteps = steps;
    state.demoStepIdx = 0;
    state.demoShowAll = false;
    $('demoModalBadge').textContent = badge || 'Demostración paso a paso';
    $('demoModalTitle').textContent = title;
    $('demoModalSubtitle').textContent = subtitle || '';
    $('processDemoModal').hidden = false;
    renderProcessDemoModal();
  }

  function renderProcessDemoModal() {
    const steps = state.demoSteps;
    const idx = state.demoStepIdx;
    const showAll = state.demoShowAll;

    $('demoStepPills').innerHTML = steps
      .map(
        (s, i) => `<button type="button" class="demo-step-pill ${!showAll && i === idx ? 'is-active' : ''}" data-demo-step="${i}">
          <span class="s-num">${i + 1}</span>
          <span>${esc(s.short)}</span>
        </button>`
      )
      .join('');

    $('demoShowAllBtn').textContent = showAll ? 'Modo paso a paso' : 'Ver desarrollo completo';

    const listToRender = showAll ? steps.map((s, i) => ({ s, i })) : [{ s: steps[idx], i: idx }];
    $('demoModalBody').innerHTML = listToRender
      .map(
        ({ s, i }) => `<article class="step-card">
          <div class="step-card-head">
            <span class="step-badge-num">Paso ${i + 1}</span>
            <h4>${esc(s.title)}</h4>
          </div>
          ${s.html}
        </article>`
      )
      .join('');

    $('demoProgressText').textContent = showAll ? `Desarrollo completo (${steps.length} etapas)` : `Paso ${idx + 1} de ${steps.length}`;
    $('demoPrevBtn').disabled = showAll || idx <= 0;
    $('demoNextBtn').disabled = showAll || idx >= steps.length - 1;
  }

  function openEventProcessDemo(ev) {
    if (!ev) return;
    const pS = ev.prior / 100;
    const pNotS = 1 - pS;
    const pES = ev.likelihood_suspicious / 100;
    const pEL = ev.likelihood_legitimate / 100;
    const num = pES * pS;
    const fpTerm = pEL * pNotS;
    const pE = num + fpTerm;
    const post = pE > 0 ? (num / pE) * 100 : ev.posterior;
    const lr = ev.likelihood_ratio ?? (pEL > 0 ? pES / pEL : null);
    const db = lr && lr > 0 ? 10 * Math.log10(lr) : null;
    const signals = ev.signals && ev.signals.length ? ev.signals : [{ label: ev.rule_name || 'Señal evaluada', p_es: ev.likelihood_suspicious, p_el: ev.likelihood_legitimate, lr: lr || 1 }];
    const waffle = buildWaffleHtml(ev.prior, ev.likelihood_suspicious, ev.likelihood_legitimate);
    const treeSvg = buildProbabilityTreeSvg(ev.prior, ev.likelihood_suspicious, ev.likelihood_legitimate);
    const { thresholdMedium: med, thresholdHigh: high } = state.prefs;
    const calloutTone = ev.risk_level === 'Alto' ? 'danger' : ev.risk_level === 'Moderado' ? 'warn' : '';

    const steps = [
      {
        short: 'Tasa base P(S)',
        title: 'Asignación de probabilidad inicial P(S) y complemento P(¬S)',
        html: `
          <p class="step-explain">El cálculo parte de la tasa base histórica asociada al tipo de evento <strong>${esc(ev.event_type)}</strong> antes de considerar las señales particulares de la sesión:</p>
          <div class="eq-showcase">
            <span class="var-chip blue">P(S) = ${pct(ev.prior)} (${fmt4(pS)})</span>
            <span>⇒</span>
            <span class="var-chip green">P(¬S) = 1 − P(S) = ${pct(100 - ev.prior)} (${fmt4(pNotS)})</span>
          </div>
          <p class="step-explain mb-0">Sin evidencia adicional, ${fmt1(ev.prior)} de cada 100 eventos de esta categoría suelen presentar riesgo real.</p>
        `,
      },
      {
        short: 'Señales y LR',
        title: 'Evaluación de reglas observadas y Razón de Verosimilitud (LR)',
        html: `
          <p class="step-explain">Contexto inspeccionado: usuario <strong>${esc(ev.username)}</strong>, origen <code>${esc(ev.lab_ip)}</code> (<em>${esc(ev.subnet)}</em>), estación <em>${esc(ev.device)}</em>, ${ev.failed_attempts} fallos previos y resultado <strong>${esc(ev.outcome)}</strong>.</p>
          <div class="compare-bars-list">
            ${signals
              .map(
                (s) => `<div class="compare-signal-card">
                  <div class="compare-signal-top">
                    <strong>${esc(s.label)}</strong>
                    <span class="var-chip teal">LR = ${fmt(s.p_es)} / ${fmt(s.p_el)} = ${fmt(s.lr)}×</span>
                  </div>
                  <div class="dual-bar-row">
                    <span>P(señal | S)</span>
                    <div class="bar-track"><div class="bar-fill high" style="width:${Math.min(100, s.p_es)}%"></div></div>
                    <strong>${fmt1(s.p_es)}%</strong>
                  </div>
                  <div class="dual-bar-row">
                    <span>P(señal | ¬S)</span>
                    <div class="bar-track"><div class="bar-fill low" style="width:${Math.min(100, s.p_el)}%"></div></div>
                    <strong>${fmt1(s.p_el)}%</strong>
                  </div>
                </div>`
              )
              .join('')}
          </div>
          <div class="eq-showcase mt-sm">
            <span class="var-chip coral">P(E|S) = ${pct(ev.likelihood_suspicious)}</span>
            <span class="var-chip amber">P(E|¬S) = ${pct(ev.likelihood_legitimate)}</span>
            <span class="var-chip teal">LR combinado = ${lr !== null ? `${fmt(lr)}×` : '∞'}${db !== null ? ` (${db >= 0 ? '+' : ''}${fmt1(db)} dB)` : ''}</span>
          </div>
        `,
      },
      {
        short: 'Árbol y P(E)',
        title: 'Diagrama de árbol y Ley de Probabilidad Total P(E)',
        html: `
          <p class="step-explain">El árbol muestra las 4 combinaciones posibles. Las dos ramas sombreadas donde ocurre la evidencia <strong>E</strong> forman el denominador <strong>P(E)</strong>:</p>
          <div class="prob-tree-box">${treeSvg}</div>
          <div class="eq-showcase eq-highlight mt-sm">
            <span>P(E) = (${fmt4(pES)} × ${fmt4(pS)}) + (${fmt4(pEL)} × ${fmt4(pNotS)}) = ${fmt4(num)} + ${fmt4(fpTerm)} = <strong>${fmt4(pE)} (${pct(pE * 100)})</strong></span>
          </div>
        `,
      },
      {
        short: 'Teorema Bayes',
        title: 'Sustitución en el Teorema de Bayes y matriz de 100 accesos',
        html: `
          <p class="step-explain">Dividimos la rama superior <strong>P(S ∩ E)</strong> entre la evidencia total <strong>P(E)</strong>:</p>
          <div class="eq-showcase eq-highlight">
            <span>P(S | E) =</span>
            <span class="frac"><span>P(E | S) · P(S)</span><span>P(E)</span></span>
            <span>=</span>
            <span class="frac"><span>${fmt4(num)}</span><span>${fmt4(pE)}</span></span>
            <span>=</span>
            <span class="var-chip ${ev.risk_level === 'Alto' ? 'coral' : ev.risk_level === 'Moderado' ? 'amber' : 'green'}" style="font-size:15px">${pct(post)}</span>
          </div>
          <div class="waffle-card">
            <div class="waffle-head">
              <strong>Proporción equivalente sobre 100 accesos</strong>
              <div class="waffle-legend">
                <span><i class="w-dot tp"></i>VP: ${waffle.tp}</span>
                <span><i class="w-dot fp"></i>FP: ${waffle.fp}</span>
                <span><i class="w-dot fn"></i>FN: ${waffle.fn}</span>
                <span><i class="w-dot tn"></i>VN: ${waffle.tn}</span>
              </div>
            </div>
            <div class="waffle-grid">${waffle.html}</div>
          </div>
        `,
      },
      {
        short: 'Umbral y regla',
        title: 'Contraste frente a umbrales de política y dictamen',
        html: `
          <p class="step-explain">Ubicación de <strong>P(S | E) = ${pct(post)}</strong> sobre la escala de decisión configurada (Moderado ≥ ${med}%, Alto ≥ ${high}%):</p>
          <div class="threshold-visual-scale">
            <div class="tvs-zone low" style="width:${med}%"></div>
            <div class="tvs-zone med" style="width:${high - med}%"></div>
            <div class="tvs-zone high" style="width:${100 - high}%"></div>
            <div class="tvs-marker" style="left:calc(${Math.min(99, Math.max(1, post))}% - 2px)"></div>
          </div>
          <div class="meter-Scale"><span>0% (Bajo)</span><span>${med}% (Moderado)</span><span>${high}% (Alto)</span><span>100%</span></div>
          <div class="demo-callout ${calloutTone} mt-sm">
            <strong>Clasificación final: Riesgo ${esc(ev.risk_level)} · Regla ${esc(ev.rule_code)}</strong><br>
            ${esc(ev.rule_detail)}
          </div>
        `,
      },
    ];

    openProcessDemo({
      badge: `Desarrollo matemático · ${ev.folio || 'Evaluación en vivo'}`,
      title: `${ev.event_type} (${ev.username})`,
      subtitle: `IP ${ev.lab_ip} · ${ev.device} · Posterior P(S|E) = ${pct(post)}`,
      steps,
    });
  }

  function openBayesProcessDemo(caseObj) {
    const pS = caseObj.prior / 100;
    const pNotS = 1 - pS;
    const pES = caseObj.suspicious / 100;
    const pEL = caseObj.legitimate / 100;
    const num = pES * pS;
    const fpTerm = pEL * pNotS;
    const pE = num + fpTerm;
    const post = pE > 0 ? (num / pE) * 100 : 0;
    const lr = pEL > 0 ? pES / pEL : null;
    const oddsPrior = pNotS > 0 ? pS / pNotS : 0;
    const oddsPost = lr !== null ? oddsPrior * lr : null;
    const treeSvg = buildProbabilityTreeSvg(caseObj.prior, caseObj.suspicious, caseObj.legitimate);
    const waffle = buildWaffleHtml(caseObj.prior, caseObj.suspicious, caseObj.legitimate);

    openProcessDemo({
      badge: 'Demostración · Teorema de Bayes',
      title: caseObj.name || 'Caso de análisis bayesiano',
      subtitle: caseObj.evidence || '',
      steps: [
        {
          short: 'Parámetros',
          title: 'Conversión de porcentajes a probabilidades en [0, 1]',
          html: `
            <div class="eq-showcase">
              <span class="var-chip blue">P(S) = ${fmt4(pS)}</span>
              <span class="var-chip green">P(¬S) = ${fmt4(pNotS)}</span>
              <span class="var-chip coral">P(E|S) = ${fmt4(pES)}</span>
              <span class="var-chip amber">P(E|¬S) = ${fmt4(pEL)}</span>
            </div>
          `,
        },
        {
          short: 'Árbol y P(E)',
          title: 'Árbol de probabilidad conjunta y cálculo de P(E)',
          html: `
            <div class="prob-tree-box">${treeSvg}</div>
            <div class="eq-showcase eq-highlight mt-sm">
              <span>P(E) = (${fmt4(pES)} × ${fmt4(pS)}) + (${fmt4(pEL)} × ${fmt4(pNotS)}) = ${fmt4(num)} + ${fmt4(fpTerm)} = <strong>${fmt4(pE)} (${pct(pE * 100)})</strong></span>
            </div>
          `,
        },
        {
          short: 'Bayes y Momios',
          title: 'Sustitución en fracción de Bayes y forma equivalente de Odds',
          html: `
            <div class="eq-showcase eq-highlight">
              <span>P(S|E) =</span>
              <span class="frac"><span>${fmt4(num)}</span><span>${fmt4(pE)}</span></span>
              <span>= <strong>${pct(post)}</strong></span>
            </div>
            <p class="step-explain">Verificación mediante razón de momios (Odds<sub>post</sub> = Odds<sub>prior</sub> × LR):</p>
            <div class="eq-showcase">
              <span>Odds<sub>prior</sub> = ${fmt4(oddsPrior)}</span>
              <span>×</span>
              <span class="var-chip teal">LR = ${lr !== null ? `${fmt(lr)}×` : '∞'}</span>
              <span>⇒</span>
              <span>Odds<sub>post</sub> = ${oddsPost !== null ? fmt4(oddsPost) : '∞'}</span>
            </div>
          `,
        },
        {
          short: 'Frecuencias',
          title: 'Interpretación por frecuencias naturales (100 accesos)',
          html: `
            <div class="waffle-card">
              <div class="waffle-head">
                <strong>Matriz de 100 accesos equivalentes</strong>
                <div class="waffle-legend">
                  <span><i class="w-dot tp"></i>VP: ${waffle.tp}</span>
                  <span><i class="w-dot fp"></i>FP: ${waffle.fp}</span>
                  <span><i class="w-dot fn"></i>FN: ${waffle.fn}</span>
                  <span><i class="w-dot tn"></i>VN: ${waffle.tn}</span>
                </div>
              </div>
              <div class="waffle-grid">${waffle.html}</div>
            </div>
          `,
        },
      ],
    });
  }

  function openSequentialProcessDemo() {
    const data = state.lastSeqData;
    if (!data || !data.steps || !data.steps.length) {
      toast('Revisa la cadena secuencial primero.', 'err');
      return;
    }
    const steps = data.steps.map((s) => {
      const pBefore = s.prior_before / 100;
      const pES = s.p_es / 100;
      const pEL = s.p_el / 100;
      const num = pES * pBefore;
      const pE = s.p_e / 100;
      return {
        short: `Paso E${s.step}`,
        title: `Eslabón E${s.step}: ${s.name}`,
        html: `
          <p class="step-explain">El posterior previo ingresa como nuevo prior <strong>P<sub>${s.step - 1}</sub>(S) = ${pct(s.prior_before)}</strong>:</p>
          <div class="eq-showcase">
            <span class="var-chip blue">Prior = ${fmt4(pBefore)}</span>
            <span class="var-chip coral">P(E${s.step}|S) = ${fmt4(pES)}</span>
            <span class="var-chip amber">P(E${s.step}|¬S) = ${fmt4(pEL)}</span>
            <span class="var-chip teal">LR = ${s.is_infinite_lr ? '∞' : `${fmt(s.likelihood_ratio)}×`}</span>
          </div>
          <div class="eq-showcase eq-highlight">
            <span>P(S | E<sub>1..${s.step}</sub>) =</span>
            <span class="frac"><span>${fmt4(pES)} × ${fmt4(pBefore)}</span><span>${fmt4(pE)}</span></span>
            <span>=</span>
            <span class="frac"><span>${fmt4(num)}</span><span>${fmt4(pE)}</span></span>
            <span>= <strong>${pct(s.posterior)}</strong></span>
          </div>
        `,
      };
    });

    openProcessDemo({
      badge: 'Actualización bayesiana iterativa',
      title: `Cadena secuencial (${steps.length} evidencias)`,
      subtitle: `De prior inicial ${pct(data.prior)} a posterior final ${pct(data.final)} (${data.final_risk})`,
      steps,
    });
  }

  function openCompoundProcessDemo() {
    const pA = Number($('probA').value) / 100;
    const pB = Number($('probB').value) / 100;
    const pBA = Number($('probBA').value) / 100;
    const mode = state.compoundMode;
    const inter = mode === 'independent' ? pA * pB : mode === 'dependent' ? pA * pBA : 0;
    const union = Math.min(1, pA + pB - inter);
    const condAB = pB > 0 ? inter / pB : 0;
    const venn = buildVennSvg(pA, pB, inter, mode);

    openProcessDemo({
      badge: 'Álgebra de eventos y conjuntos',
      title: `Eventos compuestos (${mode === 'independent' ? 'Independientes' : mode === 'dependent' ? 'Dependientes' : 'Mutuamente excluyentes'})`,
      subtitle: `P(A) = ${pct(pA * 100)} · P(B) = ${pct(pB * 100)}`,
      steps: [
        {
          short: 'Diagrama Venn',
          title: 'Partición geométrica del espacio muestral Ω',
          html: `
            <p class="step-explain">Visualización directa de las regiones <strong>Solo A</strong>, <strong>Intersección (A ∩ B)</strong>, <strong>Solo B</strong> y su complemento exterior:</p>
            ${venn}
          `,
        },
        {
          short: 'Intersección y Unión',
          title: 'Reglas de multiplicación y adición',
          html: `
            <div class="eq-showcase eq-highlight">
              ${
                mode === 'independent'
                  ? `P(A ∩ B) = P(A)·P(B) = ${fmt(pA)} × ${fmt(pB)} = <strong>${fmt4(inter)} (${pct(inter * 100)})</strong>`
                  : mode === 'dependent'
                    ? `P(A ∩ B) = P(A)·P(B|A) = ${fmt(pA)} × ${fmt(pBA)} = <strong>${fmt4(inter)} (${pct(inter * 100)})</strong>`
                    : `Excluyentes: P(A ∩ B) = <strong>0 (0.00%)</strong>`
              }
            </div>
            <div class="eq-showcase">
              P(A ∪ B) = P(A) + P(B) − P(A ∩ B) = ${fmt(pA)} + ${fmt(pB)} − ${fmt4(inter)} = <strong>${fmt4(union)} (${pct(union * 100)})</strong>
            </div>
          `,
        },
        {
          short: 'Condicional',
          title: 'Probabilidad condicional P(A | B)',
          html: `
            <div class="eq-showcase eq-highlight">
              <span>P(A | B) =</span>
              <span class="frac"><span>P(A ∩ B)</span><span>P(B)</span></span>
              <span>=</span>
              <span class="frac"><span>${fmt4(inter)}</span><span>${fmt(pB)}</span></span>
              <span>= <strong>${pct(condAB * 100)}</strong></span>
            </div>
          `,
        },
      ],
    });
  }

  function openCombinatoricsProcessDemo() {
    const n = Math.max(0, Math.min(60, Math.trunc(Number($('combN').value) || 0)));
    const r = Math.max(0, Math.min(n, Math.trunc(Number($('combR').value) || 0)));
    const pnr = permBig(n, r);
    const cnr = combBig(n, r);
    const fn = factBig(n);
    const fnr = factBig(n - r);
    const fr = factBig(r);

    openProcessDemo({
      badge: 'Análisis combinatorio',
      title: `Desarrollo factorial para n = ${n}, r = ${r}`,
      subtitle: 'Contraste entre secuencias ordenadas y selección de subconjuntos',
      steps: [
        {
          short: 'Permutación nPr',
          title: 'Permutaciones P(n, r) — importa el orden',
          html: `
            <div class="eq-showcase eq-highlight">
              <span>P(${n}, ${r}) =</span>
              <span class="frac"><span>${n}!</span><span>(${n} − ${r})!</span></span>
              <span>=</span>
              <span class="frac"><span>${fmtBig(fn)}</span><span>${fmtBig(fnr)}</span></span>
              <span>= <strong>${fmtBig(pnr)}</strong></span>
            </div>
          `,
        },
        {
          short: 'Combinación nCr',
          title: 'Combinaciones C(n, r) — no importa el orden',
          html: `
            <div class="eq-showcase eq-highlight">
              <span>C(${n}, ${r}) =</span>
              <span class="frac"><span>${n}!</span><span>${r}! · (${n} − ${r})!</span></span>
              <span>=</span>
              <span class="frac"><span>${fmtBig(pnr)}</span><span>${fmtBig(fr)}</span></span>
              <span>= <strong>${fmtBig(cnr)}</strong></span>
            </div>
          `,
        },
      ],
    });
  }

  function openDistributionProcessDemo() {
    if (state.distKind === 'binomial') {
      const n = Number($('binomN').value);
      const p = Number($('binomP').value) / 100;
      const k = Math.min(n, Number($('binomK').value));
      const comb = combBig(n, k);
      const val = binomPmfJs(n, p, k) * 100;
      openProcessDemo({
        badge: 'Modelo discreto · Binomial',
        title: `Sustitución en B(n = ${n}, p = ${fmt(p)}) para k = ${k}`,
        subtitle: 'Probabilidad puntual en n ensayos de Bernoulli independientes',
        steps: [
          {
            short: 'Sustitución PMF',
            title: 'Función de masa de probabilidad Binomial',
            html: `
              <div class="eq-showcase">P(X = k) = C(n, k) · p<sup>k</sup> · (1 − p)<sup>n − k</sup></div>
              <div class="eq-showcase eq-highlight">
                P(X = ${k}) = ${fmtBig(comb)} · (${fmt(p)})<sup>${k}</sup> · (${fmt(1 - p)})<sup>${n - k}</sup> = <strong>${pct(val)}</strong>
              </div>
            `,
          },
          {
            short: 'Momentos μ y σ',
            title: 'Esperanza matemática y desviación estándar',
            html: `
              <div class="eq-showcase">
                <span class="var-chip blue">μ = n · p = ${n} × ${fmt(p)} = ${fmt(n * p)}</span>
                <span class="var-chip teal">σ = √(n·p·(1−p)) = ${fmt(Math.sqrt(n * p * (1 - p)))}</span>
              </div>
            `,
          },
        ],
      });
    } else {
      const lam = Number($('poissonLambda').value);
      const k = Number($('poissonK').value);
      const fk = factBig(k);
      const val = (Math.exp(-lam) * (lam ** k)) / Number(fk) * 100;
      openProcessDemo({
        badge: 'Modelo discreto · Poisson',
        title: `Sustitución en Poisson(λ = ${lam}) para k = ${k}`,
        subtitle: 'Conteo de eventos raros o alertas en un intervalo fijo',
        steps: [
          {
            short: 'Sustitución PMF',
            title: 'Función de masa de probabilidad de Poisson',
            html: `
              <div class="eq-showcase">
                <span>P(X = k) =</span>
                <span class="frac"><span>e<sup>−λ</sup> · λ<sup>k</sup></span><span>k!</span></span>
              </div>
              <div class="eq-showcase eq-highlight">
                <span>P(X = ${k}) =</span>
                <span class="frac"><span>e<sup>−${lam}</sup> · ${lam}<sup>${k}</sup></span><span>${fmtBig(fk)}</span></span>
                <span>= <strong>${pct(val)}</strong></span>
              </div>
            `,
          },
          {
            short: 'Equidispersión',
            title: 'Media y varianza iguales a λ',
            html: `
              <div class="eq-showcase">
                <span class="var-chip blue">μ = σ² = λ = ${fmt(lam)}</span>
                <span class="var-chip teal">σ = √λ = ${fmt(Math.sqrt(lam))}</span>
              </div>
            `,
          },
        ],
      });
    }
  }

  function openMonteCarloProcessDemo() {
    const d = state.simData;
    if (!d) {
      toast('Ejecuta la simulación Monte Carlo primero.', 'err');
      return;
    }
    const s = d.simulation;
    const t = d.theory;
    openProcessDemo({
      badge: 'Validación estocástica Monte Carlo',
      title: `Métricas sobre ${fmtInt(d.inputs.runs)} sesiones simuladas`,
      subtitle: `Umbral k ≥ ${d.inputs.alarm_threshold} fallos en n = ${d.inputs.attempts} intentos`,
      steps: [
        {
          short: 'VPP vs. Bayes',
          title: 'Convergencia del Valor Predictivo Positivo hacia P(S | alarma)',
          html: `
            <div class="eq-showcase eq-highlight">
              <span>VPP =</span>
              <span class="frac"><span>VP</span><span>VP + FP</span></span>
              <span>=</span>
              <span class="frac"><span>${fmtInt(s.tp)}</span><span>${fmtInt(s.tp)} + ${fmtInt(s.fp)}</span></span>
              <span>= <strong>${pct(s.precision)}</strong></span>
            </div>
            <div class="demo-callout">Valor analítico exacto por Teorema de Bayes: <strong>${pct(t.ppv)}</strong> (error muestral: ${fmt(Math.abs(s.precision - t.ppv))} pts).</div>
          `,
        },
        {
          short: 'TPR, TNR y F1',
          title: 'Sensibilidad, Especificidad y media armónica F1',
          html: `
            <div class="eq-showcase">
              <span>TPR =</span>
              <span class="frac"><span>${fmtInt(s.tp)}</span><span>${fmtInt(s.tp + s.fn)}</span></span>
              <span>= <strong>${pct(s.recall)}</strong></span>
              <span style="margin:0 8px">|</span>
              <span>TNR =</span>
              <span class="frac"><span>${fmtInt(s.tn)}</span><span>${fmtInt(s.tn + s.fp)}</span></span>
              <span>= <strong>${pct(s.specificity)}</strong></span>
            </div>
            <div class="eq-showcase eq-highlight">
              <span>F1 =</span>
              <span class="frac"><span>2 · VPP · TPR</span><span>VPP + TPR</span></span>
              <span>= <strong>${pct(s.f1)}</strong> (óptimo teórico en k* = ${t.optimal_f1_k})</span>
            </div>
          `,
        },
      ],
    });
  }

  // =========================================================================
  // AULA DE FÓRMULAS EN VIVO (#formulaLabModal)
  // =========================================================================
  function openFormulaLab(tab = 'bayes') {
    state.formulaLabTab = tab;
    $('formulaLabModal').hidden = false;
    renderFormulaLab();
  }

  function renderFormulaLab() {
    const tab = state.formulaLabTab;
    $$('#formulaLabTabs .pill-tab').forEach((b) => b.classList.toggle('is-active', b.dataset.flab === tab));
    const body = $('formulaLabBody');
    const es = state.eventStats;
    const latestEv = state.events[0];

    if (tab === 'bayes') {
      const prior = Number($('bayesPrior')?.value || 5);
      const susp = Number($('bayesSusp')?.value || 80);
      const legit = Number($('bayesLegit')?.value || 10);
      const pS = prior / 100;
      const pES = susp / 100;
      const pEL = legit / 100;
      const pE = pES * pS + pEL * (1 - pS);
      const post = pE > 0 ? ((pES * pS) / pE) * 100 : 0;

      body.innerHTML = `
        <article class="step-card">
          <div class="step-card-head"><span class="step-badge-num">Modelo 01</span><h4>Teorema de Bayes y Árbol de Probabilidades</h4></div>
          <p class="step-explain">Actualiza la probabilidad inicial <strong>P(S)</strong> tras observar una evidencia <strong>E</strong> ponderando la sensibilidad del indicador frente a su tasa de falsos positivos:</p>
          <div class="eq-showcase">
            <span>P(S | E) =</span>
            <span class="frac"><span>P(E | S) · P(S)</span><span>P(E | S) · P(S) + P(E | ¬S) · P(¬S)</span></span>
          </div>
          <div class="prob-tree-box mt-sm">${buildProbabilityTreeSvg(prior, susp, legit)}</div>
          <div class="eq-showcase eq-highlight mt-sm">
            <span>Sustitución activa: P(S | E) =</span>
            <span class="frac"><span>${fmt4(pES * pS)}</span><span>${fmt4(pE)}</span></span>
            <span>= <strong>${pct(post)}</strong></span>
          </div>
          ${
            latestEv
              ? `<div class="demo-callout mt-sm">Último registro en bitácora (<strong>${esc(latestEv.folio)}</strong> · ${esc(latestEv.username)}): P(S)=${fmt1(latestEv.prior)}% → <strong>P(S|E)=${pct(latestEv.posterior)}</strong>. <button class="link-btn teal-link" type="button" data-demo-ev="${latestEv.id}" style="margin-left:6px">Ver desarrollo paso a paso →</button></div>`
              : ''
          }
        </article>
      `;
    } else if (tab === 'rules') {
      body.innerHTML = `
        <article class="step-card">
          <div class="step-card-head"><span class="step-badge-num">Modelo 02</span><h4>Razón de Verosimilitud (LR) y Peso de Evidencia en Decibanes</h4></div>
          <p class="step-explain">Cada regla determinista (R-01 a R-06) aporta un factor multiplicativo sobre las probabilidades previas. En escala logarítmica de Turing (decibanes), las evidencias independientes se suman linealmente:</p>
          <div class="eq-showcase">
            <span>LR =</span>
            <span class="frac"><span>P(E | S)</span><span>P(E | ¬S)</span></span>
            <span style="margin:0 10px">|</span>
            <span>Peso (dB) = 10 · log<sub>10</sub>(LR)</span>
          </div>
          <div class="rules-catalog-grid" style="grid-template-columns:repeat(2,1fr);margin-top:12px">
            ${state.rulesCatalog
              .map(
                (r) => `<div class="rule-spec-card">
                  <div class="rule-spec-top"><span class="folio-pill">${esc(r.code)}</span><span class="soft-badge teal">LR ${esc(r.lr_reference)}</span></div>
                  <h4>${esc(r.name)}</h4>
                  <code>${esc(r.condition)}</code>
                </div>`
              )
              .join('')}
          </div>
        </article>
      `;
    } else if (tab === 'wilson') {
      const n = es ? es.count : 0;
      const x = es ? es.risk_counts.Alto : 0;
      const pHat = n > 0 ? x / n : 0;
      const ci = es ? es.high_risk_ci : { low: 0, high: 0 };
      body.innerHTML = `
        <article class="step-card">
          <div class="step-card-head"><span class="step-badge-num">Modelo 03</span><h4>Intervalo de Confianza de Wilson al 95% (z = 1.96)</h4></div>
          <p class="step-explain">Estima el rango inferencial de la proporción verdadera de incidentes de riesgo alto evitando intervalos negativos en muestras moderadas:</p>
          <div class="eq-showcase">
            <span>IC =</span>
            <span class="frac">
              <span>p̂ + z²/(2n) ± z · √[ p̂(1−p̂)/n + z²/(4n²) ]</span>
              <span>1 + z²/n</span>
            </span>
          </div>
          <div class="eq-showcase eq-highlight">
            <span class="var-chip blue">n = ${fmtInt(n)} eventos</span>
            <span class="var-chip coral">x = ${fmtInt(x)} alto riesgo</span>
            <span class="var-chip teal">p̂ = ${fmt4(pHat)} (${pct(pHat * 100)})</span>
            <span>⇒</span>
            <span class="var-chip green">IC 95%: [${fmt1(ci.low)}%, ${fmt1(ci.high)}%]</span>
          </div>
        </article>
      `;
    } else if (tab === 'descriptive') {
      const n = es ? es.count : 0;
      const avg = es ? es.average : 0;
      const med = es ? es.median : 0;
      const sd = es ? es.stdev : 0;
      const iqr = es ? es.iqr : 0;
      const slope = es ? es.trend_slope : 0;
      body.innerHTML = `
        <article class="step-card">
          <div class="step-card-head"><span class="step-badge-num">Modelo 04</span><h4>Estadística Descriptiva y Pendiente de Mínimos Cuadrados (OLS)</h4></div>
          <div class="eq-showcase">
            <span>s = √[</span>
            <span class="frac"><span>∑ (y<sub>i</sub> − ȳ)²</span><span>n − 1</span></span>
            <span>]</span>
            <span style="margin:0 10px">|</span>
            <span>m<sub>OLS</sub> =</span>
            <span class="frac"><span>∑ (i − ī)(y<sub>i</sub> − ȳ)</span><span>∑ (i − ī)²</span></span>
          </div>
          <div class="stat-tiles-grid">
            <div class="stat-tile"><small>Media ȳ (n=${fmtInt(n)})</small><strong>${pct(avg)}</strong><span>Promedio posterior</span></div>
            <div class="stat-tile"><small>Mediana / IQR</small><strong>${pct(med)} / ${pct(iqr)}</strong><span>Q3 − Q1 robusto</span></div>
            <div class="stat-tile"><small>Desviación s / Pendiente m</small><strong>${pct(sd)} / ${slope >= 0 ? '+' : ''}${fmt(slope)}</strong><span>${esc(es ? es.trend_label : 'Estable')}</span></div>
          </div>
        </article>
      `;
    } else {
      body.innerHTML = `
        <article class="step-card">
          <div class="step-card-head"><span class="step-badge-num">Modelo 05</span><h4>Distribuciones Discretas y Técnicas de Conteo</h4></div>
          <div class="eq-showcase">
            <span>Binomial: P(X=k) = C(n,k)·p<sup>k</sup>(1−p)<sup>n−k</sup></span>
            <span style="margin:0 8px">|</span>
            <span>Poisson: P(X=k) =</span>
            <span class="frac"><span>e<sup>−λ</sup>·λ<sup>k</sup></span><span>k!</span></span>
          </div>
          <div class="eq-showcase">
            <span>Permutación: P(n,r) =</span>
            <span class="frac"><span>n!</span><span>(n−r)!</span></span>
            <span style="margin:0 8px">|</span>
            <span>Combinación: C(n,r) =</span>
            <span class="frac"><span>n!</span><span>r!(n−r)!</span></span>
          </div>
          <div class="demo-callout">En <strong>Modelos estadísticos → Álgebra, Conteo y Distribuciones</strong> puedes abrir la sustitución exacta y el Diagrama de Venn con tus propios números usando los botones <strong>ƒ(x)</strong>.</div>
        </article>
      `;
    }
  }

  // -------------------------------------------------------------------------
  // Command Palette (Ctrl+K)
  // -------------------------------------------------------------------------
  function openCommandPalette() {
    $('cmdModal').hidden = false;
    const input = $('cmdInput');
    input.value = '';
    renderCommandResults('');
    input.focus();
  }

  function renderCommandResults(raw) {
    const q = raw.trim().toLowerCase();
    const list = [];

    const formulaShortcuts = [
      { kind: 'formula', target: 'bayes', label: 'Fórmula · Teorema de Bayes y Árbol de Probabilidad', meta: 'Aula demostrativa' },
      { kind: 'formula', target: 'rules', label: 'Fórmula · Factor LR y Peso en Decibanes', meta: 'Aula demostrativa' },
      { kind: 'formula', target: 'wilson', label: 'Fórmula · Intervalo de Confianza de Wilson 95%', meta: 'Aula demostrativa' },
      { kind: 'formula', target: 'descriptive', label: 'Fórmula · Dispersión y Regresión OLS', meta: 'Aula demostrativa' },
    ];
    formulaShortcuts.forEach((f) => {
      if (!q || `${f.label} ${f.meta} formula`.toLowerCase().includes(q)) list.push(f);
    });

    Object.entries(VIEW_META).forEach(([key, meta]) => {
      if (!q || `${meta.crumb} ${meta.title}`.toLowerCase().includes(q)) {
        list.push({ kind: 'view', target: key, label: meta.title, meta: meta.crumb });
      }
    });

    state.events.forEach((ev) => {
      if (q && `${ev.folio} ${ev.username} ${ev.lab_ip} ${ev.rule_code} ${ev.device}`.toLowerCase().includes(q)) {
        list.push({
          kind: 'event-demo',
          target: ev.id,
          label: `${ev.folio} · ${ev.username} (${ev.lab_ip}) — Ver proceso`,
          meta: `${pct(ev.posterior)} · ${ev.rule_code}`,
        });
      }
    });

    state.history.forEach((an) => {
      if (q && `${an.folio} ${an.case_name} ${an.evidence}`.toLowerCase().includes(q)) {
        list.push({
          kind: 'analysis',
          target: an.id,
          label: `${an.folio} · ${an.case_name}`,
          meta: `Bayes ${pct(an.result)}`,
        });
      }
    });

    const box = $('cmdResultsList');
    const slice = list.slice(0, 10);
    if (!slice.length) {
      box.innerHTML = '<div style="padding:16px;text-align:center;color:var(--text-tertiary)">Sin resultados para esa búsqueda.</div>';
      return;
    }
    box.innerHTML = slice
      .map(
        (it) => `<button type="button" class="cmd-item" data-cmd-kind="${it.kind}" data-cmd-target="${it.target}">
          <span>${esc(it.label)}</span>
          <small>${esc(it.meta)}</small>
        </button>`
      )
      .join('');
  }

  // -------------------------------------------------------------------------
  // Enlace de eventos DOM
  // -------------------------------------------------------------------------
  function bindAllEvents() {
    document.addEventListener('click', async (e) => {
      const navBtn = e.target.closest('[data-view], [data-view-link]');
      if (navBtn) {
        e.preventDefault();
        setView(navBtn.dataset.view || navBtn.dataset.viewLink);
        return;
      }

      const demoEvBtn = e.target.closest('[data-demo-ev]');
      if (demoEvBtn) {
        e.preventDefault();
        const ev = state.events.find((x) => x.id === Number(demoEvBtn.dataset.demoEv));
        if (ev) {
          $('formulaLabModal').hidden = true;
          openEventProcessDemo(ev);
        }
        return;
      }

      const demoAnBtn = e.target.closest('[data-demo-an]');
      if (demoAnBtn) {
        e.preventDefault();
        const row = state.history.find((x) => x.id === Number(demoAnBtn.dataset.demoAn));
        if (row) {
          openBayesProcessDemo({
            name: `${row.folio} · ${row.case_name}`,
            evidence: row.evidence,
            prior: row.prior,
            suspicious: row.likelihood_suspicious,
            legitimate: row.likelihood_legitimate,
          });
        }
        return;
      }

      const openFormulaBtn = e.target.closest('[data-open-formula]');
      if (openFormulaBtn) {
        e.preventDefault();
        openFormulaLab(openFormulaBtn.dataset.openFormula);
        return;
      }

      const seedBtn = e.target.closest('[data-action="seed"], [data-action="seed-force"]');
      if (seedBtn) {
        e.preventDefault();
        const force = seedBtn.dataset.action === 'seed-force';
        try {
          const data = await api('/api/seed', {
            method: 'POST',
            body: {
              force,
              threshold_medium: state.prefs.thresholdMedium,
              threshold_high: state.prefs.thresholdHigh,
            },
          });
          state.events = data.events;
          state.eventStats = data.event_stats;
          state.history = data.history;
          state.stats = data.stats;
          state.health = data.health;
          renderGlobalIndicators();
          setView(state.view);
          $('policyModal').hidden = true;
          toast(data.message || 'Datos sintéticos listos.');
        } catch (err) {
          toast(err.message, 'err');
        }
        return;
      }
    });

    $('sidebarCollapseBtn')?.addEventListener('click', () => {
      state.prefs.sidebarCollapsed = !state.prefs.sidebarCollapsed;
      savePrefs();
      applyTheme();
    });

    $('themeToggleBtn').addEventListener('click', () => {
      state.prefs.theme = state.prefs.theme === 'dark' ? 'light' : 'dark';
      savePrefs();
      applyTheme();
      setView(state.view);
    });

    $('openFormulaLabBtn')?.addEventListener('click', () => openFormulaLab('bayes'));
    $('sidebarFormulaLabBtn')?.addEventListener('click', () => openFormulaLab('bayes'));
    $('heroDemoLatestBtn')?.addEventListener('click', () => {
      const target = state.events.find((e) => e.requires_review) || state.events[0];
      if (target) openEventProcessDemo(target);
      else openFormulaLab('bayes');
    });

    $('closeDemoModalBtn').addEventListener('click', () => { $('processDemoModal').hidden = true; });
    $('demoStepPills').addEventListener('click', (e) => {
      const b = e.target.closest('[data-demo-step]');
      if (!b) return;
      state.demoShowAll = false;
      state.demoStepIdx = Number(b.dataset.demoStep);
      renderProcessDemoModal();
    });
    $('demoShowAllBtn').addEventListener('click', () => {
      state.demoShowAll = !state.demoShowAll;
      renderProcessDemoModal();
    });
    $('demoPrevBtn').addEventListener('click', () => {
      if (state.demoStepIdx > 0) {
        state.demoStepIdx -= 1;
        renderProcessDemoModal();
      }
    });
    $('demoNextBtn').addEventListener('click', () => {
      if (state.demoStepIdx < state.demoSteps.length - 1) {
        state.demoStepIdx += 1;
        renderProcessDemoModal();
      }
    });

    $('closeFormulaLabBtn').addEventListener('click', () => { $('formulaLabModal').hidden = true; });
    $('formulaLabDoneBtn').addEventListener('click', () => { $('formulaLabModal').hidden = true; });
    $('formulaLabTabs').addEventListener('click', (e) => {
      const b = e.target.closest('[data-flab]');
      if (!b) return;
      state.formulaLabTab = b.dataset.flab;
      renderFormulaLab();
    });

    $('dashSeriesSource').addEventListener('click', (e) => {
      const b = e.target.closest('[data-source]');
      if (!b) return;
      state.dashSource = b.dataset.source;
      $$('#dashSeriesSource button').forEach((x) => x.classList.toggle('is-active', x === b));
      renderDashTimeline();
    });

    $('dashRange').addEventListener('click', (e) => {
      const b = e.target.closest('[data-range]');
      if (!b) return;
      state.dashRange = Number(b.dataset.range);
      $$('#dashRange button').forEach((x) => x.classList.toggle('is-active', x === b));
      renderDashTimeline();
    });

    $('eventPresetChips').addEventListener('click', (e) => {
      const c = e.target.closest('[data-ev-preset]');
      if (c) fillEventPreset(c.dataset.evPreset);
    });
    $('eventRegisterForm').addEventListener('input', triggerEventPreview);
    $('eventRegisterForm').addEventListener('change', triggerEventPreview);
    $('eventRegisterForm').addEventListener('submit', submitEventForm);
    $('evResetBtn').addEventListener('click', () => {
      $('eventRegisterForm').reset();
      $('evSaveConfirmation').hidden = true;
      $$('#eventPresetChips .chip').forEach((c) => c.classList.remove('is-active'));
      triggerEventPreview();
    });
    $('evOpenLiveDemoBtn')?.addEventListener('click', () => {
      if (state.lastPreviewEvent) openEventProcessDemo(state.lastPreviewEvent);
    });
    $('evConfirmDemoBtn')?.addEventListener('click', () => {
      if (state.lastSavedEvent) openEventProcessDemo(state.lastSavedEvent);
    });

    ['eventsSearchInput', 'eventsTypeFilter', 'eventsOutcomeFilter', 'eventsRiskFilter'].forEach((id) => {
      $(id).addEventListener('input', renderEventsTable);
      $(id).addEventListener('change', renderEventsTable);
    });

    $('eventsTableBody').addEventListener('click', async (e) => {
      const insp = e.target.closest('[data-inspect-ev]');
      if (insp) {
        inspectEventRow(insp.dataset.inspectEv);
        return;
      }
      const del = e.target.closest('[data-del-ev]');
      if (del) {
        try {
          const data = await api(`/api/events/${del.dataset.delEv}?threshold_medium=${state.prefs.thresholdMedium}&threshold_high=${state.prefs.thresholdHigh}`, { method: 'DELETE' });
          state.events = data.events;
          state.eventStats = data.event_stats;
          if (state.health) state.health.counts.events = state.events.length;
          renderGlobalIndicators();
          renderEventsTable();
          toast('Evento eliminado.');
        } catch (err) {
          toast(err.message, 'err');
        }
      }
    });

    $('closeEvDrawerBtn').addEventListener('click', () => { $('eventDetailDrawer').hidden = true; });
    $('evDrawerDemoBtn')?.addEventListener('click', () => {
      const ev = state.events.find((x) => x.id === state.selectedEventId);
      if (ev) openEventProcessDemo(ev);
    });
    $('evDrawerToBayesBtn').addEventListener('click', () => {
      const ev = state.events.find((x) => x.id === state.selectedEventId);
      if (!ev) return;
      $('bayesCaseName').value = `${ev.folio} · ${ev.event_type} (${ev.username})`;
      $('bayesEvidence').value = ev.rule_detail;
      setBayesInputs(ev.prior, ev.likelihood_suspicious, ev.likelihood_legitimate);
      state.statTab = 'bayes';
      setView('statistics');
      setStatTab('bayes');
      toast('Parámetros del evento cargados en el motor de Bayes.');
    });

    $('clearEventsBtn').addEventListener('click', async () => {
      if (!state.events.length || !window.confirm('¿Vaciar todos los eventos almacenados?')) return;
      const data = await api('/api/events', { method: 'DELETE' });
      state.events = data.events;
      state.eventStats = data.event_stats;
      if (state.health) state.health.counts.events = 0;
      $('eventDetailDrawer').hidden = true;
      renderGlobalIndicators();
      renderEventsTable();
      toast('Bitácora de eventos vaciada.');
    });

    $('statsSubnav').addEventListener('click', (e) => {
      const b = e.target.closest('[data-stat-tab]');
      if (b) setStatTab(b.dataset.statTab);
    });

    const syncPairs = [
      ['bayesPrior', 'bayesPriorRange'],
      ['bayesSusp', 'bayesSuspRange'],
      ['bayesLegit', 'bayesLegitRange'],
    ];
    syncPairs.forEach(([numId, rngId]) => {
      $(numId).addEventListener('input', () => {
        $(rngId).value = $(numId).value;
        updateBayesLive();
      });
      $(rngId).addEventListener('input', () => {
        $(numId).value = $(rngId).value;
        updateBayesLive();
      });
    });

    $('bayesCaseChips').addEventListener('click', (e) => {
      const b = e.target.closest('[data-bcase]');
      if (b) loadBayesCase(Number(b.dataset.bcase));
    });

    $('bayesOpenDemoBtn')?.addEventListener('click', () => {
      openBayesProcessDemo({
        name: $('bayesCaseName').value.trim() || 'Caso bayesiano actual',
        evidence: $('bayesEvidence').value.trim(),
        prior: Number($('bayesPrior').value),
        suspicious: Number($('bayesSusp').value),
        legitimate: Number($('bayesLegit').value),
      });
    });

    $('loadEmpiricalBtn').addEventListener('click', () => {
      const emp = state.eventStats?.empirical;
      if (!emp || !emp.sample_size) {
        toast('Registra o carga eventos primero para estimar tasas empíricas.', 'err');
        return;
      }
      $$('#bayesCaseChips .chip').forEach((c) => c.classList.remove('is-active'));
      $('bayesCaseName').value = `Estimación empírica (${emp.sample_size} eventos lab)`;
      $('bayesEvidence').value = emp.description;
      setBayesInputs(emp.prior, emp.likelihood_suspicious, emp.likelihood_legitimate);
      toast('Parámetros estimados desde la bitácora de eventos.');
    });

    $('bayesForm').addEventListener('submit', saveBayesAnalysis);
    $('bayesResetBtn').addEventListener('click', () => loadBayesCase(state.bayesCaseIdx || 0));

    $('analysesTableBody').addEventListener('click', async (e) => {
      const loadBtn = e.target.closest('[data-load-an]');
      if (loadBtn) {
        const row = state.history.find((x) => x.id === Number(loadBtn.dataset.loadAn));
        if (row) {
          $('bayesCaseName').value = row.case_name;
          $('bayesEvidence').value = row.evidence;
          setBayesInputs(row.prior, row.likelihood_suspicious, row.likelihood_legitimate);
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }
        return;
      }
      const delBtn = e.target.closest('[data-del-an]');
      if (delBtn) {
        const data = await api(`/api/history/${delBtn.dataset.delAn}?threshold_medium=${state.prefs.thresholdMedium}&threshold_high=${state.prefs.thresholdHigh}`, { method: 'DELETE' });
        state.history = data.history;
        state.stats = data.stats;
        if (state.health) state.health.counts.analyses = state.history.length;
        renderGlobalIndicators();
        renderAnalysesTable();
        toast('Caso eliminado.');
      }
    });

    $('clearAnalysesBtn').addEventListener('click', async () => {
      if (!state.history.length || !window.confirm('¿Borrar todos los casos de análisis bayesiano?')) return;
      const data = await api('/api/history', { method: 'DELETE' });
      state.history = data.history;
      state.stats = data.stats;
      if (state.health) state.health.counts.analyses = 0;
      renderGlobalIndicators();
      renderAnalysesTable();
      toast('Casos borrados.');
    });

    $('compoundMode').addEventListener('click', (e) => {
      const b = e.target.closest('[data-cmode]');
      if (!b) return;
      state.compoundMode = b.dataset.cmode;
      $$('#compoundMode button').forEach((x) => x.classList.toggle('is-active', x === b));
      updateCompoundEvents();
    });
    ['probA', 'probB', 'probBA'].forEach((id) => $(id).addEventListener('input', updateCompoundEvents));
    ['combN', 'combR', 'combStages'].forEach((id) => $(id).addEventListener('input', updateCombinatoricsLive));
    $('demoCompoundBtn')?.addEventListener('click', openCompoundProcessDemo);
    $('demoCombBtn')?.addEventListener('click', openCombinatoricsProcessDemo);
    $('demoDistBtn')?.addEventListener('click', openDistributionProcessDemo);

    $('distKindTabs').addEventListener('click', (e) => {
      const b = e.target.closest('[data-dist]');
      if (!b) return;
      state.distKind = b.dataset.dist;
      $$('#distKindTabs button').forEach((x) => x.classList.toggle('is-active', x === b));
      updateDistributionLive();
    });
    ['binomN', 'binomP', 'binomK', 'poissonLambda', 'poissonK'].forEach((id) => {
      $(id).addEventListener('input', updateDistributionLive);
    });

    $('seqPresets').addEventListener('click', (e) => {
      const b = e.target.closest('[data-seq-preset]');
      if (!b) return;
      const preset = SEQ_PRESETS[b.dataset.seqPreset];
      if (!preset) return;
      $('seqPriorInput').value = preset.prior;
      state.seqItems = preset.items.map((x) => ({ ...x }));
      renderSeqInputs();
      runSequentialCalc(false);
    });

    $('addSeqStepBtn').addEventListener('click', () => {
      syncSeqFromDom();
      if (state.seqItems.length >= 8) {
        toast('Máximo 8 evidencias en cadena.', 'err');
        return;
      }
      state.seqItems.push({ name: `Señal adicional ${state.seqItems.length + 1}`, suspicious: 65, legitimate: 15 });
      renderSeqInputs();
      runSequentialCalc(false);
    });

    $('seqItemsContainer').addEventListener('input', () => {
      window.clearTimeout(state.seqTimer);
      state.seqTimer = window.setTimeout(() => runSequentialCalc(false), 140);
    });
    $('seqPriorInput').addEventListener('input', () => {
      window.clearTimeout(state.seqTimer);
      state.seqTimer = window.setTimeout(() => runSequentialCalc(false), 140);
    });
    $('seqItemsContainer').addEventListener('click', (e) => {
      const rm = e.target.closest('[data-rm-seq]');
      if (!rm) return;
      syncSeqFromDom();
      if (state.seqItems.length <= 1) return;
      state.seqItems.splice(Number(rm.dataset.rmSeq), 1);
      renderSeqInputs();
      runSequentialCalc(false);
    });
    $('saveSeqChainBtn').addEventListener('click', () => runSequentialCalc(true));
    $('demoSeqBtn')?.addEventListener('click', openSequentialProcessDemo);

    $('runSimBtn').addEventListener('click', runMonteCarlo);
    $('demoMcBtn')?.addEventListener('click', openMonteCarloProcessDemo);
    $('simChartToggle').addEventListener('click', (e) => {
      const b = e.target.closest('[data-simchart]');
      if (!b) return;
      state.simChartMode = b.dataset.simchart;
      $$('#simChartToggle button').forEach((x) => x.classList.toggle('is-active', x === b));
      renderSimChart();
    });

    $('alertsFilterTabs').addEventListener('click', (e) => {
      const b = e.target.closest('[data-afilter]');
      if (!b) return;
      state.alertFilter = b.dataset.afilter;
      renderAlertsModule();
    });
    $('alertsFilterPendingShortcut')?.addEventListener('click', () => {
      state.alertFilter = 'Pendiente';
      renderAlertsModule();
    });
    $('alertsMasterList').addEventListener('click', (e) => {
      const row = e.target.closest('[data-select-alert]');
      if (!row) return;
      state.selectedAlertId = Number(row.dataset.selectAlert);
      renderAlertsModule();
    });
    $('alertForensicContent').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-set-review]');
      if (!btn) return;
      updateAlertReviewStatus(Number(btn.dataset.evId), btn.dataset.setReview);
    });

    $('printReportBtn').addEventListener('click', () => window.print());

    const openPolicy = () => { $('policyModal').hidden = false; };
    $('openPolicyBtn').addEventListener('click', openPolicy);
    $('headerSettingsBtn')?.addEventListener('click', openPolicy);
    $('closePolicyBtn').addEventListener('click', () => { $('policyModal').hidden = true; });
    $('polMedRange').addEventListener('input', () => {
      let m = Number($('polMedRange').value);
      let h = Number($('polHighRange').value);
      if (m >= h) {
        h = Math.min(95, m + 5);
        $('polHighRange').value = String(h);
      }
      $('polMedVal').textContent = `${m}%`;
      $('polHighVal').textContent = `${h}%`;
    });
    $('polHighRange').addEventListener('input', () => {
      let m = Number($('polMedRange').value);
      let h = Number($('polHighRange').value);
      if (h <= m) {
        m = Math.max(5, h - 5);
        $('polMedRange').value = String(m);
      }
      $('polMedVal').textContent = `${m}%`;
      $('polHighVal').textContent = `${h}%`;
    });
    $('savePolicyBtn').addEventListener('click', async () => {
      state.prefs.thresholdMedium = Number($('polMedRange').value);
      state.prefs.thresholdHigh = Number($('polHighRange').value);
      savePrefs();
      syncThresholdLabels();
      $('policyModal').hidden = true;
      await fetchOverview();
      toast(`Umbrales aplicados (${state.prefs.thresholdMedium}% / ${state.prefs.thresholdHigh}%).`);
    });
    $('polCheckDbBtn').addEventListener('click', async () => {
      const h = await api('/api/health');
      state.health = h;
      renderGlobalIndicators();
      toast(`Almacenamiento activo: ${h.backend_label}`);
    });

    $('openCmdBtn').addEventListener('click', openCommandPalette);
    $('cmdInput').addEventListener('input', (e) => renderCommandResults(e.target.value));
    $('cmdResultsList').addEventListener('click', (e) => {
      const item = e.target.closest('[data-cmd-kind]');
      if (!item) return;
      const kind = item.dataset.cmdKind;
      const target = item.dataset.cmdTarget;
      $('cmdModal').hidden = true;
      if (kind === 'view') {
        setView(target);
      } else if (kind === 'formula') {
        openFormulaLab(target);
      } else if (kind === 'event-demo') {
        const ev = state.events.find((x) => x.id === Number(target));
        if (ev) openEventProcessDemo(ev);
      } else if (kind === 'analysis') {
        const row = state.history.find((x) => x.id === Number(target));
        if (row) {
          $('bayesCaseName').value = row.case_name;
          $('bayesEvidence').value = row.evidence;
          setBayesInputs(row.prior, row.likelihood_suspicious, row.likelihood_legitimate);
          setView('statistics');
          setStatTab('bayes');
        }
      }
    });

    document.addEventListener('click', (e) => {
      if (e.target === $('policyModal')) $('policyModal').hidden = true;
      if (e.target === $('cmdModal')) $('cmdModal').hidden = true;
      if (e.target === $('processDemoModal')) $('processDemoModal').hidden = true;
      if (e.target === $('formulaLabModal')) $('formulaLabModal').hidden = true;
    });

    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openCommandPalette();
        return;
      }
      if (e.key === 'Escape') {
        $('policyModal').hidden = true;
        $('cmdModal').hidden = true;
        $('processDemoModal').hidden = true;
        $('formulaLabModal').hidden = true;
        $('eventDetailDrawer').hidden = true;
        return;
      }
      const tag = document.activeElement?.tagName;
      const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
      if (typing || e.ctrlKey || e.metaKey || e.altKey) return;

      if (e.key === '/') {
        e.preventDefault();
        openCommandPalette();
      } else if (e.key === '1') setView('dashboard');
      else if (e.key === '2') setView('register');
      else if (e.key === '3') setView('events');
      else if (e.key === '4') setView('statistics');
      else if (e.key === '5') setView('alerts');
      else if (e.key === '6') setView('reports');
    });
  }

  function init() {
    applyTheme();
    syncThresholdLabels();
    renderBayesCaseChips();
    loadBayesCase(0);
    renderSeqInputs();
    fillEventPreset('normal');
    bindAllEvents();
    fetchOverview();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
