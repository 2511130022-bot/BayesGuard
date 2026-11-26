/* ==========================================================================
   BayesGuard · Lógica del panel
   ========================================================================== */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const STORAGE_KEY = 'bayesguard.settings.v2';

  const nf = new Intl.NumberFormat('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const nf1 = new Intl.NumberFormat('es-PE', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const intf = new Intl.NumberFormat('es-PE', { maximumFractionDigits: 0 });
  const compact = new Intl.NumberFormat('es-PE', { notation: 'compact', maximumFractionDigits: 1 });

  const COLORS = {
    accent: '#b78cff',
    accentSoft: '#ded0ff',
    accentStrong: '#8a5cff',
    green: '#63d6a0',
    amber: '#f3ba6a',
    red: '#ff7f9f',
    blue: '#7db8ff',
    grid: 'rgba(255,255,255,.045)',
    tick: 'rgba(255,255,255,.36)',
  };

  const DEFAULT_SETTINGS = {
    name: 'Bryan',
    role: 'Analista de seguridad',
    email: 'analista@bayesguard.io',
    thresholdMedium: 20,
    thresholdHigh: 50,
  };

  const CASES = [
    {
      name: 'Acceso habitual',
      evidence: 'Horario laboral, dispositivo conocido e IP corporativa.',
      prior: 5,
      suspicious: 20,
      legitimate: 70,
      detail: 'Señales consistentes con el patrón normal.',
      hint: 'Riesgo bajo',
    },
    {
      name: 'Varios intentos fallidos',
      evidence: 'Cinco intentos fallidos antes de un inicio de sesión exitoso.',
      prior: 5,
      suspicious: 80,
      legitimate: 10,
      detail: 'Caso recomendado para la exposición.',
      hint: '29.63% esperado',
    },
    {
      name: 'Dispositivo nuevo',
      evidence: 'Inicio de sesión desde un dispositivo no visto previamente.',
      prior: 12,
      suspicious: 65,
      legitimate: 18,
      detail: 'Una señal que requiere contexto adicional.',
      hint: 'Riesgo moderado',
    },
  ];

  const DEFAULT_SEQ = [
    { name: 'Intentos fallidos repetidos', suspicious: 80, legitimate: 10 },
    { name: 'IP fuera del rango habitual', suspicious: 60, legitimate: 8 },
    { name: 'Acceso fuera de horario', suspicious: 45, legitimate: 15 },
  ];

  const VIEWS = {
    dashboard: { eyebrow: 'Panel general', subtitle: 'Este es tu panorama de riesgo y actividad bayesiana.' },
    analysis: { eyebrow: 'Análisis bayesiano', title: 'Analizar un acceso', subtitle: 'Combina la probabilidad inicial con la evidencia observada.' },
    simulator: { eyebrow: 'Simulación Monte Carlo', title: 'Simulador de detección', subtitle: 'Mide aciertos, falsos positivos y la convergencia del modelo.' },
    sequential: { eyebrow: 'Inferencia secuencial', title: 'Actualización de creencias', subtitle: 'Actualiza la probabilidad con cada nueva evidencia.' },
    distributions: { eyebrow: 'Modelos probabilísticos', title: 'Distribuciones y combinatoria', subtitle: 'Calcula probabilidades, combinaciones y eventos compuestos.' },
    history: { eyebrow: 'Registro', title: 'Historial y estadística', subtitle: 'Explora los análisis guardados y sus medidas resumen.' },
    concepts: { eyebrow: 'Marco estadístico', title: 'Conceptos aplicados', subtitle: 'Las ideas del curso detrás de cada decisión de BayesGuard.' },
    settings: { eyebrow: 'Preferencias', title: 'Configuración', subtitle: 'Ajusta el perfil, los umbrales y la fuente de datos.' },
    support: { eyebrow: 'Ayuda', title: 'Soporte y acerca del proyecto', subtitle: 'Guía rápida, fórmulas y alcance del prototipo.' },
  };

  const state = {
    view: 'dashboard',
    history: [],
    stats: null,
    health: null,
    settings: loadSettings(),
    charts: {},
    dashRange: 0,
    dashRisk: 'all',
    caseIndex: 0,
    lastFill: null,
    lastAnalysis: null,
    seqItems: DEFAULT_SEQ.map((item) => ({ ...item })),
    seqRan: false,
    distKind: 'binomial',
    distLoaded: false,
    combLoaded: false,
  };

  // -----------------------------------------------------------------------
  // Utilidades
  // -----------------------------------------------------------------------
  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  const fmt = (value) => (value === null || value === undefined || Number.isNaN(Number(value)) ? '—' : nf.format(Number(value)));
  const fmt1 = (value) => (value === null || value === undefined || Number.isNaN(Number(value)) ? '—' : nf1.format(Number(value)));
  const fmtInt = (value) => (value === null || value === undefined ? '—' : intf.format(Number(value)));
  const pct = (value) => `${fmt(value)}%`;

  function riskClass(risk) {
    if (risk === 'Alto') return 'alto';
    if (risk === 'Moderado') return 'moderado';
    return 'bajo';
  }

  function riskColor(risk) {
    if (risk === 'Alto') return COLORS.red;
    if (risk === 'Moderado') return COLORS.amber;
    return COLORS.green;
  }

  function colorForValue(value) {
    const { thresholdMedium, thresholdHigh } = state.settings;
    if (value >= thresholdHigh) return COLORS.red;
    if (value >= thresholdMedium) return COLORS.amber;
    return COLORS.green;
  }

  function riskFor(value) {
    const { thresholdMedium, thresholdHigh } = state.settings;
    if (value >= thresholdHigh) return 'Alto';
    if (value >= thresholdMedium) return 'Moderado';
    return 'Bajo';
  }

  function shortDate(iso) {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso || '';
    return date.toLocaleDateString('es-PE', { day: '2-digit', month: 'short' });
  }

  function fullDate(iso) {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return iso || '';
    return date.toLocaleDateString('es-PE', { day: '2-digit', month: 'long', year: 'numeric' });
  }

  function loadSettings() {
    try {
      const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
      const merged = { ...DEFAULT_SETTINGS, ...raw };
      merged.thresholdMedium = Number(merged.thresholdMedium);
      merged.thresholdHigh = Number(merged.thresholdHigh);
      if (!Number.isFinite(merged.thresholdMedium) || merged.thresholdMedium < 1) merged.thresholdMedium = 20;
      if (!Number.isFinite(merged.thresholdHigh) || merged.thresholdHigh <= merged.thresholdMedium) merged.thresholdHigh = 50;
      return merged;
    } catch {
      return { ...DEFAULT_SETTINGS };
    }
  }

  function persistSettings() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state.settings));
    } catch {
      /* localStorage puede estar bloqueado; el panel sigue funcionando. */
    }
  }

  function initials(name) {
    const parts = String(name || '').trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return 'BG';
    return parts.slice(0, 2).map((part) => part[0].toUpperCase()).join('');
  }

  function applyProfile() {
    const { name, role, email } = state.settings;
    if ($('userNameTop')) $('userNameTop').textContent = name;
    if ($('userNameProfile')) $('userNameProfile').textContent = name;
    if ($('userEmailProfile')) $('userEmailProfile').textContent = email;
    if ($('avatarInitials')) $('avatarInitials').textContent = initials(name);
    if ($('profileBtn')) $('profileBtn').title = `${name} · ${role}`;
  }

  async function api(path, options = {}) {
    const config = { method: options.method || 'GET', headers: {} };
    if (options.body !== undefined) {
      config.headers['Content-Type'] = 'application/json';
      config.body = JSON.stringify(options.body);
    }
    const response = await fetch(path, config);
    let data = {};
    try {
      data = await response.json();
    } catch {
      data = {};
    }
    if (!response.ok || data.ok === false) {
      const error = new Error(data.message || `Error ${response.status} al comunicarse con el servidor.`);
      error.status = response.status;
      error.data = data;
      throw error;
    }
    return data;
  }

  function toast(message, type = 'success') {
    const stack = $('toastStack');
    if (!stack) return;
    const icon = type === 'error' ? 'alert' : type === 'info' ? 'info' : 'check';
    const item = document.createElement('div');
    item.className = 'toast';
    item.innerHTML = `<span class="toast-icon ${type}"><svg class="icon"><use href="#i-${icon}"/></svg></span><p>${escapeHtml(message)}</p>`;
    stack.appendChild(item);
    window.setTimeout(() => {
      item.classList.add('is-out');
      window.setTimeout(() => item.remove(), 220);
    }, 4200);
  }

  function setBusy(button, busy, label = 'Procesando…') {
    if (!button) return;
    if (busy) {
      if (!button.dataset.idleHtml) button.dataset.idleHtml = button.innerHTML;
      button.disabled = true;
      button.textContent = label;
    } else {
      button.disabled = false;
      if (button.dataset.idleHtml) button.innerHTML = button.dataset.idleHtml;
    }
  }

  // -----------------------------------------------------------------------
  // Chart.js
  // -----------------------------------------------------------------------
  function setupCharts() {
    if (typeof Chart === 'undefined') return;
    Chart.defaults.font.family = '"Manrope", "Segoe UI", sans-serif';
    Chart.defaults.font.size = 9;
    Chart.defaults.color = COLORS.tick;
    Chart.defaults.borderColor = COLORS.grid;
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
    Chart.defaults.plugins.legend.labels.boxWidth = 5;
    Chart.defaults.plugins.legend.labels.boxHeight = 5;
    Chart.defaults.plugins.legend.labels.font = { size: 9 };
    Chart.defaults.plugins.tooltip.backgroundColor = 'rgba(21,17,29,.97)';
    Chart.defaults.plugins.tooltip.borderColor = 'rgba(255,255,255,.1)';
    Chart.defaults.plugins.tooltip.borderWidth = 1;
    Chart.defaults.plugins.tooltip.titleFont = { size: 10, weight: '600' };
    Chart.defaults.plugins.tooltip.bodyFont = { size: 9 };
    Chart.defaults.plugins.tooltip.padding = 9;
    Chart.defaults.plugins.tooltip.cornerRadius = 8;
    Chart.defaults.plugins.tooltip.displayColors = false;
  }

  function destroyChart(id) {
    if (state.charts[id]) {
      state.charts[id].destroy();
      delete state.charts[id];
    }
  }

  function makeChart(id, config) {
    const canvas = $(id);
    if (!canvas || typeof Chart === 'undefined') return null;
    destroyChart(id);
    const chart = new Chart(canvas, config);
    state.charts[id] = chart;
    return chart;
  }

  function purpleFill(context) {
    const { ctx, chartArea } = context.chart;
    if (!chartArea) return 'rgba(183,140,255,.08)';
    const gradient = ctx.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
    gradient.addColorStop(0, 'rgba(183,140,255,.30)');
    gradient.addColorStop(1, 'rgba(183,140,255,0)');
    return gradient;
  }

  function axisOptions({ max = 100, percent = true, maxTicks = 10 } = {}) {
    return {
      x: {
        grid: { display: false },
        border: { display: false },
        ticks: { maxTicksLimit: maxTicks, font: { size: 8 }, color: COLORS.tick },
      },
      y: {
        min: 0,
        max,
        grid: { color: COLORS.grid },
        border: { display: false },
        ticks: {
          font: { size: 8 },
          color: COLORS.tick,
          callback: (value) => (percent ? `${value}%` : value),
        },
      },
    };
  }

  // -----------------------------------------------------------------------
  // Navegación y perfil
  // -----------------------------------------------------------------------
  function renderHeader() {
    const meta = VIEWS[state.view];
    if (!meta) return;
    $('viewEyebrow').textContent = meta.eyebrow;
    if (state.view === 'dashboard') {
      $('viewTitle').innerHTML = `Bienvenido, <span class="accent-text">${escapeHtml(state.settings.name)}</span>`;
    } else {
      $('viewTitle').textContent = meta.title;
    }
    $('viewSubtitle').textContent = meta.subtitle;
  }

  function updateQuickTabs() {
    let group = null;
    if (state.view === 'dashboard' || state.view === 'history') group = 'dashboard';
    else if (state.view === 'analysis') group = 'analysis';
    else if (['simulator', 'sequential', 'distributions'].includes(state.view)) group = 'distributions';
    $$('#quickTabs button').forEach((button) => {
      button.classList.toggle('is-active', button.dataset.viewLink === group);
    });
  }

  function hideSearch() {
    const box = $('searchResults');
    if (box) box.hidden = true;
  }

  function hideAlerts() {
    const box = $('alertsPopover');
    if (box) box.hidden = true;
    const button = $('alertsBtn');
    if (button) button.setAttribute('aria-expanded', 'false');
  }

  function setView(name) {
    if (!VIEWS[name]) return;
    state.view = name;
    $$('.view').forEach((view) => view.classList.toggle('is-active', view.id === `view-${name}`));
    $$('.nav-item[data-view]').forEach((button) => button.classList.toggle('is-active', button.dataset.view === name));
    updateQuickTabs();
    renderHeader();
    hideSearch();
    hideAlerts();
    const main = document.querySelector('.main');
    if (main) main.scrollTop = 0;
    if (window.scrollY) window.scrollTo({ top: 0, behavior: 'smooth' });

    if (name === 'dashboard') renderDashboard();
    if (name === 'history') renderHistory();
    if (name === 'settings') renderSettings();
    if (name === 'analysis') updatePreview();
    if (name === 'sequential' && !state.seqRan) runSequential();
    if (name === 'distributions') {
      if (!state.distLoaded) runDistribution();
      if (!state.combLoaded) runCombinatorics();
    }
  }

  // -----------------------------------------------------------------------
  // Búsqueda global
  // -----------------------------------------------------------------------
  function searchMatches(query) {
    const term = query.trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    if (term.length < 2) return [];
    const results = [];
    CASES.forEach((item, index) => {
      const haystack = `${item.name} ${item.evidence}`.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
      if (haystack.includes(term)) results.push({ type: 'case', index, item });
    });
    state.history.forEach((row) => {
      const haystack = `${row.case_name} ${row.evidence}`.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
      if (haystack.includes(term)) results.push({ type: 'history', row });
    });
    return results.slice(0, 7);
  }

  function renderSearch(query) {
    const box = $('searchResults');
    if (!box) return;
    if (query.trim().length < 2) {
      box.hidden = true;
      return;
    }
    const results = searchMatches(query);
    if (!results.length) {
      box.innerHTML = '<div class="search-empty">Sin coincidencias. Prueba con “VPN”, “dispositivo” o “horario”.</div>';
      box.hidden = false;
      return;
    }
    box.innerHTML = results
      .map((result) => {
        if (result.type === 'case') {
          return `<button class="search-result" type="button" data-search-case="${result.index}">
            <span class="sr-icon"><svg class="icon"><use href="#i-shield"/></svg></span>
            <div><strong>${escapeHtml(result.item.name)}</strong><small>Caso simulado · P(S) ${fmt1(result.item.prior)}%</small></div>
          </button>`;
        }
        const row = result.row;
        return `<button class="search-result" type="button" data-search-history="${row.id}">
          <span class="sr-icon"><svg class="icon"><use href="#i-clock"/></svg></span>
          <div><strong>${escapeHtml(row.case_name)}</strong><small>${escapeHtml(row.created_at)} · ${pct(row.result)} · ${escapeHtml(row.risk_level)}</small></div>
        </button>`;
      })
      .join('');
    box.hidden = false;
  }

  // -----------------------------------------------------------------------
  // Alertas
  // -----------------------------------------------------------------------
  function updateAlerts() {
    const high = state.history.filter((row) => row.risk_level === 'Alto');
    const dot = $('alertsDot');
    if (dot) dot.hidden = high.length === 0;
    if ($('alertsCount')) $('alertsCount').textContent = String(high.length);
    const list = $('alertsList');
    if (!list) return;
    if (!high.length) {
      list.innerHTML = '<p class="popover-empty">Sin alertas de riesgo alto por ahora.</p>';
      return;
    }
    list.innerHTML = high
      .slice(0, 6)
      .map(
        (row) => `<button class="popover-item" type="button" data-alert-id="${row.id}">
          <strong>${escapeHtml(row.case_name)}</strong>
          <small>${escapeHtml(row.created_at)} · P(S|E) ${pct(row.result)}</small>
        </button>`
      )
      .join('');
  }

  // -----------------------------------------------------------------------
  // Dashboard
  // -----------------------------------------------------------------------
  function renderDashboard() {
    const stats = state.stats;
    if (!stats) return;
    $('dashAverage').textContent = fmt(stats.average);
    $('dashCount').textContent = `${fmtInt(stats.count)} análisis guardados`;
    $('holdingWindow').innerHTML = `${stats.count ? `Últimos ${Math.min(50, stats.count)}` : 'Sin datos'} <svg class="icon"><use href="#i-chevron-down"/></svg>`;

    const delta = stats.last_delta;
    const trend = $('dashTrend');
    if (delta === null || delta === undefined) {
      trend.className = 'delta neutral';
      trend.textContent = 'Primer registro';
    } else if (delta > 0.005) {
      trend.className = 'delta up';
      trend.textContent = `Último +${fmt1(delta)} pts`;
    } else if (delta < -0.005) {
      trend.className = 'delta down';
      trend.textContent = `Último ${fmt1(delta)} pts`;
    } else {
      trend.className = 'delta neutral';
      trend.textContent = 'Último sin cambio';
    }

    renderIndicators(stats);
    renderRecent();
    renderDashboardChart();
  }

  function renderIndicators(stats) {
    const high = stats.risk_counts.Alto;
    const ci = stats.high_risk_ci;
    const slope = stats.trend_slope;
    const slopeClass = slope > 0.25 ? 'bad' : slope < -0.25 ? 'good' : 'neutral';
    const cards = [
      {
        label: 'Total análisis',
        value: fmtInt(stats.count),
        foot: 'registros guardados',
        footClass: '',
        icon: 'database',
      },
      {
        label: 'Alto riesgo',
        value: fmtInt(high),
        foot: `${fmt(high > 0 ? (high / stats.count) * 100 : 0)}% del total`,
        footClass: high > 0 ? 'bad' : 'good',
        icon: 'alert',
      },
      {
        label: 'IC 95% · alto',
        value: `${fmt1(ci.low)}–${fmt1(ci.high)}%`,
        foot: 'proporción de alto riesgo',
        footClass: '',
        icon: 'target',
        small: true,
      },
      {
        label: 'Tendencia',
        value: `${slope >= 0 ? '+' : ''}${fmt1(slope)} pts`,
        foot: stats.trend_label,
        footClass: slopeClass,
        icon: 'trending',
      },
    ];
    $('dashIndicators').innerHTML = cards
      .map(
        (card) => `<div class="mini-card">
          <div class="mini-top"><span>${escapeHtml(card.label)}</span><svg class="icon"><use href="#i-${card.icon}"/></svg></div>
          <strong class="${card.small ? 'sm' : ''}">${escapeHtml(card.value)}</strong>
          <div class="mini-foot ${card.footClass}">${escapeHtml(card.foot)}</div>
        </div>`
      )
      .join('');
  }

  function renderRecent() {
    const container = $('dashRecent');
    if (!container) return;
    if (!state.history.length) {
      container.innerHTML = `<div class="watch-empty">
        <p>Todavía no hay análisis guardados.</p>
        <button class="btn btn-small btn-ghost" type="button" data-action="seed"><svg class="icon"><use href="#i-sparkles"/></svg> Cargar demostración</button>
      </div>`;
      return;
    }
    const rows = state.history
      .filter((row) => state.dashRisk === 'all' || row.risk_level === state.dashRisk)
      .slice(0, 6);
    if (!rows.length) {
      container.innerHTML = '<div class="watch-empty"><p>No hay casos con ese nivel de riesgo.</p></div>';
      return;
    }
    container.innerHTML = rows
      .map(
        (row) => `<button class="watch-row" type="button" data-watch-id="${row.id}">
          <span class="watch-icon ${riskClass(row.risk_level)}"><svg class="icon"><use href="#i-${row.risk_level === 'Alto' ? 'alert' : 'shield'}"/></svg></span>
          <span class="watch-main"><strong>${escapeHtml(row.case_name)}</strong><small>${escapeHtml(row.created_at)} · P(S) ${fmt1(row.prior)}%</small></span>
          <span class="watch-right"><b>${pct(row.result)}</b><em class="risk-tag ${riskClass(row.risk_level)}">${escapeHtml(row.risk_level)}</em></span>
        </button>`
      )
      .join('');
  }

  function renderDashboardChart() {
    const empty = $('dashChartEmpty');
    let rows = state.history.slice();
    if (state.dashRange > 0) rows = rows.slice(0, state.dashRange);
    rows.reverse();
    if (!rows.length) {
      destroyChart('dashChart');
      if (empty) empty.hidden = false;
      return;
    }
    if (empty) empty.hidden = true;
    const labels = rows.map((row) => shortDate(row.created_at_iso));
    const data = rows.map((row) => Number(row.result.toFixed(2)));
    const pointColors = rows.map((row) => riskColor(row.risk_level));
    const thresholds = [
      {
        label: 'Umbral medio',
        data: labels.map(() => state.settings.thresholdMedium),
        borderColor: 'rgba(243,186,106,.38)',
        borderWidth: 1,
        borderDash: [4, 4],
        pointRadius: 0,
        fill: false,
        order: 0,
      },
      {
        label: 'Umbral alto',
        data: labels.map(() => state.settings.thresholdHigh),
        borderColor: 'rgba(255,127,159,.34)',
        borderWidth: 1,
        borderDash: [4, 4],
        pointRadius: 0,
        fill: false,
        order: 0,
      },
    ];
    makeChart('dashChart', {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Riesgo posterior',
            data,
            borderColor: COLORS.accent,
            borderWidth: 1.8,
            backgroundColor: purpleFill,
            fill: true,
            tension: 0.38,
            pointRadius: rows.length === 1 ? 4 : 0,
            pointHoverRadius: 5,
            pointBackgroundColor: pointColors,
            pointBorderColor: '#17121f',
            pointBorderWidth: 2,
            order: 1,
          },
          ...thresholds,
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales: axisOptions({ max: 100, maxTicks: 9 }),
        plugins: {
          legend: { display: false },
          tooltip: {
            filter: (item) => item.dataset.label === 'Riesgo posterior',
            callbacks: {
              title: (items) => {
                const row = rows[items[0].dataIndex];
                return row ? `${row.case_name} · ${row.created_at}` : '';
              },
              label: (context) => {
                const row = rows[context.dataIndex];
                return `P(S|E): ${fmt(context.parsed.y)}% · ${row ? row.risk_level : ''}`;
              },
              afterLabel: (context) => {
                const row = rows[context.dataIndex];
                return row ? `Prior: ${fmt1(row.prior)}% · P(E): ${fmt(row.result)}%` : '';
              },
            },
          },
        },
      },
    });
  }

  // -----------------------------------------------------------------------
  // Análisis bayesiano
  // -----------------------------------------------------------------------
  function renderCases() {
    const container = $('caseCards');
    if (!container) return;
    container.innerHTML = CASES.map(
      (item, index) => `<button type="button" class="case-card ${index === state.caseIndex ? 'is-selected' : ''}" data-case-index="${index}">
        <span class="case-kicker">CASO ${String(index + 1).padStart(2, '0')}</span>
        <strong>${escapeHtml(item.name)}</strong>
        <small>${escapeHtml(item.detail)}</small>
        <span class="case-foot">P(S) <b>${fmt1(item.prior)}%</b> · ${escapeHtml(item.hint)}</span>
      </button>`
    ).join('');
  }

  function computeBayes(prior, suspicious, legitimate) {
    const values = [prior, suspicious, legitimate].map(Number);
    if (values.some((value) => !Number.isFinite(value) || value < 0 || value > 100)) {
      throw new Error('Los porcentajes deben estar entre 0 y 100.');
    }
    const [pS, pES, pEL] = values.map((value) => value / 100);
    const evidence = pES * pS + pEL * (1 - pS);
    if (evidence <= 0) throw new Error('La probabilidad total de la evidencia debe ser mayor que cero.');
    return { posterior: (pES * pS) / evidence * 100, evidence: evidence * 100 };
  }

  function readForm() {
    return {
      case_name: $('caseName').value.trim(),
      evidence: $('evidence').value.trim(),
      prior: Number($('prior').value),
      likelihood_suspicious: Number($('likelihoodSuspicious').value),
      likelihood_legitimate: Number($('likelihoodLegitimate').value),
    };
  }

  function fillForm(values) {
    $('caseName').value = values.case_name ?? values.name ?? '';
    $('evidence').value = values.evidence ?? '';
    $('prior').value = values.prior ?? '';
    $('likelihoodSuspicious').value = values.likelihood_suspicious ?? values.suspicious ?? '';
    $('likelihoodLegitimate').value = values.likelihood_legitimate ?? values.legitimate ?? '';
    state.lastFill = {
      case_name: $('caseName').value,
      evidence: $('evidence').value,
      prior: $('prior').value,
      likelihood_suspicious: $('likelihoodSuspicious').value,
      likelihood_legitimate: $('likelihoodLegitimate').value,
    };
    updatePreview();
  }

  function selectCase(index) {
    const item = CASES[index];
    if (!item) return;
    state.caseIndex = index;
    $$('.case-card').forEach((card) => card.classList.toggle('is-selected', Number(card.dataset.caseIndex) === index));
    fillForm({
      case_name: item.name,
      evidence: item.evidence,
      prior: item.prior,
      likelihood_suspicious: item.suspicious,
      likelihood_legitimate: item.legitimate,
    });
    const message = $('formMessage');
    if (message) {
      message.textContent = '';
      message.className = 'form-message';
    }
  }

  function fillFromHistory(row) {
    if (!row) return;
    $$('.case-card').forEach((card) => card.classList.remove('is-selected'));
    state.caseIndex = null;
    fillForm({
      case_name: row.case_name,
      evidence: row.evidence,
      prior: row.prior,
      likelihood_suspicious: row.likelihood_suspicious,
      likelihood_legitimate: row.likelihood_legitimate,
    });
    setView('analysis');
    const message = $('formMessage');
    if (message) {
      message.textContent = 'Caso cargado desde el historial. Ajusta los valores y guárdalo como un análisis nuevo.';
      message.className = 'form-message';
    }
    toast('Caso cargado en el formulario de análisis.', 'info');
  }

  function thresholdNote(medium = state.settings.thresholdMedium, high = state.settings.thresholdHigh) {
    return `Umbrales actuales · Bajo < ${fmt1(medium)}% · Moderado ${fmt1(medium)}–<${fmt1(high)}% · Alto ≥ ${fmt1(high)}%.`;
  }

  function recommendationFor(risk) {
    if (risk === 'Alto') return 'Contener el acceso y escalar a revisión humana. Registra la evidencia y notifica al responsable.';
    if (risk === 'Moderado') return 'Solicitar una verificación adicional (MFA o confirmación manual) antes de permitir acciones sensibles.';
    return 'Mantener el acceso bajo observación preventiva. No se recomienda bloquear automáticamente.';
  }

  function resetPreview() {
    $('resultValue').textContent = '—';
    $('resultEvidence').textContent = '—';
    $('resultLift').textContent = '—';
    $('resultGauge').style.setProperty('--value', 0);
    $('resultGauge').style.setProperty('--ring', COLORS.accent);
    $('resultRiskTag').className = 'tag tag-wait';
    $('resultRiskTag').textContent = 'En espera';
    $('resultMath').innerHTML = '<p>Completa los valores para ver la sustitución numérica.</p>';
    $('resultThresholdNote').textContent = thresholdNote();
    const rec = $('resultRecommendation').querySelector('p span');
    if (rec) rec.textContent = 'El sistema mostrará una acción preventiva según el nivel de riesgo.';
  }

  function showResult(analysis) {
    const risk = analysis.risk || riskFor(analysis.result);
    const color = riskColor(risk);
    const tag = $('resultRiskTag');
    tag.className = `tag is-${risk === 'Alto' ? 'high' : risk === 'Moderado' ? 'medium' : 'low'}`;
    tag.textContent = `Riesgo ${risk}`;

    const gauge = $('resultGauge');
    gauge.style.setProperty('--value', Math.max(0, Math.min(100, analysis.result)));
    gauge.style.setProperty('--ring', color);
    $('resultValue').textContent = pct(analysis.result);
    $('resultEvidence').textContent = pct(analysis.total_evidence);
    const lift = analysis.prior > 0 ? analysis.result / analysis.prior : null;
    $('resultLift').textContent = lift === null ? '—' : `${fmt(lift)}×`;

    const prior = Number(analysis.prior);
    const suspicious = Number(analysis.likelihood_suspicious);
    const legitimate = Number(analysis.likelihood_legitimate);
    $('resultMath').innerHTML = `
      <p>P(E) = (${fmt(suspicious)}% × ${fmt(prior)}%) + (${fmt(legitimate)}% × ${fmt(100 - prior)}%) = <b>${fmt(analysis.total_evidence)}%</b></p>
      <p>P(S|E) = ${fmt((suspicious * prior) / 100)}% / ${fmt(analysis.total_evidence)}% = <b>${fmt(analysis.result)}%</b></p>
      <p>Cambio: ${fmt(analysis.result)}% / ${fmt(prior)}% = <b>${lift === null ? '—' : `${fmt(lift)}×`}</b> el riesgo inicial</p>`;

    const rec = $('resultRecommendation').querySelector('p span');
    if (rec) rec.textContent = recommendationFor(risk);
    $('resultThresholdNote').textContent = thresholdNote(
      analysis.threshold_medium ?? state.settings.thresholdMedium,
      analysis.threshold_high ?? state.settings.thresholdHigh
    );
  }

  function updatePreview() {
    try {
      const values = readForm();
      const { posterior, evidence } = computeBayes(values.prior, values.likelihood_suspicious, values.likelihood_legitimate);
      showResult({
        result: posterior,
        total_evidence: evidence,
        prior: values.prior,
        likelihood_suspicious: values.likelihood_suspicious,
        likelihood_legitimate: values.likelihood_legitimate,
        risk: riskFor(posterior),
      });
    } catch {
      resetPreview();
    }
  }

  async function saveAnalysis(event) {
    event.preventDefault();
    const message = $('formMessage');
    const values = readForm();
    message.className = 'form-message';
    if (!values.case_name) {
      message.textContent = 'Escribe un nombre para el caso.';
      message.className = 'form-message error';
      return;
    }
    if (!values.evidence) {
      message.textContent = 'La evidencia observada es obligatoria.';
      message.className = 'form-message error';
      return;
    }
    try {
      computeBayes(values.prior, values.likelihood_suspicious, values.likelihood_legitimate);
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
      return;
    }
    const button = $('analysisForm').querySelector('button[type="submit"]');
    setBusy(button, true, 'Guardando…');
    message.textContent = 'Calculando y guardando…';
    try {
      const data = await api('/api/analyze', {
        method: 'POST',
        body: {
          ...values,
          threshold_medium: state.settings.thresholdMedium,
          threshold_high: state.settings.thresholdHigh,
        },
      });
      state.history = data.history;
      state.stats = data.stats;
      state.lastAnalysis = data.analysis;
      if (state.health) state.health.count = Number(state.health.count || 0) + 1;
      showResult(data.analysis);
      updateAlerts();
      if (state.health) renderHealth();
      message.textContent = 'Análisis calculado y guardado correctamente.';
      message.className = 'form-message success';
      toast('Análisis guardado en el historial.', 'success');
    } catch (error) {
      if (error.data && error.data.analysis) {
        showResult(error.data.analysis);
        state.lastAnalysis = error.data.analysis;
      }
      message.textContent = error.message;
      message.className = 'form-message error';
      toast(error.message, 'error');
    } finally {
      setBusy(button, false);
    }
  }

  // -----------------------------------------------------------------------
  // Simulador Monte Carlo
  // -----------------------------------------------------------------------
  async function runSimulation() {
    const message = $('simMessage');
    const button = $('simRun');
    const payload = {
      runs: Number($('simRuns').value),
      attempts: Number($('simAttempts').value),
      alarm_threshold: Number($('simThreshold').value),
      prevalence: Number($('simPrevalence').value),
      p_fail_suspicious: Number($('simSuspicious').value),
      p_fail_legitimate: Number($('simLegit').value),
      threshold_medium: state.settings.thresholdMedium,
      threshold_high: state.settings.thresholdHigh,
    };
    if (!Number.isFinite(payload.runs) || payload.runs < 100) {
      message.textContent = 'El número de accesos debe ser al menos 100.';
      message.className = 'form-message error';
      return;
    }
    setBusy(button, true, 'Simulando…');
    message.textContent = 'Ejecutando la simulación…';
    message.className = 'form-message';
    try {
      const data = await api('/api/simulate', { method: 'POST', body: payload });
      renderSimulation(data);
      message.textContent = `${fmtInt(data.inputs.runs)} accesos simulados. La matriz de confusión compara la decisión del modelo con la realidad.`;
      message.className = 'form-message success';
      toast('Simulación Monte Carlo completada.', 'success');
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
      toast(error.message, 'error');
    } finally {
      setBusy(button, false);
    }
  }

  function renderSimulation(data) {
    const theory = data.theory;
    const simulation = data.simulation;
    const inputs = data.inputs;
    const risk = theory.risk;
    const color = riskColor(risk);

    const tag = $('simRiskTag');
    tag.className = `tag is-${risk === 'Alto' ? 'high' : risk === 'Moderado' ? 'medium' : 'low'}`;
    tag.textContent = `Riesgo ${risk}`;
    const gauge = $('simGauge');
    gauge.style.setProperty('--value', Math.max(0, Math.min(100, theory.posterior)));
    gauge.style.setProperty('--ring', color);
    $('simPosterior').textContent = pct(theory.posterior);

    $('simTheory').innerHTML = [
      ['P(alarma | S)', pct(theory.p_alarm_suspicious)],
      ['P(alarma | ¬S)', pct(theory.p_alarm_legitimate)],
      ['Alarmas esperadas', pct(theory.expected_alarm_rate)],
      ['VPP teórico', pct(theory.ppv)],
    ]
      .map(([label, value]) => `<div><small>${label}</small><strong>${value}</strong></div>`)
      .join('');

    $('simRunsTag').textContent = `${fmtInt(inputs.runs)} accesos`;
    renderSimPmf(data);
    renderSimCurve(data);
    renderSimConfusion(data);
    renderSimMetrics(data);
    renderSimConvergence(data);
  }

  function renderSimPmf(data) {
    const empty = $('simPmfEmpty');
    if (empty) empty.hidden = true;
    const labels = Array.from({ length: data.inputs.attempts + 1 }, (_, index) => index);
    makeChart('simPmfChart', {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Sospechoso',
            data: data.pmf.suspicious,
            backgroundColor: 'rgba(183,140,255,.62)',
            borderColor: 'rgba(183,140,255,.85)',
            borderWidth: 1,
            borderRadius: 4,
            barPercentage: 0.82,
            categoryPercentage: 0.7,
          },
          {
            label: 'Legítimo',
            data: data.pmf.legitimate,
            backgroundColor: 'rgba(255,255,255,.13)',
            borderColor: 'rgba(255,255,255,.22)',
            borderWidth: 1,
            borderRadius: 4,
            barPercentage: 0.82,
            categoryPercentage: 0.7,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            grid: { display: false },
            border: { display: false },
            ticks: { maxTicksLimit: 18, font: { size: 8 }, color: COLORS.tick },
            title: { display: true, text: 'Fallos antes del acceso', font: { size: 8 }, color: 'rgba(255,255,255,.3)' },
          },
          y: {
            beginAtZero: true,
            grid: { color: COLORS.grid },
            border: { display: false },
            ticks: { font: { size: 8 }, color: COLORS.tick, callback: (value) => `${value}%` },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => `${items[0].label} fallos`,
              label: (context) => `${context.dataset.label}: ${fmt(context.parsed.y)}%`,
            },
          },
        },
      },
    });
  }

  function renderSimCurve(data) {
    const empty = $('simCurveEmpty');
    if (empty) empty.hidden = true;
    const threshold = data.inputs.alarm_threshold;
    const labels = data.curve.map((point) => point.attempts);
    const values = data.curve.map((point) => point.posterior);
    const pointColors = values.map((value) => colorForValue(value));
    const thresholdLines = [
      {
        label: 'Umbral medio',
        data: labels.map(() => data.thresholds.medium),
        borderColor: 'rgba(243,186,106,.35)',
        borderWidth: 1,
        borderDash: [4, 4],
        pointRadius: 0,
        fill: false,
        order: 0,
      },
      {
        label: 'Umbral alto',
        data: labels.map(() => data.thresholds.high),
        borderColor: 'rgba(255,127,159,.32)',
        borderWidth: 1,
        borderDash: [4, 4],
        pointRadius: 0,
        fill: false,
        order: 0,
      },
    ];
    makeChart('simCurveChart', {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Riesgo posterior',
            data: values,
            borderColor: COLORS.accent,
            borderWidth: 1.8,
            backgroundColor: purpleFill,
            fill: true,
            tension: 0.35,
            pointRadius: values.map((_, index) => (index === threshold ? 5 : 2)),
            pointHoverRadius: 6,
            pointBackgroundColor: pointColors,
            pointBorderColor: '#17121f',
            pointBorderWidth: 2,
            segment: {
              borderColor: (context) => colorForValue(context.p1.parsed.y),
            },
            order: 1,
          },
          ...thresholdLines,
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: {
            grid: { display: false },
            border: { display: false },
            ticks: { maxTicksLimit: 18, font: { size: 8 }, color: COLORS.tick },
            title: { display: true, text: 'Umbral de fallos (k)', font: { size: 8 }, color: 'rgba(255,255,255,.3)' },
          },
          y: {
            min: 0,
            max: 100,
            grid: { color: COLORS.grid },
            border: { display: false },
            ticks: { font: { size: 8 }, color: COLORS.tick, callback: (value) => `${value}%` },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            filter: (item) => item.dataset.label === 'Riesgo posterior',
            callbacks: {
              title: (items) => {
                const point = data.curve[items[0].dataIndex];
                return `${point.attempts} fallos · umbral actual: ${threshold}`;
              },
              label: (context) => `P(S | alarma): ${fmt(context.parsed.y)}%`,
              afterLabel: (context) => {
                const point = data.curve[context.dataIndex];
                return `P(alarma|S): ${fmt(point.p_alarm_s)}% · P(alarma|¬S): ${fmt(point.p_alarm_l)}%`;
              },
            },
          },
        },
      },
    });
  }

  function renderSimConfusion(data) {
    const s = data.simulation;
    $('simConfusion').innerHTML = `
      <div></div><div class="conf-head">Alarma</div><div class="conf-head">Sin alarma</div>
      <div class="conf-head">Ataque</div>
      <div class="conf-cell tp"><small>VP</small><strong>${fmtInt(s.tp)}</strong></div>
      <div class="conf-cell fn"><small>FN</small><strong>${fmtInt(s.fn)}</strong></div>
      <div class="conf-head">Legítimo</div>
      <div class="conf-cell fp"><small>FP</small><strong>${fmtInt(s.fp)}</strong></div>
      <div class="conf-cell tn"><small>VN</small><strong>${fmtInt(s.tn)}</strong></div>`;
  }

  function metricTone(value) {
    if (value >= 80) return 'good';
    if (value >= 60) return 'warn';
    return 'bad';
  }

  function renderSimMetrics(data) {
    const s = data.simulation;
    const theory = data.theory;
    const metrics = [
      { label: 'Exactitud', value: s.accuracy, detail: `${fmtInt(data.inputs.runs)} accesos`, tone: metricTone(s.accuracy) },
      { label: 'Sensibilidad', value: s.recall, detail: `Teórico: ${fmt(theory.p_alarm_suspicious)}%`, tone: metricTone(s.recall) },
      { label: 'Especificidad', value: s.specificity, detail: `Teórico: ${fmt(100 - theory.p_alarm_legitimate)}%`, tone: metricTone(s.specificity) },
      { label: 'VPP', value: s.precision, detail: `Teórico: ${fmt(theory.ppv)}%`, tone: metricTone(s.precision) },
      { label: 'F1', value: s.f1, detail: 'Media armónica', tone: metricTone(s.f1) },
      { label: 'VPN', value: s.npv, detail: 'Alarmas descartadas', tone: metricTone(s.npv) },
    ];
    $('simMetrics').innerHTML = metrics
      .map(
        (metric) => `<div class="metric ${metric.tone}">
          <small>${metric.label}</small>
          <strong>${pct(metric.value)}</strong>
          <span>${escapeHtml(metric.detail)}</span>
        </div>`
      )
      .join('');
  }

  function renderSimConvergence(data) {
    const empty = $('simConvergenceEmpty');
    if (empty) empty.hidden = true;
    const points = data.convergence || [];
    $('simConvergenceTag').textContent = `VPP teórico ${pct(data.theory.ppv)}`;
    const labels = points.map((point) => point.runs);
    const precision = points.map((point) => (point.precision === null ? null : point.precision));
    makeChart('simConvergence', {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Precisión observada',
            data: precision,
            borderColor: COLORS.accent,
            borderWidth: 1.7,
            backgroundColor: purpleFill,
            fill: true,
            tension: 0.25,
            spanGaps: true,
            pointRadius: 0,
            pointHoverRadius: 4,
          },
          {
            label: 'VPP teórico',
            data: labels.map(() => data.theory.ppv),
            borderColor: 'rgba(243,186,106,.6)',
            borderWidth: 1,
            borderDash: [5, 4],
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
          x: {
            grid: { display: false },
            border: { display: false },
            ticks: {
              maxTicksLimit: 9,
              font: { size: 8 },
              color: COLORS.tick,
              callback: (value, index) => compact.format(labels[index] || 0),
            },
          },
          y: {
            min: 0,
            max: 100,
            grid: { color: COLORS.grid },
            border: { display: false },
            ticks: { font: { size: 8 }, color: COLORS.tick, callback: (value) => `${value}%` },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => `${fmtInt(labels[items[0].dataIndex] || 0)} accesos`,
              label: (context) => `${context.dataset.label}: ${fmt(context.parsed.y)}%`,
            },
          },
        },
      },
    });
  }

  // -----------------------------------------------------------------------
  // Actualización secuencial
  // -----------------------------------------------------------------------
  function renderSeqList() {
    const container = $('seqEvidenceList');
    if (!container) return;
    container.innerHTML = state.seqItems
      .map(
        (item, index) => `<div class="seq-item">
          <span class="seq-index">${index + 1}</span>
          <div class="seq-fields">
            <input class="seq-name" type="text" maxlength="80" value="${escapeHtml(item.name)}" placeholder="Nombre de la evidencia" aria-label="Nombre de la evidencia ${index + 1}">
            <div class="seq-percents">
              <label>P(E|S) <input class="seq-susp" type="number" min="0" max="100" step="0.1" value="${item.suspicious}" aria-label="P(E|S) de la evidencia ${index + 1}"></label>
              <label>P(E|¬S) <input class="seq-legit" type="number" min="0" max="100" step="0.1" value="${item.legitimate}" aria-label="P(E|¬S) de la evidencia ${index + 1}"></label>
            </div>
          </div>
          <button class="icon-btn icon-btn-sm" type="button" data-remove-seq="${index}" aria-label="Quitar evidencia ${index + 1}"><svg class="icon"><use href="#i-x"/></svg></button>
        </div>`
      )
      .join('');
    const addButton = $('addEvidence');
    if (addButton) addButton.disabled = state.seqItems.length >= 8;
  }

  function readSeqItems() {
    const items = $$('#seqEvidenceList .seq-item').map((item, index) => ({
      name: item.querySelector('.seq-name').value.trim() || `Evidencia ${index + 1}`,
      suspicious: Number(item.querySelector('.seq-susp').value),
      legitimate: Number(item.querySelector('.seq-legit').value),
    }));
    if (items.length) state.seqItems = items;
    return items;
  }

  function addSeqEvidence() {
    readSeqItems();
    if (state.seqItems.length >= 8) {
      toast('Puedes agregar hasta 8 evidencias.', 'info');
      return;
    }
    state.seqItems.push({ name: `Evidencia ${state.seqItems.length + 1}`, suspicious: 50, legitimate: 10 });
    renderSeqList();
  }

  function removeSeqEvidence(index) {
    readSeqItems();
    if (state.seqItems.length <= 1) {
      toast('Debe quedar al menos una evidencia.', 'info');
      return;
    }
    state.seqItems.splice(index, 1);
    renderSeqList();
  }

  async function runSequential() {
    const message = $('seqMessage');
    const button = $('seqRun');
    const items = readSeqItems();
    const prior = Number($('seqPrior').value);
    if (!Number.isFinite(prior) || prior < 0 || prior > 100) {
      message.textContent = 'La probabilidad inicial debe estar entre 0 y 100.';
      message.className = 'form-message error';
      return;
    }
    if (items.some((item) => !Number.isFinite(item.suspicious) || !Number.isFinite(item.legitimate) || item.suspicious < 0 || item.suspicious > 100 || item.legitimate < 0 || item.legitimate > 100)) {
      message.textContent = 'Cada P(E|S) y P(E|¬S) debe estar entre 0 y 100.';
      message.className = 'form-message error';
      return;
    }
    setBusy(button, true, 'Actualizando…');
    message.textContent = 'Aplicando el teorema de Bayes paso a paso…';
    message.className = 'form-message';
    try {
      const data = await api('/api/sequential', {
        method: 'POST',
        body: {
          prior,
          evidence: items.map((item) => ({
            name: item.name,
            likelihood_suspicious: item.suspicious,
            likelihood_legitimate: item.legitimate,
          })),
          threshold_medium: state.settings.thresholdMedium,
          threshold_high: state.settings.thresholdHigh,
        },
      });
      renderSequentialResult(data);
      message.textContent = `La probabilidad pasó de ${pct(data.prior)} a ${pct(data.final)} después de ${data.steps.length} evidencias.`;
      message.className = 'form-message success';
      state.seqRan = true;
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
      toast(error.message, 'error');
    } finally {
      setBusy(button, false);
    }
  }

  function renderSequentialResult(data) {
    const risk = data.final_risk;
    const tag = $('seqFinalTag');
    tag.className = `tag is-${risk === 'Alto' ? 'high' : risk === 'Moderado' ? 'medium' : 'low'}`;
    tag.textContent = `Riesgo ${risk}`;

    $('seqSteps').innerHTML = data.steps
      .map(
        (step) => `<div class="seq-step">
          <span class="step-num">${String(step.step).padStart(2, '0')}</span>
          <span class="step-name"><strong>${escapeHtml(step.name)}</strong><small>LR ${fmt(step.likelihood_ratio)} · ${escapeHtml(step.strength)}</small></span>
          <span class="step-value"><b>${pct(step.posterior)}</b><small>${fmt(step.prior_before)}% → ${fmt(step.posterior)}%</small></span>
        </div>`
      )
      .join('');

    const empty = $('seqChartEmpty');
    if (empty) empty.hidden = true;
    const labels = ['Inicial', ...data.steps.map((step) => `E${step.step}`)];
    const values = [data.prior, ...data.steps.map((step) => step.posterior)];
    const pointColors = values.map((value) => colorForValue(value));
    const thresholdLines = [
      {
        label: 'Umbral medio',
        data: labels.map(() => data.threshold_medium),
        borderColor: 'rgba(243,186,106,.35)',
        borderWidth: 1,
        borderDash: [4, 4],
        pointRadius: 0,
        fill: false,
      },
      {
        label: 'Umbral alto',
        data: labels.map(() => data.threshold_high),
        borderColor: 'rgba(255,127,159,.32)',
        borderWidth: 1,
        borderDash: [4, 4],
        pointRadius: 0,
        fill: false,
      },
    ];
    makeChart('seqChart', {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Probabilidad posterior',
            data: values,
            borderColor: COLORS.accent,
            borderWidth: 1.8,
            backgroundColor: purpleFill,
            fill: true,
            tension: 0.3,
            pointRadius: 4,
            pointHoverRadius: 6,
            pointBackgroundColor: pointColors,
            pointBorderColor: '#17121f',
            pointBorderWidth: 2,
          },
          ...thresholdLines,
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: { grid: { display: false }, border: { display: false }, ticks: { font: { size: 8 }, color: COLORS.tick } },
          y: {
            min: 0,
            max: 100,
            grid: { color: COLORS.grid },
            border: { display: false },
            ticks: { font: { size: 8 }, color: COLORS.tick, callback: (value) => `${value}%` },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            filter: (item) => item.dataset.label === 'Probabilidad posterior',
            callbacks: {
              title: (items) => {
                const index = items[0].dataIndex;
                return index === 0 ? 'Probabilidad inicial' : `${data.steps[index - 1].step}. ${data.steps[index - 1].name}`;
              },
              label: (context) => `P(S|E): ${fmt(context.parsed.y)}%`,
              afterLabel: (context) => {
                const index = context.dataIndex;
                if (index === 0) return 'Prior antes de la evidencia';
                const step = data.steps[index - 1];
                return `LR ${fmt(step.likelihood_ratio)} · ${step.strength}`;
              },
            },
          },
        },
      },
    });
  }

  // -----------------------------------------------------------------------
  // Distribuciones y combinatoria
  // -----------------------------------------------------------------------
  function setDistributionKind(kind) {
    state.distKind = kind;
    $$('#distTabs button').forEach((button) => button.classList.toggle('is-active', button.dataset.dist === kind));
    $('binomialFields').classList.toggle('is-hidden', kind !== 'binomial');
    $('poissonFields').classList.toggle('is-hidden', kind !== 'poisson');
    const binomial = kind === 'binomial';
    $('distTitle').textContent = binomial ? 'Distribución binomial' : 'Distribución de Poisson';
    $('distDescription').textContent = binomial
      ? 'Número de éxitos en n ensayos independientes con probabilidad p.'
      : 'Número de eventos raros en un intervalo, con una tasa media λ.';
    $('distKindTag').textContent = binomial ? 'Binomial' : 'Poisson';
    runDistribution();
  }

  async function runDistribution() {
    const message = $('distMessage');
    const button = $('distRun');
    const binomial = state.distKind === 'binomial';
    const payload = binomial
      ? {
          kind: 'binomial',
          n: Number($('binomN').value),
          p: Number($('binomP').value),
          k: Number($('binomK').value),
        }
      : {
          kind: 'poisson',
          lambda: Number($('poissonLambda').value),
          k: Number($('poissonK').value),
        };
    setBusy(button, true, 'Calculando…');
    message.textContent = 'Calculando probabilidades…';
    message.className = 'form-message';
    try {
      const data = await api('/api/distribution', { method: 'POST', body: payload });
      renderDistribution(data);
      message.textContent = `Distribución ${data.label} calculada.`;
      message.className = 'form-message success';
      state.distLoaded = true;
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
      toast(error.message, 'error');
    } finally {
      setBusy(button, false);
    }
  }

  function renderDistribution(data) {
    $('distLabel').textContent = data.label;
    $('distKindTag').textContent = data.kind === 'binomial' ? 'Binomial' : 'Poisson';
    $('distChartTitle').textContent = `P(X = k) · ${data.label}`;
    const range = data.expected_range || [0, 0];
    const metrics = [
      { label: 'Media μ', value: fmt(data.mean), detail: 'valor esperado', tone: 'accent' },
      { label: 'Varianza σ²', value: fmt(data.variance), detail: 'dispersión al cuadrado' },
      { label: 'Desviación σ', value: fmt(data.stdev), detail: 'dispersión típica' },
      { label: 'Moda', value: fmtInt(data.mode), detail: 'valor más probable' },
      { label: 'P(X = k)', value: pct(data.p_at_k), detail: 'masa puntual' },
      { label: 'P(X ≤ k)', value: pct(data.cdf), detail: 'probabilidad acumulada' },
      { label: 'P(X > k)', value: pct(data.sf), detail: 'cola superior' },
      { label: 'Rango μ ± σ', value: `${fmt1(range[0])}–${fmt1(range[1])}`, detail: 'zona típica' },
    ];
    $('distMetrics').innerHTML = metrics
      .map(
        (metric) => `<div class="metric ${metric.tone || ''}">
          <small>${metric.label}</small>
          <strong>${metric.value}</strong>
          <span>${metric.detail}</span>
        </div>`
      )
      .join('');
    $('distNote').innerHTML =
      data.kind === 'binomial'
        ? `Media = n·p = <strong>${fmt(data.mean)}</strong> · Varianza = n·p·(1−p) = <strong>${fmt(data.variance)}</strong>. La masa P(X = k) es la altura de una barra; P(X ≤ k) acumula todas las barras hasta k.`
        : `En Poisson, media y varianza coinciden: μ = σ² = λ = <strong>${fmt(data.mean)}</strong>. La cola P(X > k) mide cuán raro es superar el umbral elegido.`;

    const empty = $('distChartEmpty');
    if (empty) empty.hidden = true;
    const labels = data.labels;
    const background = labels.map((label) => (label === data.k ? 'rgba(222,208,255,.95)' : 'rgba(183,140,255,.42)'));
    const border = labels.map((label) => (label === data.k ? 'rgba(255,255,255,.9)' : 'rgba(183,140,255,.65)'));
    makeChart('distChart', {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'P(X = k)',
            data: data.pmf,
            backgroundColor: background,
            borderColor: border,
            borderWidth: 1,
            borderRadius: 3,
            barPercentage: 0.82,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            grid: { display: false },
            border: { display: false },
            ticks: { maxTicksLimit: 18, font: { size: 8 }, color: COLORS.tick },
            title: { display: true, text: 'Valor de X', font: { size: 8 }, color: 'rgba(255,255,255,.3)' },
          },
          y: {
            beginAtZero: true,
            grid: { color: COLORS.grid },
            border: { display: false },
            ticks: { font: { size: 8 }, color: COLORS.tick, callback: (value) => `${value}%` },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => `X = ${items[0].label}`,
              label: (context) => `P(X = ${context.label}): ${fmt(context.parsed.y)}%`,
              afterLabel: (context) => {
                const cumulative = data.pmf.slice(0, context.dataIndex + 1).reduce((sum, value) => sum + value, 0);
                return `P(X ≤ ${context.label}): ${fmt(cumulative)}%`;
              },
            },
          },
        },
      },
    });
  }

  async function runCombinatorics() {
    const message = $('combMessage');
    const button = $('combRun');
    setBusy(button, true, 'Calculando…');
    try {
      const data = await api('/api/combinatorics', {
        method: 'POST',
        body: { n: Number($('combN').value), r: Number($('combR').value) },
      });
      renderCombinatorics(data);
      message.textContent = `P(${data.n},${data.r}) = ${fmtInt(data.permutations)} · C(${data.n},${data.r}) = ${fmtInt(data.combinations)}.`;
      message.className = 'form-message success';
      state.combLoaded = true;
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
      toast(error.message, 'error');
    } finally {
      setBusy(button, false);
    }
  }

  function renderCombinatorics(data) {
    const tiles = [
      ['Permutaciones P(n,r)', data.permutations, 'importa el orden'],
      ['Combinaciones C(n,r)', data.combinations, 'no importa el orden'],
      ['Con repetición nʳ', data.permutations_with_repetition, 'orden + repetición'],
      ['n!', data.factorial_n, 'ordenar todo'],
    ];
    $('comboResults').innerHTML = tiles
      .map(
        ([label, value, note]) => `<div><small>${label}</small><strong>${fmtInt(value)}</strong><span>${note}</span></div>`
      )
      .join('');
  }

  function updateEvents() {
    const a = Number($('eventA').value);
    const b = Number($('eventB').value);
    const conditionalField = $('eventConditionalField');
    const dependent = state.eventMode === 'dependent';
    conditionalField.classList.toggle('is-hidden', !dependent);
    const ba = Number($('eventBA').value);
    const valid = Number.isFinite(a) && Number.isFinite(b) && a >= 0 && a <= 100 && b >= 0 && b <= 100;
    const validDependent = !dependent || (Number.isFinite(ba) && ba >= 0 && ba <= 100);
    if (!valid || !validDependent) {
      $('eventResults').innerHTML = ['P(A ∩ B)', 'P(A ∪ B)', 'P(A | B)']
        .map((label) => `<div><small>${label}</small><strong>—</strong><span>completa los valores</span></div>`)
        .join('');
      return;
    }
    const intersection = dependent ? (a * ba) / 100 : (a * b) / 100;
    const union = a + b - intersection;
    const conditional = b > 0 ? (intersection / b) * 100 : null;
    const results = [
      ['P(A ∩ B)', pct(intersection), 'ambos eventos'],
      ['P(A ∪ B)', pct(union), 'al menos uno'],
      ['P(A | B)', conditional === null ? '—' : pct(conditional), 'dado que ocurrió B'],
    ];
    $('eventResults').innerHTML = results
      .map(([label, value, note]) => `<div><small>${label}</small><strong>${value}</strong><span>${note}</span></div>`)
      .join('');
    $('eventFormula').textContent = dependent
      ? 'P(A ∩ B) = P(A) · P(B|A); la unión resta la intersección para no contarla dos veces.'
      : 'P(A ∩ B) = P(A) · P(B) para eventos independientes; la unión resta la intersección.';
  }

  // -----------------------------------------------------------------------
  // Historial y estadística descriptiva
  // -----------------------------------------------------------------------
  async function loadHistory(limit = 50) {
    try {
      const data = await api(`/api/history?limit=${limit}`);
      state.history = data.history || [];
      state.stats = data.stats;
      refreshDataViews();
    } catch (error) {
      toast(error.message, 'error');
      if (state.view === 'dashboard') {
        $('dashRecent').innerHTML = '<div class="watch-empty"><p>No se pudo cargar el historial. Revisa la conexión con la base de datos.</p></div>';
      }
    }
  }

  function renderHistory() {
    if (!state.stats) return;
    renderHistoryStats();
    renderHistoryCharts();
    renderHistoryTable();
  }

  function renderHistoryStats() {
    const stats = state.stats;
    const ci = stats.high_risk_ci;
    const slope = stats.trend_slope;
    const cards = [
      { label: 'Registros', value: fmtInt(stats.count), detail: 'en el historial visible', tone: 'accent' },
      { label: 'Media', value: pct(stats.average), detail: 'promedio posterior' },
      { label: 'Mediana', value: pct(stats.median), detail: 'percentil 50' },
      { label: 'Desv. estándar', value: pct(stats.stdev), detail: 'dispersión de los resultados' },
      {
        label: 'IC 95% · alto',
        value: `${fmt1(ci.low)}–${fmt1(ci.high)}%`,
        detail: 'proporción de alto riesgo (Wilson)',
        tone: 'warn',
        small: true,
      },
      {
        label: 'Tendencia',
        value: `${slope >= 0 ? '+' : ''}${fmt1(slope)} pts`,
        detail: stats.trend_label,
        tone: slope > 0.25 ? 'bad' : slope < -0.25 ? 'good' : '',
      },
    ];
    $('historyStats').innerHTML = cards
      .map(
        (card) => `<div class="stat-card ${card.tone || ''}">
          <small>${card.label}</small>
          <strong class="${card.small ? 'sm' : ''}">${card.value}</strong>
          <span>${card.detail}</span>
        </div>`
      )
      .join('');
    $('historyTotalTag').textContent = `${fmtInt(stats.count)} registros`;
  }

  function renderHistoryCharts() {
    const donutEmpty = $('historyDonutEmpty');
    const histogramEmpty = $('historyHistogramEmpty');
    if (!state.history.length) {
      destroyChart('historyDonut');
      destroyChart('historyHistogram');
      if (donutEmpty) donutEmpty.hidden = false;
      if (histogramEmpty) histogramEmpty.hidden = false;
      return;
    }
    if (donutEmpty) donutEmpty.hidden = true;
    if (histogramEmpty) histogramEmpty.hidden = true;
    const counts = state.stats.risk_counts;
    makeChart('historyDonut', {
      type: 'doughnut',
      data: {
        labels: ['Bajo', 'Moderado', 'Alto'],
        datasets: [
          {
            data: [counts.Bajo, counts.Moderado, counts.Alto],
            backgroundColor: ['rgba(99,214,160,.82)', 'rgba(243,186,106,.86)', 'rgba(255,127,159,.86)'],
            borderColor: 'rgba(16,13,22,.9)',
            borderWidth: 2,
            hoverOffset: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '68%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: { color: 'rgba(255,255,255,.5)', font: { size: 8 }, padding: 9, usePointStyle: true, boxWidth: 5, boxHeight: 5 },
          },
          tooltip: {
            callbacks: {
              label: (context) => {
                const total = context.dataset.data.reduce((sum, value) => sum + value, 0);
                return `${context.label}: ${fmtInt(context.parsed)} (${pct(total ? (context.parsed / total) * 100 : 0)})`;
              },
            },
          },
        },
      },
    });
    const labels = ['0–20', '20–40', '40–60', '60–80', '80–100'];
    const colors = [
      'rgba(99,214,160,.72)',
      'rgba(243,186,106,.72)',
      'rgba(243,186,106,.86)',
      'rgba(255,127,159,.72)',
      'rgba(255,127,159,.9)',
    ];
    makeChart('historyHistogram', {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Análisis',
            data: state.stats.buckets,
            backgroundColor: colors,
            borderRadius: 4,
            barPercentage: 0.72,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false }, border: { display: false }, ticks: { font: { size: 8 }, color: COLORS.tick } },
          y: {
            beginAtZero: true,
            grid: { color: COLORS.grid },
            border: { display: false },
            ticks: { precision: 0, font: { size: 8 }, color: COLORS.tick },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              title: (items) => `Resultados ${items[0].label}%`,
              label: (context) => `${fmtInt(context.parsed.y)} análisis`,
            },
          },
        },
      },
    });
  }

  function renderHistoryTable() {
    const body = $('historyBody');
    if (!body) return;
    const query = $('historySearch').value.trim().toLowerCase();
    const filter = $('historyRiskFilter').value;
    const rows = state.history.filter((row) => {
      const matchesRisk = filter === 'all' || row.risk_level === filter;
      const matchesQuery = !query || `${row.case_name} ${row.evidence}`.toLowerCase().includes(query);
      return matchesRisk && matchesQuery;
    });
    if (!state.history.length) {
      body.innerHTML = `<tr><td colspan="8" class="table-empty">Aún no hay análisis guardados.<br><button class="btn btn-small btn-ghost" type="button" data-action="seed"><svg class="icon"><use href="#i-sparkles"/></svg> Cargar demostración</button></td></tr>`;
      $('historyFoot').textContent = '0 registros · MySQL o SQLite disponible como almacenamiento.';
      return;
    }
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="8" class="table-empty">No hay registros que coincidan con el filtro.</td></tr>';
    } else {
      body.innerHTML = rows
        .map(
          (row) => `<tr>
            <td>${escapeHtml(row.created_at)}</td>
            <td class="case-cell" title="${escapeHtml(row.evidence)}">${escapeHtml(row.case_name)}</td>
            <td class="num">${fmt1(row.prior)}%</td>
            <td class="num">${fmt1(row.likelihood_suspicious)}%</td>
            <td class="num">${fmt1(row.likelihood_legitimate)}%</td>
            <td class="num"><strong style="color:${riskColor(row.risk_level)}">${pct(row.result)}</strong></td>
            <td><span class="risk-pill ${riskClass(row.risk_level)}">${escapeHtml(row.risk_level)}</span></td>
            <td><button class="row-action" type="button" data-reanalyze="${row.id}" title="Cargar este caso en el analizador" aria-label="Reanalizar ${escapeHtml(row.case_name)}"><svg class="icon"><use href="#i-refresh"/></svg></button></td>
          </tr>`
        )
        .join('');
    }
    $('historyFoot').textContent = `Mostrando ${fmtInt(rows.length)} de ${fmtInt(state.history.length)} registros · Umbrales actuales: ${fmt1(state.settings.thresholdMedium)}% / ${fmt1(state.settings.thresholdHigh)}%.`;
  }

  // -----------------------------------------------------------------------
  // Estado de la base de datos y configuración
  // -----------------------------------------------------------------------
  async function loadHealth() {
    try {
      state.health = await api('/api/health');
    } catch {
      state.health = null;
    }
    renderHealth();
  }

  function renderHealth() {
    const chip = $('dbChip');
    const chipText = $('dbChipText');
    const health = state.health;
    if (!health) {
      if (chip) {
        chip.className = 'db-chip error';
        chip.title = 'No se pudo consultar el estado de la base de datos.';
      }
      if (chipText) chipText.textContent = 'Sin conexión';
      if ($('dashBackend')) $('dashBackend').textContent = 'Base de datos no disponible';
      if ($('backendName')) $('backendName').textContent = 'Sin conexión';
      if ($('backendDetail')) $('backendDetail').textContent = 'No se pudo consultar el estado del almacenamiento.';
      if ($('backendTag')) $('backendTag').textContent = '—';
      return;
    }
    const label = health.backend === 'mysql' ? 'MySQL conectado' : 'SQLite local';
    const healthy = health.status === 'ok';
    if (chip) {
      chip.className = `db-chip ${healthy ? 'ok' : 'error'}`;
      chip.title = health.detail || label;
    }
    if (chipText) chipText.textContent = healthy ? label : 'Base con errores';
    if ($('dashBackend')) $('dashBackend').textContent = `${label} · ${fmtInt(health.count)} registros`;
    if ($('backendName')) $('backendName').textContent = label;
    if ($('backendDetail')) $('backendDetail').textContent = health.status === 'ok' ? health.detail : health.status;
    if ($('backendTag')) $('backendTag').textContent = health.backend === 'mysql' ? 'MySQL' : 'SQLite';
    if ($('settingsCount')) $('settingsCount').textContent = `${fmtInt(health.count)} registros`;
  }

  function renderSettings() {
    if (!state.settings) return;
    $('settingsName').value = state.settings.name;
    $('settingsRole').value = state.settings.role;
    $('settingsEmail').value = state.settings.email;
    $('thresholdMedium').value = state.settings.thresholdMedium;
    $('thresholdHigh').value = state.settings.thresholdHigh;
    updateThresholdLabels();
    $('settingsCount').textContent = `${fmtInt(state.health ? state.health.count : state.history.length)} registros`;
    renderHealth();
  }

  function updateThresholdLabels() {
    const medium = Number($('thresholdMedium').value);
    const high = Number($('thresholdHigh').value);
    $('thresholdMediumValue').textContent = `${medium}%`;
    $('thresholdHighValue').textContent = `${high}%`;
    $('thresholdTag').textContent = `${medium}% / ${high}%`;
  }

  function enforceThresholds(source) {
    const medium = $('thresholdMedium');
    const high = $('thresholdHigh');
    if (Number(medium.value) >= Number(high.value)) {
      if (source === 'medium') high.value = String(Math.min(90, Number(medium.value) + 1));
      else medium.value = String(Math.max(5, Number(high.value) - 1));
    }
    updateThresholdLabels();
  }

  function refreshDataViews() {
    updateAlerts();
    if (state.view === 'dashboard') renderDashboard();
    else if (state.view === 'history') renderHistory();
    if ($('settingsCount')) {
      $('settingsCount').textContent = `${fmtInt(state.health ? state.health.count : state.history.length)} registros`;
    }
  }

  async function seedDemo() {
    try {
      const data = await api('/api/seed', { method: 'POST' });
      state.history = data.history || state.history;
      state.stats = data.stats || state.stats;
      if (data.created && state.health) state.health.count = state.history.length;
      refreshDataViews();
      renderHealth();
      toast(data.created ? 'Datos de demostración cargados.' : data.message, data.created ? 'success' : 'info');
    } catch (error) {
      toast(error.message, 'error');
    }
  }

  async function clearHistory() {
    if (!state.history.length) {
      toast('El historial ya está vacío.', 'info');
      return;
    }
    const confirmed = window.confirm('¿Borrar todos los análisis guardados? Esta acción no se puede deshacer.');
    if (!confirmed) return;
    try {
      const data = await api('/api/history', { method: 'DELETE' });
      state.history = data.history || [];
      state.stats = data.stats;
      if (state.health) state.health.count = 0;
      refreshDataViews();
      renderHealth();
      toast('Historial borrado.', 'info');
    } catch (error) {
      toast(error.message, 'error');
    }
  }

  function saveProfile() {
    const message = $('profileMessage');
    const name = $('settingsName').value.trim();
    if (!name) {
      message.textContent = 'El nombre no puede estar vacío.';
      message.className = 'form-message error';
      return;
    }
    state.settings.name = name;
    state.settings.role = $('settingsRole').value.trim() || DEFAULT_SETTINGS.role;
    state.settings.email = $('settingsEmail').value.trim() || DEFAULT_SETTINGS.email;
    persistSettings();
    applyProfile();
    renderHeader();
    message.textContent = 'Perfil guardado en este navegador.';
    message.className = 'form-message success';
    toast('Perfil actualizado.', 'success');
  }

  function saveThresholds() {
    const message = $('thresholdMessage');
    const medium = Number($('thresholdMedium').value);
    const high = Number($('thresholdHigh').value);
    if (!(medium >= 1 && high > medium && high <= 100)) {
      message.textContent = 'Los umbrales deben cumplir 0 < medio < alto ≤ 100.';
      message.className = 'form-message error';
      return;
    }
    state.settings.thresholdMedium = medium;
    state.settings.thresholdHigh = high;
    persistSettings();
    updateThresholdLabels();
    updatePreview();
    message.textContent = 'Umbrales guardados. Se aplicarán a los nuevos análisis y a la actualización secuencial.';
    message.className = 'form-message success';
    toast('Umbrales de riesgo actualizados.', 'success');
  }

  // -----------------------------------------------------------------------
  // Eventos de la interfaz
  // -----------------------------------------------------------------------
  function bindEvents() {
    document.addEventListener('click', (event) => {
      const viewButton = event.target.closest('[data-view], [data-view-link]');
      if (viewButton) {
        event.preventDefault();
        setView(viewButton.dataset.view || viewButton.dataset.viewLink);
        return;
      }
      const seedButton = event.target.closest('[data-action="seed"]');
      if (seedButton) {
        event.preventDefault();
        seedDemo();
      }
    });

    $('alertsBtn').addEventListener('click', (event) => {
      event.stopPropagation();
      const popover = $('alertsPopover');
      const willOpen = popover.hidden;
      popover.hidden = !willOpen;
      $('alertsBtn').setAttribute('aria-expanded', String(willOpen));
    });

    $('alertsList').addEventListener('click', (event) => {
      const button = event.target.closest('[data-alert-id]');
      if (!button) return;
      const row = state.history.find((item) => String(item.id) === button.dataset.alertId);
      hideAlerts();
      fillFromHistory(row);
    });

    $('globalSearch').addEventListener('input', (event) => renderSearch(event.target.value));
    $('globalSearch').addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        const first = $('searchResults').querySelector('button');
        if (first) first.click();
      }
      if (event.key === 'Escape') {
        hideSearch();
        event.target.blur();
      }
    });
    $('searchResults').addEventListener('click', (event) => {
      const caseButton = event.target.closest('[data-search-case]');
      if (caseButton) {
        const index = Number(caseButton.dataset.searchCase);
        $('globalSearch').value = '';
        hideSearch();
        setView('analysis');
        selectCase(index);
        return;
      }
      const historyButton = event.target.closest('[data-search-history]');
      if (historyButton) {
        const row = state.history.find((item) => String(item.id) === historyButton.dataset.searchHistory);
        $('globalSearch').value = '';
        hideSearch();
        fillFromHistory(row);
      }
    });

    $('dashRiskFilter').addEventListener('click', (event) => {
      const chip = event.target.closest('[data-risk]');
      if (!chip) return;
      state.dashRisk = chip.dataset.risk;
      $$('#dashRiskFilter .chip').forEach((item) => item.classList.toggle('is-active', item === chip));
      renderRecent();
    });

    $('dashRange').addEventListener('click', (event) => {
      const button = event.target.closest('[data-range]');
      if (!button) return;
      state.dashRange = Number(button.dataset.range);
      $$('#dashRange button').forEach((item) => item.classList.toggle('is-active', item === button));
      renderDashboardChart();
    });

    $('dashRecent').addEventListener('click', (event) => {
      const button = event.target.closest('[data-watch-id]');
      if (!button) return;
      const row = state.history.find((item) => String(item.id) === button.dataset.watchId);
      fillFromHistory(row);
    });

    $('dashRefresh').addEventListener('click', async () => {
      const results = await Promise.allSettled([loadHealth(), loadHistory()]);
      if (results[1].status === 'fulfilled') toast('Panel actualizado.', 'info');
    });

    $('caseCards').addEventListener('click', (event) => {
      const card = event.target.closest('[data-case-index]');
      if (!card) return;
      selectCase(Number(card.dataset.caseIndex));
    });

    $('analysisForm').addEventListener('submit', saveAnalysis);
    $('analysisForm').addEventListener('input', updatePreview);
    $('resetCase').addEventListener('click', () => {
      if (state.lastFill) fillForm(state.lastFill);
      else selectCase(state.caseIndex || 0);
    });

    $('simRun').addEventListener('click', runSimulation);
    $('seqRun').addEventListener('click', runSequential);
    $('addEvidence').addEventListener('click', addSeqEvidence);
    $('seqEvidenceList').addEventListener('click', (event) => {
      const button = event.target.closest('[data-remove-seq]');
      if (button) removeSeqEvidence(Number(button.dataset.removeSeq));
    });

    $('distTabs').addEventListener('click', (event) => {
      const button = event.target.closest('[data-dist]');
      if (button) setDistributionKind(button.dataset.dist);
    });
    $('distRun').addEventListener('click', runDistribution);
    $('combRun').addEventListener('click', runCombinatorics);
    $('eventMode').addEventListener('click', (event) => {
      const button = event.target.closest('[data-mode]');
      if (!button) return;
      state.eventMode = button.dataset.mode;
      $$('#eventMode button').forEach((item) => item.classList.toggle('is-active', item === button));
      updateEvents();
    });
    ['eventA', 'eventB', 'eventBA'].forEach((id) => {
      $(id).addEventListener('input', updateEvents);
    });

    $('historySearch').addEventListener('input', renderHistoryTable);
    $('historyRiskFilter').addEventListener('change', renderHistoryTable);
    $('historyClear').addEventListener('click', clearHistory);
    $('historyBody').addEventListener('click', (event) => {
      const button = event.target.closest('[data-reanalyze]');
      if (!button) return;
      const row = state.history.find((item) => String(item.id) === button.dataset.reanalyze);
      fillFromHistory(row);
    });

    $('saveProfile').addEventListener('click', saveProfile);
    $('saveThresholds').addEventListener('click', saveThresholds);
    $('thresholdMedium').addEventListener('input', () => enforceThresholds('medium'));
    $('thresholdHigh').addEventListener('input', () => enforceThresholds('high'));
    $('settingsClear').addEventListener('click', clearHistory);
    $('refreshBackend').addEventListener('click', async () => {
      const button = $('refreshBackend');
      setBusy(button, true, 'Comprobando…');
      await loadHealth();
      setBusy(button, false);
      if (state.health) toast(`Base de datos: ${state.health.backend_label}.`, 'info');
      else toast('No se pudo comprobar la base de datos.', 'error');
    });

    $('copyCommands').addEventListener('click', async () => {
      const code = document.querySelector('.code-block code');
      if (!code) return;
      try {
        await navigator.clipboard.writeText(code.textContent);
        toast('Comandos copiados al portapapeles.', 'success');
      } catch {
        toast('No se pudo copiar. Selecciona el texto manualmente.', 'error');
      }
    });

    document.addEventListener('click', (event) => {
      if (!event.target.closest('.ask-wrap')) hideSearch();
      if (!event.target.closest('.alerts-wrap')) hideAlerts();
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        hideSearch();
        hideAlerts();
      }
    });
  }

  // -----------------------------------------------------------------------
  // Arranque
  // -----------------------------------------------------------------------
  function init() {
    setupCharts();
    bindEvents();
    applyProfile();
    renderCases();
    selectCase(0);
    renderSeqList();
    updateEvents();
    updateThresholdLabels();
    setView('dashboard');
    loadHealth();
    loadHistory();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
