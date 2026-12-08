'use strict';
const $ = (s) => document.querySelector(s);
const root = document.querySelector('.viz-root');
const cssVar = (n) => getComputedStyle(root).getPropertyValue(n).trim();
const NS = 'http://www.w3.org/2000/svg';
const nf1 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1, minimumFractionDigits: 1 });
const nf0 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
const tFmt = {
  hm: new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' }),
  dm: new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' }),
  dmhm: new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }),
  full: new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }),
};
const TARGET_ORDER = ['router', 'isp', 'cloudflare', 'google'];
// Latency thresholds (ms): green up to good, red from bad.
const LIM = { lan: { good: 5, bad: 20 }, isp: { good: 10, bad: 40 }, internet: { good: 60, bad: 150 }, service: { good: 120, bad: 250 } };
const LAT_TARGETS = [
  { id: 'router', title: 'Raspberry Pi → Router', note: 'Wired local network', lim: LIM.lan },
  { id: 'isp', title: 'Router → ISP', note: 'First hop outside the home', lim: LIM.isp },
  { id: 'cloudflare', title: 'Internet · Cloudflare', note: '1.1.1.1', lim: LIM.internet },
  { id: 'google', title: 'Internet · Google', note: '8.8.8.8', lim: LIM.internet },
];
const ICONS = {
  house: '<path d="M3 11l9-7 9 7"/><path d="M5.5 9.5V20h13V9.5"/><path d="M10 20v-5h4v5"/>',
  router: '<rect x="3" y="13" width="18" height="6" rx="1.5"/><path d="M7 16h.01M10 16h.01M13 16h.01"/><path d="M8.5 9.5a5 5 0 0 1 7 0M10.6 11.6a2 2 0 0 1 2.8 0M6.3 7.3a8 8 0 0 1 11.4 0"/>',
  building: '<rect x="6" y="3" width="12" height="18" rx="1"/><path d="M9 7h2M13 7h2M9 11h2M13 11h2M9 15h2M13 15h2M11 21v-3h2v3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
};

let range = 'live';
let snap = null;
let liveData = null;
let histData = null;
let lastMsg = 0;
const missingLogos = new Set();  // site ids whose logo failed to load: not requested again

// ------------------------------------------------------------ formatting
const mbps = (bps) => (bps == null ? null : bps / 1e6);
function fmtNum(v) {
  if (v == null || !isFinite(v)) return '–';
  return Math.abs(v) < 10 ? nf1.format(v) : nf0.format(v);
}
function fmtBytes(b) {
  if (b == null) return '–';
  if (b < 1e9) return nf0.format(b / 1e6) + ' MB';
  return (b < 1e11 ? nf1.format(b / 1e9) : nf0.format(b / 1e9)) + ' GB';
}
// Measured server; if a Mac app uses it: when it was seen and that connection's latency according to macOS.
function svcSub(p) {
  const o = p.observed;
  let s = o ? `${o.ip} · in use ${Date.now() / 1000 - o.seen < 60 ? 'now' : fmtAgo(Date.now() / 1000 - o.seen)}` : (p.host || '');
  if (o && o.rtt_mac != null) s += ` · app ${fmtMs(o.rtt_mac)}`;
  if (p.via) s += ` · ${p.via}`;
  if (p.avg24 != null) s += ` · 24 h: ${fmtMs(p.avg24)}`;
  return s;
}
function fmtAgo(sec) {
  if (sec < 60) return `${Math.max(0, Math.round(sec))} s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
  return `${Math.round(sec / 3600)} h ago`;
}
function fmtDur(sec) {
  sec = Math.round(sec);
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}
function el(tag, attrs = {}, text) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, v);
  if (text != null) n.textContent = text;
  return n;
}
function h(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

// ------------------------------------------------------------ hop health
const nowS = () => Date.now() / 1000;
function assess(pts, since, lim) {
  const w = pts.filter((p) => p[0] >= since);
  if (!w.length) return 'unknown';
  const ok = w.filter((p) => p[1] != null).map((p) => p[1]);
  const loss = 1 - ok.length / w.length;
  if (!ok.length || loss > 0.2) return 'bad';
  const avg = ok.reduce((a, b) => a + b, 0) / ok.length;
  if (avg > lim.bad) return 'bad';
  if (avg > lim.good || loss > 0.03) return 'fair';
  return 'good';
}
function recentAvg(pts, secs) {
  const ok = pts.filter((p) => p[0] >= nowS() - secs && p[1] != null).map((p) => p[1]);
  return ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : null;
}
function segHistory(pts, lim, n = 20, span = 300) {
  const t0 = nowS() - span, w = span / n;
  return Array.from({ length: n }, (_, i) => {
    const a = t0 + i * w;
    const sl = pts.filter((p) => p[0] >= a && p[0] < a + w);
    return sl.length ? assess(sl, a, lim) : 'unknown';
  });
}
const fmtMs = (v) => (v == null ? '–' : `${fmtNum(v)} ms`);
const HEALTH_COLOR = { good: '--good', fair: '--warning', bad: '--critical' };

// Vertical gradient by value for latency lines: green, yellow and red by threshold.
let gradSeq = 0;
function valueGradient(defs, lim, y0, yTop, top) {
  const id = `vg${++gradSeq}`;
  const g = el('linearGradient', { id, gradientUnits: 'userSpaceOnUse', x1: 0, x2: 0, y1: y0, y2: yTop });
  const gs = Math.min(1, lim.good / top), bs = Math.min(1, lim.bad / top);
  const stops = gs >= 1 ? [[0, '--good'], [1, '--good']]
    : [[0, '--good'], [gs, '--good'], [Math.min(1, (gs + bs) / 2), '--warning'], [bs, '--critical'], [1, '--critical']];
  for (const [o, v] of stops) g.append(el('stop', { offset: o, 'stop-color': cssVar(v) }));
  defs.append(g);
  return `url(#${id})`;
}

// ------------------------------------------------------------ scales
function niceTicks(max, count = 4) {
  if (!(max > 0)) max = 1;
  const raw = max / count;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((m) => m * mag).find((s) => s >= raw);
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(+v.toFixed(6));
  const dec = Math.max(0, Math.ceil(-Math.log10(step) + 1e-9) + (String(step / mag).includes('.') ? 1 : 0));
  const f = new Intl.NumberFormat('en-US', { maximumFractionDigits: dec });
  return { top, ticks, fmt: (v) => f.format(v) };
}
const TIME_STEPS = [60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 1209600, 2592000];
function timeTicks(x0, x1, maxTicks) {
  const span = x1 - x0;
  const step = TIME_STEPS.find((s) => span / s <= maxTicks) || 2592000;
  const tzOff = new Date(x0 * 1000).getTimezoneOffset() * 60;
  const ticks = [];
  let t = Math.ceil((x0 - tzOff) / step) * step + tzOff;
  if (step >= 2592000) { const d = new Date(x0 * 1000); d.setDate(1); d.setHours(0, 0, 0, 0); d.setMonth(d.getMonth() + 1); t = d / 1000; }
  while (t <= x1) {
    ticks.push(t);
    if (step >= 2592000) { const d = new Date(t * 1000); d.setMonth(d.getMonth() + 1); t = d / 1000; } else t += step;
  }
  const fmt = step >= 86400 ? tFmt.dm : tFmt.hm;
  return { ticks, fmt: (v) => fmt.format(new Date(v * 1000)) };
}

// ------------------------------------------------------------ tooltip
const tip = $('#tooltip');
function showTip(x, y, head, rows) {
  tip.replaceChildren();
  tip.append(h('div', 'tt-head', head));
  for (const r of rows) {
    const row = h('div', 'tt-row');
    const key = h('span', r.rect ? 'key-rect' : 'key-line');
    key.style.background = r.color;
    row.append(key, h('b', null, r.value), h('span', null, r.name));
    tip.append(row);
  }
  tip.hidden = false;
  const bw = tip.offsetWidth, bh = tip.offsetHeight;
  let left = x + 14, top = y - bh - 10;
  if (left + bw > window.innerWidth - 8) left = x - bw - 14;
  if (top < 8) top = y + 16;
  tip.style.left = `${Math.max(8, left)}px`;
  tip.style.top = `${top}px`;
}
const hideTip = () => { tip.hidden = true; };

// ------------------------------------------------------------ line chart
function lineChart(container, cfg) {
  container.replaceChildren();
  const { xs, series, x0, x1, gap, unit } = cfg;
  const W = container.clientWidth, H = container.clientHeight;
  const has = series.some((s) => s.ys.some((v) => v != null));
  if (!xs.length || !has) { container.append(h('div', 'empty', cfg.empty || 'No data in this range yet')); return; }
  const M = { l: 2, r: 62, t: 8, b: 20 };
  const iw = Math.max(10, W - M.l - M.r), ih = Math.max(10, H - M.t - M.b);
  let ymax = 0;
  for (const s of series) for (let i = 0; i < xs.length; i++) { const v = s.ys[i]; if (v != null && xs[i] >= x0 && v > ymax) ymax = v; }
  const { top, ticks, fmt: tickFmt } = niceTicks(Math.max(ymax * 1.08, cfg.minTop || 1), 2);
  const X = (t) => M.l + ((t - x0) / (x1 - x0 || 1)) * iw;
  const Y = (v) => M.t + ih - (Math.min(v, top) / top) * ih;
  const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', tabindex: '0',
    'aria-label': `${cfg.title}. Use the arrow keys to move through the values.` });
  const defs = el('defs');
  const clipId = `cl${++gradSeq}`;
  const clip = el('clipPath', { id: clipId });
  clip.append(el('rect', { x: M.l, y: M.t - 2, width: iw, height: ih + 2 }));
  defs.append(clip);
  svg.append(defs);
  // Dotted grid with labels on the right, inside the plot
  for (const t of ticks) {
    const base = t === 0;
    svg.append(el('line', { x1: M.l, x2: M.l + iw, y1: Y(t), y2: Y(t), stroke: base ? cssVar('--axis') : cssVar('--grid'),
      'stroke-width': 1, 'stroke-dasharray': base ? null : '1.5 3', 'shape-rendering': 'crispEdges' }));
    if (!base) svg.append(el('text', { x: W - 2, y: Y(t) + 4, 'text-anchor': 'end', class: 'axis-text' }, `${tickFmt(t)} ${unit}`));
  }
  const tt = timeTicks(x0, x1, Math.max(2, Math.floor(iw / 80)));
  for (const t of tt.ticks) {
    const px = X(t);
    if (px > M.l + 18 && px < M.l + iw - 18) svg.append(el('text', { x: px, y: H - 4, 'text-anchor': 'middle', class: 'axis-text' }, tt.fmt(t)));
  }

  const plot = el('g', { 'clip-path': `url(#${clipId})` });
  svg.append(plot);
  series.forEach((s) => {
    const color = cssVar(s.colorVar);
    const segs = [];
    let cur = [];
    for (let i = 0; i < xs.length; i++) {
      const v = s.ys[i];
      if (v == null || (i > 0 && xs[i] - xs[i - 1] > gap)) { if (cur.length) segs.push(cur); cur = []; }
      if (v != null) cur.push([X(xs[i]), Y(v)]);
    }
    if (cur.length) segs.push(cur);
    const d = segs.map((sg) => 'M' + (sg.length === 1 ? [sg[0], [sg[0][0] + 1, sg[0][1]]] : sg).map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join('L')).join('');
    if (s.area) {
      const id = `ag${++gradSeq}`;
      const g = el('linearGradient', { id, gradientUnits: 'userSpaceOnUse', x1: 0, x2: 0, y1: M.t, y2: M.t + ih });
      g.append(el('stop', { offset: 0, 'stop-color': color, 'stop-opacity': 0.42 }), el('stop', { offset: 1, 'stop-color': color, 'stop-opacity': 0.02 }));
      defs.append(g);
      const area = segs.map((sg) => `M${sg[0][0].toFixed(1)},${Y(0)}` + sg.map((p) => `L${p[0].toFixed(1)},${p[1].toFixed(1)}`).join('') + `L${sg[sg.length - 1][0].toFixed(1)},${Y(0)}Z`).join('');
      plot.append(el('path', { d: area, fill: `url(#${id})`, stroke: 'none' }));
    }
    const stroke = s.limits ? valueGradient(defs, s.limits, Y(0), Y(top), top) : color;
    plot.append(el('path', { d, fill: 'none', stroke, 'stroke-width': 1.5, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
    if (s.lossMarks) {
      for (let i = 0; i < xs.length; i++) if (s.ys[i] == null && xs[i] >= x0) plot.append(el('rect', { x: X(xs[i]) - 1, y: M.t + ih - 6, width: 2, height: 6, fill: cssVar('--critical') }));
    }
  });

  const cross = el('line', { y1: M.t, y2: M.t + ih, stroke: cssVar('--axis'), 'stroke-width': 1, visibility: 'hidden' });
  const dots = series.map((s) => el('circle', { r: 4, fill: cssVar(s.limits ? '--good' : s.colorVar), stroke: cssVar('--surface-1'), 'stroke-width': 2, visibility: 'hidden' }));
  svg.append(cross, ...dots);
  svg.append(el('rect', { x: M.l, y: 0, width: iw, height: H, fill: 'transparent' }));
  container.append(svg);

  if (series.length > 1) {
    const lg = h('div', 'legend');
    for (const s of series) { const sp = h('span'); const k = h('span', 'key-line'); k.style.background = cssVar(s.colorVar); sp.append(k, document.createTextNode(s.name)); lg.append(sp); }
    container.after(lg);
    container._legend = lg;
  }

  let idx = null;
  const show = (i, clientX, clientY) => {
    idx = Math.max(0, Math.min(xs.length - 1, i));
    const px = X(xs[idx]);
    cross.setAttribute('x1', px); cross.setAttribute('x2', px); cross.setAttribute('visibility', 'visible');
    const rows = [];
    series.forEach((s, k) => {
      const v = s.ys[idx];
      if (v == null) { dots[k].setAttribute('visibility', 'hidden'); }
      else { dots[k].setAttribute('cx', px); dots[k].setAttribute('cy', Y(v)); dots[k].setAttribute('visibility', 'visible'); }
      rows.push({ color: cssVar(s.limits ? '--good' : s.colorVar), name: s.name, value: v == null ? (s.lossMarks ? 'no reply' : 'no data') : `${fmtNum(v)} ${unit}` });
    });
    if (cfg.extraRows) rows.push(...cfg.extraRows(idx));
    const r = svg.getBoundingClientRect();
    showTip(clientX ?? r.left + (px / W) * r.width, clientY ?? r.top + M.t + 10, cfg.headFmt(xs[idx]), rows);
  };
  const nearest = (t) => { let lo = 0, hi = xs.length - 1; while (hi - lo > 1) { const m = (lo + hi) >> 1; if (xs[m] < t) lo = m; else hi = m; } return Math.abs(xs[lo] - t) <= Math.abs(xs[hi] - t) ? lo : hi; };
  svg.addEventListener('pointermove', (ev) => {
    const r = svg.getBoundingClientRect();
    const px = ((ev.clientX - r.left) / r.width) * W;
    show(nearest(x0 + ((px - M.l) / iw) * (x1 - x0)), ev.clientX, ev.clientY);
  });
  const hide = () => { cross.setAttribute('visibility', 'hidden'); dots.forEach((d) => d.setAttribute('visibility', 'hidden')); hideTip(); };
  svg.addEventListener('pointerleave', hide);
  svg.addEventListener('blur', hide);
  svg.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') { ev.preventDefault(); show((idx ?? xs.length - 1) + (ev.key === 'ArrowRight' ? 1 : -1)); }
    if (ev.key === 'Escape') hide();
  });
}

// Axis-less sparkline for the sites list.
function sparkline(pts, lim, span = 900) {
  const W = 110, H = 26, t0 = nowS() - span;
  const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, 'aria-hidden': 'true' });
  const w = pts.filter((p) => p[0] >= t0);
  const ok = w.filter((p) => p[1] != null).map((p) => p[1]);
  if (!ok.length) return svg;
  const top = niceTicks(Math.max(Math.max(...ok) * 1.1, lim.good / 3), 2).top;
  const X = (t) => ((t - t0) / span) * W, Y = (v) => H - 1 - (Math.min(v, top) / top) * (H - 2);
  const defs = el('defs'); svg.append(defs);
  let d = '', pen = false;
  for (const [t, v] of w) {
    if (v == null) { pen = false; svg.append(el('rect', { x: X(t) - 0.75, y: H - 5, width: 1.5, height: 5, fill: cssVar('--critical') })); continue; }
    d += `${pen ? 'L' : 'M'}${X(t).toFixed(1)},${Y(v).toFixed(1)}`; pen = true;
  }
  svg.append(el('path', { d, fill: 'none', stroke: valueGradient(defs, lim, H - 1, 1, top), 'stroke-width': 1.3, 'stroke-linejoin': 'round' }));
  return svg;
}

// ------------------------------------------------------------ bar chart
function barPath(x, y, w, hgt) {
  if (hgt <= 0) return '';
  const r = Math.min(4, w / 2, hgt);
  return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
}
function barChart(container, cfg) {
  container.replaceChildren();
  if (container._legend) { container._legend.remove(); container._legend = null; }
  const { labels, series, fmt, unit } = cfg;
  const W = container.clientWidth, H = container.clientHeight;
  const has = series.some((s) => s.ys.some((v) => v != null));
  if (!labels.length || !has) { container.append(h('div', 'empty', cfg.empty || 'No data in this range yet')); return; }
  const M = { l: 2, r: 54, t: 10, b: 22 };
  const iw = Math.max(10, W - M.l - M.r), ih = Math.max(10, H - M.t - M.b);
  let ymax = 0;
  for (const s of series) for (const v of s.ys) if (v != null && v > ymax) ymax = v;
  const { top, ticks, fmt: tickFmt } = niceTicks(Math.max(ymax * 1.05, cfg.minTop || 1), 2);
  const Y = (v) => M.t + ih - (v / top) * ih;
  const slot = iw / labels.length;
  const n = series.length;
  const bw = Math.max(1, Math.min(24, (slot * 0.7 - 2 * (n - 1)) / n));
  const svg = el('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', tabindex: '0', 'aria-label': `${cfg.title}. Use the arrow keys to move through the values.` });
  for (const t of ticks) {
    const base = t === 0;
    svg.append(el('line', { x1: M.l, x2: M.l + iw, y1: Y(t), y2: Y(t), stroke: base ? cssVar('--axis') : cssVar('--grid'),
      'stroke-width': 1, 'stroke-dasharray': base ? null : '1.5 3', 'shape-rendering': 'crispEdges' }));
    if (!base) svg.append(el('text', { x: W - 2, y: Y(t) + 4, 'text-anchor': 'end', class: 'axis-text' }, `${tickFmt(t)} ${unit}`));
  }
  const every = Math.max(1, Math.ceil(labels.length / Math.max(2, Math.floor(iw / 70))));
  const groups = [];
  labels.forEach((lab, i) => {
    const gx = M.l + i * slot + (slot - (bw * n + 2 * (n - 1))) / 2;
    const g = el('g');
    series.forEach((s, k) => {
      const v = s.ys[i];
      if (v == null || v <= 0) return;
      const y = Y(v);
      g.append(el('path', { d: barPath(gx + k * (bw + 2), y, bw, M.t + ih - y), fill: cssVar(s.colorVar) }));
    });
    svg.append(g);
    groups.push(g);
    if (i % every === 0) svg.append(el('text', { x: M.l + i * slot + slot / 2, y: H - 4, 'text-anchor': 'middle', class: 'axis-text' }, cfg.labelFmt(lab)));
  });
  let idx = null;
  const show = (i, cx, cy) => {
    idx = Math.max(0, Math.min(labels.length - 1, i));
    groups.forEach((g, j) => g.setAttribute('opacity', j === idx ? 1 : 0.55));
    const r = svg.getBoundingClientRect();
    const rows = series.map((s) => ({ rect: true, color: cssVar(s.colorVar), name: s.name, value: s.ys[idx] == null ? 'no data' : `${fmt(s.ys[idx])} ${unit}` }));
    showTip(cx ?? r.left + ((M.l + idx * slot + slot / 2) / W) * r.width, cy ?? r.top + 20, cfg.headFmt(labels[idx]), rows);
  };
  const hit = el('rect', { x: M.l, y: 0, width: iw, height: H, fill: 'transparent' });
  svg.append(hit);
  svg.addEventListener('pointermove', (ev) => {
    const r = svg.getBoundingClientRect();
    const px = ((ev.clientX - r.left) / r.width) * W;
    show(Math.floor((px - M.l) / slot), ev.clientX, ev.clientY);
  });
  const hide = () => { groups.forEach((g) => g.setAttribute('opacity', 1)); hideTip(); };
  svg.addEventListener('pointerleave', hide);
  svg.addEventListener('blur', hide);
  svg.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') { ev.preventDefault(); show((idx ?? labels.length - 1) + (ev.key === 'ArrowRight' ? 1 : -1)); }
    if (ev.key === 'Escape') hide();
  });
  container.append(svg);
  if (n > 1) {
    const lg = h('div', 'legend');
    for (const s of series) { const sp = h('span'); const k = h('span', 'key-rect'); k.style.background = cssVar(s.colorVar); sp.append(k, document.createTextNode(s.name)); lg.append(sp); }
    container.after(lg);
    container._legend = lg;
  }
}

function table(container, head, rows) {
  const t = h('table');
  const tr = h('tr');
  head.forEach((c, i) => { const th = h('th', i ? 'num' : null, c); tr.append(th); });
  const thead = h('thead'); thead.append(tr); t.append(thead);
  const tb = h('tbody');
  for (const r of rows) { const row = h('tr'); r.forEach((c, i) => row.append(h('td', i ? 'num' : null, c))); tb.append(row); }
  t.append(tb);
  container.replaceChildren(t);
}
function clearLegend(c) { if (c._legend) { c._legend.remove(); c._legend = null; } }

// ------------------------------------------------------------ data -> charts

function renderCharts() {
  const cs = $('#chart-speed'), cp = $('#chart-loss');
  [cs, cp].forEach(clearLegend);
  let xs, rx, tx, peaks = null, lossLabels, lossYs, x0, x1, gap, headFmt, bucketLabel;
  const lat = {};  // id -> { xs, ys }
  const now = nowS();
  if (range === 'live') {
    if (!liveData) return;
    const w = liveData.series.wan;
    xs = w.map((r) => r[0]); rx = w.map((r) => mbps(r[1])); tx = w.map((r) => mbps(r[2]));
    x0 = now - 900; x1 = now; gap = 10; headFmt = (t) => new Date(t * 1000).toLocaleTimeString('en-GB');
    for (const id of TARGET_ORDER) {
      const pts = (liveData.series.ping[id] || []).filter((p) => p[0] >= x0 - 2);
      lat[id] = { xs: pts.map((p) => p[0]), ys: pts.map((p) => p[1]), gap: 4 };
    }
    const B = 30, buckets = new Map();
    for (const id of ['cloudflare', 'google']) for (const [t, v] of liveData.series.ping[id] || []) {
      if (t < x0) continue; const b = Math.floor(t / B) * B; const o = buckets.get(b) || { s: 0, l: 0 }; o.s++; if (v == null) o.l++; buckets.set(b, o);
    }
    lossLabels = [...buckets.keys()].sort((a, b) => a - b);
    lossYs = lossLabels.map((b) => 100 * buckets.get(b).l / buckets.get(b).s);
    bucketLabel = 'every 30 s';
    $('#speed-sub').textContent = 'Measured every 2 s from the router counters.';
  } else {
    if (!histData) return;
    const b = histData.bucket;
    xs = histData.wan.map((r) => r[0]); rx = histData.wan.map((r) => mbps(r[1])); tx = histData.wan.map((r) => mbps(r[2]));
    peaks = histData.wan.map((r) => [mbps(r[3]), mbps(r[4]), r[5], r[6]]);
    const span = { '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000, '365d': 31536000 }[range];
    x0 = now - span; x1 = now; gap = b * 1.5;
    headFmt = (t) => (b >= 86400 ? tFmt.dm : tFmt.dmhm).format(new Date(t * 1000));
    for (const id of TARGET_ORDER) {
      const rows = histData.ping[id] || [];
      lat[id] = { xs: rows.map((r) => r[0]), ys: rows.map((r) => r[1]), gap, rows };
    }
    const idx = Object.fromEntries(['cloudflare', 'google'].map((id) => [id, new Map((histData.ping[id] || []).map((r) => [r[0], r]))]));
    lossLabels = [...new Set([...idx.cloudflare.keys(), ...idx.google.keys()])].sort((a, c) => a - c);
    lossYs = lossLabels.map((t) => { const v = ['cloudflare', 'google'].map((id) => idx[id].get(t)).filter((r) => r && r[5] != null).map((r) => r[5]); return v.length ? v.reduce((a, c) => a + c, 0) / v.length : null; });
    const mins = b / 60;
    bucketLabel = mins < 60 ? `every ${mins} min` : `every ${mins / 60} h`;
    $('#speed-sub').textContent = `Average ${bucketLabel}; each interval's peak is in the details.`;
  }
  lineChart(cs, {
    title: 'Download and upload speed in Mbps', xs, x0, x1, gap, unit: 'Mbps', headFmt, minTop: 10,
    series: [{ name: 'Download', colorVar: '--series-1', ys: rx, area: true }, { name: 'Upload', colorVar: '--series-2', ys: tx, area: true }],
    extraRows: peaks ? (i) => [{ color: 'transparent', name: 'download peak', value: `${fmtNum(peaks[i][0])} Mbps` },
      { color: 'transparent', name: 'data used', value: fmtBytes((peaks[i][2] || 0) + (peaks[i][3] || 0)) }] : null,
  });
  renderLatencyCards(lat, { x0, x1, headFmt });
  barChart(cp, {
    title: `Packet loss to the internet, ${bucketLabel}`, labels: lossLabels, unit: '%', minTop: 1,
    series: [{ name: 'Loss', colorVar: '--critical', ys: lossYs }], fmt: (v) => nf1.format(v),
    labelFmt: (t) => (range === '30d' || range === '365d' ? tFmt.dm : tFmt.hm).format(new Date(t * 1000)), headFmt,
    empty: 'No packet loss recorded',
  });
  const rowsRev = (arr) => arr.slice(-300).reverse();
  table($('#table-speed'), ['Time', 'Download (Mbps)', 'Upload (Mbps)'], rowsRev(xs.map((t, i) => [headFmt(t), fmtNum(rx[i]), fmtNum(tx[i])])));
  const allT = [...new Set(TARGET_ORDER.flatMap((id) => lat[id].xs.map((t) => Math.round(t))))].sort((a, c) => a - c);
  const maps = Object.fromEntries(TARGET_ORDER.map((id) => [id, new Map(lat[id].xs.map((t, i) => [Math.round(t), lat[id].ys[i]]))]));
  table($('#table-latency'), ['Time', ...LAT_TARGETS.map((c) => c.title + ' (ms)')],
    rowsRev(allT.map((t) => [headFmt(t), ...TARGET_ORDER.map((id) => (maps[id].has(t) ? (maps[id].get(t) == null ? 'no reply' : fmtNum(maps[id].get(t))) : '–'))])));
  table($('#table-loss'), ['Time', 'Loss (%)'], rowsRev(lossLabels.map((t, i) => [headFmt(t), lossYs[i] == null ? '–' : nf1.format(lossYs[i])])));
}

// One card per hop: status dot, name, current value and chart.
function renderLatencyCards(lat, { x0, x1, headFmt }) {
  const grid = $('#lat-grid');
  if (!grid.children.length) {
    for (const c of LAT_TARGETS) {
      const card = h('div', 'card chart-card');
      card.dataset.id = c.id;
      const head = h('div', 'mon-head');
      head.append(h('span', 'hdot'), h('b', null, c.title), h('span', 'muted', c.note), h('span', 'val', '–'));
      card.append(head, h('div', 'chart mid'));
      grid.append(card);
    }
  }
  for (const c of LAT_TARGETS) {
    const card = grid.querySelector(`[data-id="${c.id}"]`);
    const d = lat[c.id] || { xs: [], ys: [] };
    const pts = d.xs.map((t, i) => [t, d.ys[i]]);
    const live = range === 'live';
    const hl = live ? assess(pts, nowS() - 20, c.lim) : (() => { const v = d.ys.filter((y) => y != null); if (!v.length) return 'unknown'; const a = v.reduce((p, q) => p + q, 0) / v.length; return a > c.lim.bad ? 'bad' : a > c.lim.good ? 'fair' : 'good'; })();
    const v = live ? recentAvg(pts, 10) : (() => { const y = d.ys.filter((q) => q != null); return y.length ? y.reduce((p, q) => p + q, 0) / y.length : null; })();
    card.querySelector('.hdot').style.background = hl === 'unknown' ? '' : cssVar(HEALTH_COLOR[hl]);
    const val = card.querySelector('.val');
    val.textContent = (live ? '' : 'avg ') + fmtMs(v);
    val.className = `val ${hl}-tx`;
    if (c.id === 'isp' && snap && snap.ping.isp && snap.ping.isp.host) card.querySelector('.muted').textContent = snap.ping.isp.host;
    lineChart(card.querySelector('.chart'), {
      title: `${c.title} latency in milliseconds`, xs: d.xs, x0, x1, gap: d.gap, unit: 'ms', headFmt, minTop: Math.max(5, c.lim.good / 3),
      series: [{ name: c.title, colorVar: '--series-3', ys: d.ys, limits: c.lim, lossMarks: live }],
      empty: c.id === 'isp' ? 'No data for this hop yet' : undefined,
      extraRows: d.rows ? (i) => [{ color: 'transparent', name: 'max', value: `${fmtNum(d.rows[i][3])} ms` },
        { color: 'transparent', name: 'loss', value: d.rows[i][5] == null ? '–' : `${nf1.format(d.rows[i][5])} %` }] : null,
    });
  }
}

// Path: Home → Router → ISP → Internet, with each hop's history.
function renderPath() {
  if (!liveData || !snap) return;
  const P = liveData.series.ping, s = snap;
  const pts = (id) => P[id] || [];
  const r = recentAvg(pts('router'), 15), i = recentAvg(pts('isp'), 15);
  const inetIds = Object.keys(s.ping).filter((id) => s.ping[id].kind === 'internet').sort();
  const ia = recentAvg(pts(inetIds[0]), 15);
  const inet = inetIds.map((id) => s.ping[id]);
  const avg = (k) => { const v = inet.map((p) => p[k]).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  const out = s.outage ? 'bad' : null;
  const links = [
    { ms: r, h: assess(pts('router'), nowS() - 20, LIM.lan), hist: segHistory(pts('router'), LIM.lan) },
    { ms: i != null ? Math.max(0, i - (r || 0)) : null, h: assess(pts('isp'), nowS() - 20, LIM.isp), hist: segHistory(pts('isp'), LIM.isp) },
    { ms: ia != null ? Math.max(0, ia - (i ?? r ?? 0)) : null, h: out || assess(pts(inetIds[0]), nowS() - 20, LIM.internet), hist: segHistory(pts(inetIds[0]), LIM.internet) },
  ];
  const node = (icon, title, sub, vals) => {
    const n = h('div', 'node');
    n.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[icon]}</svg>`;
    const v = h('div', 'vals');
    for (const [txt, unit, cls] of vals) { const row = h('div', cls || null, txt); if (unit) row.append(h('small', null, unit)); v.append(row); }
    n.append(h('b', null, title), h('span', 'sub', sub), v);
    return n;
  };
  const link = (l) => {
    const d = h('div', 'link');
    const seg = h('div', 'seg');
    for (const st of l.hist) seg.append(h('i', st === 'unknown' ? null : `${st}-bg`));
    const txt = l.ms == null ? '–' : l.ms < 2 ? '<2 ms' : fmtMs(l.ms);
    const bar = h('i', `bar ${l.h === 'unknown' ? '' : l.h + '-bg'}`);
    d.append(seg, h('b', `${l.h}-tx`, txt), bar);
    d.title = 'Hop latency. Bar: last 5 min, one segment every 15 s.';
    return d;
  };
  const rate = (bps) => { const v = mbps(bps); return v == null ? '–' : fmtNum(v); };
  $('#path').replaceChildren(
    node('house', 'Home', `${s.devices_online} active devices`, [[`DNS ${fmtMs(s.dns_ms)}`, '', null]]),
    link(links[0]),
    node('router', 'Router', s.router_name || '–', [[`↓ ${rate(s.rx_bps)}`, 'Mbps', 'dn'], [`↑ ${rate(s.tx_bps)}`, 'Mbps', 'up']]),
    link(links[1]),
    node('building', 'ISP', (s.ping.isp && s.ping.isp.host) || '–', [[fmtBytes(s.today.rx + s.today.tx), 'today'], [fmtBytes(s.month.rx + s.month.tx), 'this month']]),
    link(links[2]),
    node('globe', 'Internet', inet.map((p) => p.name.split(' ')[0]).join(' · '), [[fmtMs(avg('avg5')), 'latency'], [avg('loss5') == null ? '–' : `${nf1.format(avg('loss5'))} %`, 'loss']]),
  );
}

function renderServices() {
  if (!liveData || !snap) return;
  const ul = $('#services');
  const ids = Object.keys(snap.ping).filter((id) => snap.ping[id].kind === 'service').sort((a, b) => snap.ping[a].name.localeCompare(snap.ping[b].name));
  ul.replaceChildren();
  for (const id of ids) {
    const p = snap.ping[id], pts = liveData.series.ping[id] || [];
    const hl = assess(pts, nowS() - 30, LIM.service);
    const li = h('li');
    const dot = h('span', 'hdot'); if (hl !== 'unknown') dot.style.background = cssVar(HEALTH_COLOR[hl]);
    const name = h('div'); const sub = h('small', null, svcSub(p));
    if (p.observed) sub.title = `Server your app is using (seen by the observer on your Mac): ${p.observed.ip} ${p.observed.proto.toUpperCase()} ${p.observed.port}.`
      + (p.observed.rtt_mac != null ? ` "app" = round trip that macOS measures on that live connection.` : '')
      + (p.via ? ` The Raspberry Pi measures this exact server by ${p.via}.` : '');
    name.append(document.createTextNode(p.name), sub);
    const v = recentAvg(pts, 15);
    li.title = `5 min average: ${fmtMs(p.avg5)} · loss ${p.loss5 == null ? '–' : nf1.format(p.loss5) + ' %'}`;
    // Logos are optional (static/logos/<id>.png); a missing one keeps its grid slot but shows nothing.
    const logo = h('img', 'logo'); logo.alt = ''; logo.loading = 'lazy';
    if (missingLogos.has(id)) logo.style.visibility = 'hidden';
    else {
      logo.addEventListener('error', () => { logo.style.visibility = 'hidden'; missingLogos.add(id); }, { once: true });
      logo.src = `/logos/${id}.png`;
    }
    li.append(dot, logo, name, sparkline(pts, LIM.service), h('span', `val ${hl}-tx`, v == null && pts.length ? 'no reply' : fmtMs(v)));
    ul.append(li);
  }
}

function renderUsage(rows) {
  const c = $('#chart-usage');
  const labels = rows.map((r) => r[0]);
  const parse = (d) => { const [y, m, dd] = d.split('-').map(Number); return new Date(y, m - 1, dd); };
  barChart(c, {
    title: 'Daily data in GB, download and upload', labels, unit: 'GB', minTop: 1,
    series: [{ name: 'Download', colorVar: '--series-1', ys: rows.map((r) => r[1] / 1e9) }, { name: 'Upload', colorVar: '--series-2', ys: rows.map((r) => r[2] / 1e9) }],
    fmt: (v) => fmtNum(v), labelFmt: (d) => tFmt.dm.format(parse(d)), headFmt: (d) => tFmt.full.format(parse(d)),
  });
  table($('#table-usage'), ['Day', 'Download', 'Upload', 'Total'], rows.slice().reverse().map((r) => [tFmt.full.format(parse(r[0])), fmtBytes(r[1]), fmtBytes(r[2]), fmtBytes(r[1] + r[2])]));
}

// ------------------------------------------------------------ cards and status
function internetStats(s) {
  const ids = Object.keys(s.ping).filter((id) => s.ping[id].internet);
  const pick = (k) => { const v = ids.map((id) => s.ping[id][k]).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  return { avg: pick('avg5'), jit: pick('jitter5'), loss: pick('loss5') };
}
function testExtra(t) { return t.loaded_rtt != null && t.base_rtt != null ? t.loaded_rtt - t.base_rtt : null; }
function extraLevel(x) { return x == null ? '' : x > 75 ? 'bad-tx' : x > 30 ? 'fair-tx' : 'good-tx'; }
const testWhen = (ts) => tFmt.dmhm.format(new Date(ts * 1000));
let lastTestTs = null;
function renderLastTest(t) {
  if (!t) return;
  $('#st-last').textContent = `↓${fmtNum(t.dl_bps / 1e6)} ↑${fmtNum(t.ul_bps / 1e6)}`;
  const x = testExtra(t);
  const hint = $('#st-hint');
  hint.replaceChildren(document.createTextNode('Mbps · '), h('span', extraLevel(x), x == null ? '' : `+${fmtMs(x)} under load`), document.createTextNode(` · ${testWhen(t.ts)}`));
  if (t.ts !== lastTestTs) { lastTestTs = t.ts; safe(loadTests)(); }
}
function renderTests(rows) {
  table($('#table-tests'), ['Date', 'Download (Mbps)', 'Upload (Mbps)', 'Idle latency', 'Under load', 'Source'],
    rows.map((t) => { const x = testExtra(t); return [testWhen(t.ts), fmtNum(t.dl_bps / 1e6), fmtNum(t.ul_bps / 1e6), fmtMs(t.base_rtt), x == null ? '–' : `+${fmtMs(x)}`, t.source || '–']; }));
}
function renderSnapshot(s) {
  snap = s;
  const rx = mbps(s.rx_bps), tx = mbps(s.tx_bps);
  $('#rx').textContent = fmtNum(rx);
  $('#tx').textContent = fmtNum(tx);
  const plan = s.plan_down_mbps;
  $('#rx-meter').style.width = rx != null && plan ? `${Math.min(100, (rx / plan) * 100)}%` : '0';
  $('#rx-hint').textContent = plan ? `Current use across the home · ${plan} Mbps plan` : 'Current use across the home';
  const inet = internetStats(s);
  renderLastTest(s.speedtest);
  $('#today').textContent = fmtBytes(s.today.rx + s.today.tx);
  $('#today-split').textContent = `↓ ${fmtBytes(s.today.rx)} · ↑ ${fmtBytes(s.today.tx)}`;
  $('#month').textContent = fmtBytes(s.month.rx + s.month.tx);
  $('#month-split').textContent = `↓ ${fmtBytes(s.month.rx)} · ↑ ${fmtBytes(s.month.tx)}`;

  const st = $('#status');
  const stale = !s.sample_ts || s.ts - s.sample_ts > 30;
  let state = 'good', icon = '✓', label = 'Internet OK';
  if (s.outage) { state = 'critical'; icon = '!'; label = s.outage.cause.startsWith('The router') ? 'Router not responding' : 'No internet'; }
  else if ((inet.loss != null && inet.loss > 2) || (inet.avg != null && inet.avg > 100)) { state = 'warning'; icon = '!'; label = 'Unstable connection'; }
  else if (stale) { state = 'warning'; icon = '!'; label = 'No data from the router'; }
  st.dataset.state = state;
  st.querySelector('.status-icon').textContent = icon;
  st.querySelector('.status-label').textContent = label;
  const b = $('#outage');
  if (s.outage) {
    b.hidden = false;
    b.textContent = `Internet down since ${tFmt.hm.format(new Date(s.outage.since * 1000))} (${fmtDur(s.ts - s.outage.since)}). ${s.outage.cause}.`;
  } else b.hidden = true;
  if (s.diagnosis) renderDiagnosis(s.diagnosis);
  renderGrade(s, inet);
  if (s.collecting_since) $('#foot').textContent = `Measuring since ${tFmt.full.format(new Date(s.collecting_since * 1000))}. Sources: router WAN counters (UPnP), a ping every second from the Raspberry Pi to the router, the ISP and the internet, a ping every 5 s to each site (for apps the Mac app observes, the exact server those apps are using, every 10 s by ping or TCP handshake), and an ARP sweep of the network.`;
}
setInterval(() => {
  if (!lastMsg) return;
  const age = (Date.now() - lastMsg) / 1000;
  $('#updated').textContent = age > 15 ? `No connection to the Raspberry Pi (${fmtAgo(age)})` : `Updated ${fmtAgo(age)}`;
}, 1000);

// ------------------------------------------------------------ devices and events
async function postName(mac, name) {
  await fetch(`/api/devices/${mac}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) });
  loadDevices();
}
function renderDevices(rows) {
  const tb = $('#devices tbody');
  tb.replaceChildren();
  const now = Date.now() / 1000;
  for (const d of rows) {
    const tr = h('tr', d.online ? 'on' : 'off');
    const stc = h('td'); stc.append(h('span', 'dot'), document.createTextNode(d.online ? 'Active' : 'Inactive'));
    const nc = h('td');
    const btn = h('button', 'name-btn', d.name || d.hostname || d.vendor || 'No name');
    btn.title = 'Rename';
    btn.addEventListener('click', () => {
      const inp = h('input', 'name-input'); inp.value = d.name || ''; inp.maxLength = 40; inp.placeholder = d.vendor || '';
      nc.replaceChildren(inp); inp.focus();
      let done = false;
      const finish = (save) => { if (done) return; done = true; if (save) postName(d.mac, inp.value); else nc.replaceChildren(btn); };
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') finish(true); if (e.key === 'Escape') finish(false); });
      inp.addEventListener('blur', () => finish(true));
    });
    nc.append(btn);
    if (d.new) nc.append(h('span', 'badge new', 'New'));
    if (d.unknown) nc.append(h('span', 'badge', 'Unknown'));
    if (d.hostname && d.name && d.hostname !== d.name) nc.append(h('small', 'host', d.hostname));
    tr.append(stc, nc, h('td', null, d.vendor || '–'), h('td', 'num', d.ip || '–'), h('td', null, d.mac),
      h('td', null, d.online ? 'now' : fmtAgo(now - d.last_seen)));
    tb.append(tr);
  }
}
const SEV_ICON = { critical: '!', warning: '!', good: '✓', info: 'i' };
const GRADE_COLOR = { A: '--good', B: '#8ec646', C: '--warning', D: '--serious', F: '--critical' };
function renderGrade(s, inet) {
  const g = s.grade || {};
  const letter = g.letter || '?';
  const c = GRADE_COLOR[letter];
  const color = c ? (c.startsWith('--') ? cssVar(c) : c) : cssVar('--text-secondary');
  const frac = { A: 1, B: 0.8, C: 0.6, D: 0.4, F: 0.2 }[letter] || 0;
  const arc = $('#grade-arc'), len = 2 * Math.PI * 28;
  arc.style.stroke = color;
  arc.style.strokeDasharray = `${len}`;
  arc.style.strokeDashoffset = `${len * (1 - frac)}`;
  $('#grade-letter').textContent = letter;
  $('#grade-letter').style.color = color;
  $('#grade').setAttribute('aria-label', `Connection grade: ${letter}`);
  $('#grade-why').textContent = g.reasons && g.reasons.length ? `Why ${letter}: ${g.reasons.join(' · ')}` : '';
  renderTrend(g.days || []);
  const chips = [];
  if (inet.jit != null) chips.push(`Jitter ${fmtMs(inet.jit)}`);
  if (s.dns_ms != null) chips.push(`DNS ${fmtMs(s.dns_ms)}`);
  if (g.bloat_ms != null) chips.push(`Under load ${g.bloat_ms >= 0 ? '+' : ''}${fmtMs(g.bloat_ms)}${g.bloat_src === 'test' ? ' (test)' : ''}`);
  chips.push(`${s.devices_online} devices`);
  $('#chips').replaceChildren(...chips.map((t) => h('span', 'chip', t)));
}
let lastTrend = '';
function renderTrend(days) {
  const key = JSON.stringify(days);
  if (key === lastTrend) return;
  lastTrend = key;
  const box = $('#trend');
  box.replaceChildren();
  if (!days.length) return;
  box.append(h('span', 'trend-label', 'By day'));
  const dayFmt = new Intl.DateTimeFormat('en-GB', { weekday: 'short', day: 'numeric' });
  for (const d of days) {
    const [y, m, dd] = d.date.split('-').map(Number);
    const c = h('span', 'chip day');
    const l = h('b', null, d.letter);
    const gc = GRADE_COLOR[d.letter]; if (gc) l.style.color = gc.startsWith('--') ? cssVar(gc) : gc;
    c.append(document.createTextNode(dayFmt.format(new Date(y, m - 1, dd)) + ' '), l);
    c.title = d.reasons && d.reasons.length ? d.reasons.join(' · ') : 'No issues';
    box.append(c);
  }
}
let lastDiag = '';
function renderDiagnosis(items) {
  const key = JSON.stringify(items);
  if (key === lastDiag) return;
  lastDiag = key;
  const ul = $('#diag');
  ul.replaceChildren();
  for (const it of items) {
    const li = h('li', it.level);
    const ic = h('span', 'ev-icon', SEV_ICON[it.level] || 'i'); ic.setAttribute('aria-hidden', 'true');
    li.append(ic, h('span', null, it.text));
    ul.append(li);
  }
}
function renderEvents(rows) {
  const ul = $('#events');
  ul.replaceChildren();
  if (!rows.length) { ul.append(h('li', 'ev-detail', 'No events yet.')); return; }
  for (const e of rows) {
    const li = h('li', e.severity);
    const ic = h('span', 'ev-icon', SEV_ICON[e.severity] || '·'); ic.setAttribute('aria-hidden', 'true');
    const body = h('div');
    let title = e.title;
    if (e.kind === 'outage') title = e.ts_end ? 'Internet went down' : 'Internet down (ongoing)';
    body.append(h('div', null, title), h('div', 'ev-detail', e.detail || ''));
    li.append(ic, body, h('time', null, tFmt.dmhm.format(new Date(e.ts * 1000))));
    ul.append(li);
  }
}

// ------------------------------------------------------------ loading
const getJSON = (u) => fetch(u, { cache: 'no-store' }).then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); });
async function loadLive() {
  liveData = await getJSON('/api/live');
  renderSnapshot(liveData);
  lastMsg = Date.now();
  renderPath();
  renderServices();
  if (range === 'live') renderCharts();
}
async function loadHistory() {
  if (range === 'live') return;
  const charts = () => document.querySelectorAll('#chart-speed, #chart-loss, #lat-grid .chart');
  charts().forEach((c) => c.classList.add('loading'));
  try { histData = await getJSON(`/api/history?range=${range}`); renderCharts(); }
  finally { charts().forEach((c) => c.classList.remove('loading')); }
}
async function loadDevices() { renderDevices(await getJSON('/api/devices')); }
async function loadEvents() { renderEvents(await getJSON('/api/events?limit=30')); }
function renderSecurity(d) {
  const now = Date.now() / 1000;
  const last = (kind) => d.events.find((e) => e.kind === kind && now - e.ts < 86400);
  const others = d.dhcp.filter((x) => x.ip !== d.gateway);
  const checks = [
    ['arp_spoof', 'No one is impersonating the router', 'Watches ARP replies: this is how traffic from other devices gets intercepted.'],
    ['rogue_dhcp', 'Only the router hands out addresses (DHCP)', d.dhcp_at ? `Checked ${fmtAgo(now - d.dhcp_at)}; checked every 30 min.` : 'Not checked yet.'],
    ['arp_scan', 'No one is scanning the network', 'Alerts if a device looks up more than 40 addresses in one minute.'],
    ['canary', 'No one tried to get into the Raspberry Pi', `Decoy ports: ${d.canaries.join(', ')} (FTP, Telnet, SMB, RDP and VNC).`],
  ];
  const ul = $('#sec-checks');
  ul.replaceChildren();
  for (const [kind, okText, hint] of checks) {
    let e = last(kind);
    if (!e && kind === 'rogue_dhcp' && others.length) e = { severity: 'critical', title: 'Another DHCP server is on the network', detail: others.map((x) => x.device).join(', ') };
    const li = h('li', e ? e.severity : 'good');
    const ic = h('span', 'ev-icon', e ? '!' : '✓'); ic.setAttribute('aria-hidden', 'true');
    const body = h('div');
    body.append(h('div', null, e ? e.title + (e.ts ? ` · ${tFmt.dmhm.format(new Date(e.ts * 1000))}` : '') : okText), h('div', 'ev-detail', e ? e.detail : hint));
    li.append(ic, body);
    ul.append(li);
  }
  if (!d.upnp.length) { $('#table-upnp').replaceChildren(h('p', 'hint', d.upnp_at ? 'No device has open ports.' : 'Not checked yet.')); return; }
  table($('#table-upnp'), ['Device', 'Protocol', 'Port (internet → device)', 'Duration', 'Seen since'],
    d.upnp.map((m) => [m.device, m.proto, `${m.ext_port} → ${m.int_port}`, m.lease === 0 ? 'Permanent' : 'Renews', m.first_seen ? tFmt.dmhm.format(new Date(m.first_seen * 1000)) : '–']));
}
async function loadSecurity() { renderSecurity(await getJSON('/api/security')); }
async function loadTests() { renderTests(await getJSON('/api/speedtests?limit=20')); }
async function loadUsage() { renderUsage(await getJSON('/api/usage?days=30')); }
const safe = (f) => () => f().catch((e) => console.warn(e));

$('#ranges').addEventListener('click', (ev) => {
  const b = ev.target.closest('button[data-range]'); if (!b) return;
  range = b.dataset.range;
  document.querySelectorAll('#ranges button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  if (range === 'live') renderCharts(); else safe(loadHistory)();
});

function startStream() {
  const es = new EventSource('/api/stream');
  es.onmessage = (m) => { lastMsg = Date.now(); renderSnapshot(JSON.parse(m.data)); };
  es.onerror = () => { es.close(); setTimeout(startStream, 5000); };
}

let resizeT;
window.addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => { renderCharts(); safe(loadUsage)(); }, 200); });

safe(loadLive)().then(() => { safe(loadUsage)(); });
safe(loadDevices)(); safe(loadEvents)(); safe(loadSecurity)();
startStream();
setInterval(() => { if (range === 'live' && !document.hidden) safe(loadLive)(); }, 5000);
setInterval(() => { if (range !== 'live' && !document.hidden) safe(loadHistory)(); }, 60000);
setInterval(() => { if (!document.hidden) { safe(loadDevices)(); safe(loadEvents)(); safe(loadSecurity)(); } }, 30000);
setInterval(() => { if (!document.hidden) safe(loadUsage)(); }, 300000);
