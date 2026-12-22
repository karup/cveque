// The Compare view: one point per finding on two chosen axes, the unknown
// values in a strip of their own, the sign of the priority on every point, and
// the details of a point on the click or the Enter. The list below shows the
// points as the rows of the first page. The axes come from
// site/compare/model.js; the plugin metrics come from GET /sources.

import { el, iconNode, glyph } from '../env-page/dom.js';
import { builtInAxes, comparePoints, PRIORITY_ORDER } from './model.js';
import { specialReason, OFFLINE_LINE } from '../queue/model.js';
import { pct } from '../latest/model.js';
import { canSentence } from '../env/does.js';
import { INTERNET } from '../env/graph.js';

const PRIORITY_SIGN = { 'P1+': ['p1x', true], P1: ['p1', false], P2: ['p2', false], P3: ['p3', false], P4: ['p4', false] };
const FILTERS = ['all', 'P1+', 'P1', 'P2', 'P3', 'P4'];

// The first letter of a sentence capitalised, so the row's second line reads
// as a sentence whichever way it is filled: "Attackers can …" or, when the
// library has no words for the flaw, "Attackers use it".
function capFirst(text) {
  const s = String(text ?? '');
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

export function startComparePage({ env, api, lineIcons, onSay }) {
  const $ = (id) => document.getElementById(id);
  let axes = builtInAxes();
  let xId = 'epss';
  let yId = 'cvss';
  let filter = 'all';
  let active = -1;
  let findings = [];
  let points = null;
  let detailKey = null;
  let hit = []; // the drawn points, for the pointer and the keyboard
  let metricsByCve = new Map();
  let metricsWanted = null;

  function valueText(axis, v) {
    if (v === null || v === undefined) return 'unknown';
    if (axis.id === 'epss') return Math.round(v * 100) + '%';
    if (axis.id === 'cvss') return String(v);
    if (axis.id === 'priority') return PRIORITY_ORDER[v] || String(v);
    if (axis.id === 'deadline') return ['3 days', '14 days', '60 days', 'next upgrade'][v] || String(v);
    if (axis.id === 'published') return new Date(v).toISOString().slice(0, 10);
    return String(v);
  }

  // The names of the ends of an axis, as on the first page.
  function axisEnds(axis) {
    if (axis.id === 'epss') return { left: 'Attacks unlikely', right: 'Attacks likely →', top: '' };
    if (axis.id === 'cvss') return { left: '', right: '', top: 'More severe ↑' };
    return { left: '', right: axis.label + ' →', top: '' };
  }

  async function loadSources() {
    let plugin = [];
    try {
      const src = await api.getSources();
      for (const s of (src && src.sources) || []) {
        for (const m of s.metrics || []) plugin.push(Object.assign({}, m, { values: m.values || [] }));
      }
    } catch {
      plugin = [];
    }
    axes = builtInAxes().concat(plugin);
    for (const [id, sel] of [['x', $('cmp-x')], ['y', $('cmp-y')]]) {
      const keep = id === 'x' ? xId : yId;
      sel.replaceChildren();
      for (const a of axes) {
        const opt = el('option', null, a.label);
        opt.value = a.id;
        sel.append(opt);
      }
      if (axes.some((a) => a.id === keep)) sel.value = keep;
    }
  }

  async function loadMetrics() {
    const known = new Set(builtInAxes().map((a) => a.id));
    const ids = axes.filter((a) => !known.has(a.id)).map((a) => a.id).slice(0, 20);
    const key = ids.join(',');
    if (key === metricsWanted) return;
    metricsWanted = key;
    if (!ids.length) {
      metricsByCve = new Map();
      return;
    }
    const st = env.store.state;
    const systems = (st.drawing.systems || [])
      .filter((s) => s.kind !== INTERNET && s.products && s.products.length)
      .map((s) => ({ ref: s.id, products: s.products, version: s.version }));
    if (!systems.length) return;
    try {
      const answer = await api.lookup(systems, { metrics: ids });
      const next = new Map();
      for (const r of answer.results || []) next.set(r.cve, r.extra || null);
      metricsByCve = next;
      if (points) draw();
    } catch {
      // the plugin axes stay unknown
    }
  }

  function systemName(id) {
    const st = env.store.state;
    const s = st.drawing.systems.find((x) => x.id === id);
    return s ? s.name : id;
  }

  function systemKind(id) {
    const st = env.store.state;
    const s = st.drawing.systems.find((x) => x.id === id);
    return s ? s.kind : id;
  }

  function collect(st) {
    const counts = new Map();
    for (const row of st.findings) counts.set(row.system, (counts.get(row.system) || 0) + 1);
    const users = new Map();
    for (const s of st.drawing.systems) {
      for (const u of s.uses || []) users.set(u, (users.get(u) || 0) + 1);
    }
    findings = st.findings
      .filter((r) => filter === 'all' || r.priority === filter)
      .map((r) => ({
        key: r.system + ' ' + r.cve,
        cve: r.cve,
        system: r.system,
        priority: r.priority,
        days: r.days,
        triage: !!r.triage,
        reason: specialReason(r),
        can: canSentence((st.byCve.get(r.cve) || {}).facts, st.does),
        result: {
          epss: (st.byCve.get(r.cve) || {}).epss || null,
          cvss: (st.byCve.get(r.cve) || {}).cvss || null,
          published: (st.byCve.get(r.cve) || {}).published || null,
          priority: r.priority,
          days: r.days,
        },
        extra: {
          systemValue: counts.get(r.system) || 0,
          dependents: users.get(r.system) || 0,
          metric: metricsByCve.get(r.cve) || (st.byCve.get(r.cve) || {}).extra || null,
        },
      }));
    points = comparePoints(findings, xId, yId, axes);
  }

  // The headline is the answer: how many stand out (P1+ and P1 in the view).
  function renderHeadline() {
    const stand = findings.filter((f) => f.priority === 'P1+' || f.priority === 'P1').length;
    $('cmp-h1').textContent = stand + ' stand out: attacked or severe and likely.';
    $('cmp-lede').textContent = 'Each sign is one CVE in what you run.';
  }

  function draw() {
    const canvas = $('cmp-c');
    const box = $('cmp-box');
    const r = box.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(50, r.width) * dpr;
    canvas.height = Math.max(50, r.height) * dpr;
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, r.width, r.height);
    hit = [];
    if (!points) return;
    const padL = 46;
    const padB = 34;
    const padT = 12;
    // room at the right edge, so the "Attacks likely →" end label and the axis
    // never touch the card
    const padR = 14;
    const stripW = points.unknownX ? 64 : 0;
    const plotW = r.width - padL - stripW - padR;
    const plotH = r.height - padT - padB;
    const css = getComputedStyle(document.documentElement);
    const ink2 = css.getPropertyValue('--ink-2').trim() || '#565a62';
    ctx.strokeStyle = ink2;
    ctx.globalAlpha = 0.5;
    ctx.beginPath();
    ctx.moveTo(padL, padT);
    ctx.lineTo(padL, r.height - padB);
    ctx.lineTo(padL + plotW, r.height - padB);
    ctx.stroke();
    ctx.globalAlpha = 1;
    ctx.fillStyle = ink2;
    ctx.font = '12.5px system-ui, sans-serif';
    const xe = axisEnds(points.xAxis);
    const ye = axisEnds(points.yAxis);
    ctx.textAlign = 'left';
    if (xe.left) ctx.fillText(xe.left, padL + 2, r.height - 10);
    ctx.textAlign = 'right';
    ctx.fillText(xe.right || points.xAxis.label + ' →', padL + plotW, r.height - 10);
    ctx.save();
    ctx.translate(13, padT + plotH / 2);
    ctx.rotate(-Math.PI / 2);
    ctx.textAlign = 'center';
    ctx.fillText(points.yAxis.label, 0, 0);
    ctx.restore();
    if (ye.top) {
      ctx.textAlign = 'left';
      ctx.fillText(ye.top, padL + 4, padT + 10);
    }
    if (points.unknownX) {
      ctx.textAlign = 'left';
      ctx.fillText(points.unknownX + ' unknown', padL + plotW + 8, padT + 10);
    }
    let stripIx = 0;
    for (const p of points.points) {
      const M = 18;
      const x = p.px === null ? padL + plotW + 22 + (stripIx % 3) * 12 : padL + M + p.px * (plotW - 2 * M) + p.spread.dx * 5;
      const y = p.py === null ? padT + 26 + (stripIx % 4) * 12 : padT + M + (1 - p.py) * (plotH - 2 * M) + p.spread.dy * 5;
      if (p.px === null || p.py === null) stripIx += 1;
      const sign = PRIORITY_SIGN[p.priority] || ['p4', false];
      const color = css.getPropertyValue(sign[0] === 'p1x' ? '--p1x' : '--' + sign[0]).trim() || '#b4123a';
      ctx.fillStyle = color;
      ctx.beginPath();
      if (sign[1]) {
        ctx.moveTo(x, y - 5);
        ctx.lineTo(x + 5, y);
        ctx.lineTo(x, y + 5);
        ctx.lineTo(x - 5, y);
      } else {
        ctx.arc(x, y, 4.5, 0, Math.PI * 2);
      }
      ctx.closePath();
      ctx.fill();
      if (points.points.indexOf(p) === active) {
        ctx.strokeStyle = css.getPropertyValue('--ink').trim() || '#16171a';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(x, y, 8, 0, Math.PI * 2);
        ctx.stroke();
        ctx.lineWidth = 1;
      }
      hit.push({ x, y, p });
    }
    renderList();
    renderDetail();
  }

  // The rows of the list, as the rows of the first page: logo, name, priority
  // chip, CVE, what attackers can do, and the chance. At most 50 with Show more.
  function renderList() {
    const list = $('cmp-list');
    list.replaceChildren();
    const css = getComputedStyle(document.documentElement);
    // every point is in the list; it scrolls on its own, so there is no
    // "Show more" button beside a scroll bar
    const slice = points.points;
    slice.forEach((p, i) => {
      const li = el('li', 'cmp-row');
      li.tabIndex = -1;
      li.dataset.index = String(i);
      li.append(iconNode(systemKind(p.system), systemName(p.system), lineIcons));
      const mid = el('div', 'cmp-row-mid');
      // the name and the priority chip on one line, as on the first page
      const nameLine = el('div', 'cmp-row-nameline');
      nameLine.append(el('span', 'cmp-row-name', systemName(p.system)));
      const chip = el('span', 'cmp-chip');
      chip.append(glyph(PRIORITY_SIGN[p.priority] ? PRIORITY_SIGN[p.priority][0] : 'p4'));
      chip.append(el('b', null, p.priority || 'unscored'));
      nameLine.append(chip);
      mid.append(nameLine);
      // the second text line, as on the first page: what attackers can do, and
      // only for P1+; for the rest the line is left out. The first letter is
      // capitalised, so it reads as a sentence next to "Attackers can …"
      if (p.priority === 'P1+') {
        const what = el('span', 'cmp-row-what', capFirst(p.can || p.reason || ''));
        if (what.textContent) mid.append(what);
      }
      li.append(mid);
      const right = el('div', 'cmp-row-right');
      right.append(el('span', 'cmp-row-cve', p.cve));
      // the chance through the one shared function, so a CVE never says 100%
      // here and 99% on the first page
      right.append(el('span', 'cmp-row-pc', points.xAxis.id === 'epss' ? pct(p.x) : valueText(points.xAxis, p.x)));
      li.append(right);
      li.addEventListener('mouseenter', () => {
        active = points.points.indexOf(p);
        draw();
      });
      li.addEventListener('focus', () => {
        active = points.points.indexOf(p);
        draw();
      });
      list.append(li);
    });
    void css;
  }

  function renderDetail() {
    const box = $('cmp-detail');
    box.replaceChildren();
    const p = points && points.points.find((x) => x.key === detailKey);
    if (!p) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.append(el('span', 'cmp-detail-head', systemName(p.system) + ' · ' + p.cve));
    box.append(el('p', null, 'Priority ' + p.priority + (p.reason ? ': ' + p.reason : '')));
    box.append(el('p', null, 'CISA deadline: ' + (p.days === 3 ? '3 days' : p.days === 14 ? '14 days' : p.days === 60 ? 'two months' : 'at the next upgrade') + '.'));
    if (p.triage) box.append(el('p', null, 'Look for signs of compromise first, and save evidence'));
    const link = el('a', 'nvd-link', 'Open in NVD');
    link.href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(p.cve);
    link.target = '_blank';
    link.rel = 'noopener';
    box.append(link);
  }

  function tip(p, x, y) {
    const box = $('cmp-tip');
    box.replaceChildren();
    const head = el('span', 'cmp-tip-head');
    head.append(iconNode(systemKind(p.system), systemName(p.system), lineIcons));
    head.append(document.createTextNode(' ' + systemName(p.system)));
    box.append(head);
    box.append(el('span', null, p.cve));
    box.append(el('span', null, points.xAxis.label + ': ' + valueText(points.xAxis, p.x)));
    box.append(el('span', null, points.yAxis.label + ': ' + valueText(points.yAxis, p.y)));
    box.hidden = false;
    box.style.left = Math.min(x + 12, box.parentElement.clientWidth - 180) + 'px';
    box.style.top = y + 12 + 'px';
  }

  function render(st) {
    const empty = $('compare-empty');
    const body = $('compare-body');
    const systems = st && st.drawing ? st.drawing.systems.filter((s) => s.kind !== 'internet') : [];
    // no connection and systems saved: the compare has no findings to place
    // yet, and says the same line the environment does, with Try again
    const offline = !!(st && st.error && st.error.code !== 'no_data') && systems.length > 0;
    $('compare-needs').hidden = offline;
    $('compare-offline').hidden = !offline;
    $('compare-offline-retry').hidden = !offline;
    if (offline) $('compare-offline').textContent = OFFLINE_LINE;
    if (!systems.length || offline) {
      empty.hidden = false;
      body.hidden = true;
      return;
    }
    empty.hidden = true;
    body.hidden = false;
    collect(st);
    renderHeadline();
    draw();
    loadMetrics();
  }

  $('cmp-x').addEventListener('change', () => {
    xId = $('cmp-x').value;
    // the points come from collect: the picture follows the new axis
    collect(env.store.state);
    draw();
  });
  $('cmp-y').addEventListener('change', () => {
    yId = $('cmp-y').value;
    collect(env.store.state);
    draw();
  });
  // the priority filter of the environment, with the counts
  for (const f of FILTERS) {
    const b = el('button', 'cmp-filter' + (f === filter ? ' on' : ''), f === 'all' ? 'All' : f);
    b.type = 'button';
    b.addEventListener('click', () => {
      filter = f;
      for (const other of document.querySelectorAll('.cmp-filter')) other.classList.remove('on');
      b.classList.add('on');
      render(env.store.state);
      onSay && onSay('The compare shows the ' + (f === 'all' ? 'whole' : f) + ' findings.');
    });
    $('cmp-filters').append(b);
  }
  const canvas = $('cmp-c');
  canvas.addEventListener('pointermove', (ev) => {
    const box = canvas.getBoundingClientRect();
    const x = ev.clientX - box.left;
    const y = ev.clientY - box.top;
    let best = null;
    let bestD = 12;
    for (const h of hit) {
      const d = Math.hypot(h.x - x, h.y - y);
      if (d < bestD) {
        bestD = d;
        best = h;
      }
    }
    if (best) tip(best.p, x, y);
    else $('cmp-tip').hidden = true;
  });
  canvas.addEventListener('pointerleave', () => {
    $('cmp-tip').hidden = true;
  });
  canvas.addEventListener('click', (ev) => {
    const box = canvas.getBoundingClientRect();
    const x = ev.clientX - box.left;
    const y = ev.clientY - box.top;
    let best = null;
    let bestD = 12;
    for (const h of hit) {
      const d = Math.hypot(h.x - x, h.y - y);
      if (d < bestD) {
        bestD = d;
        best = h;
      }
    }
    if (best) {
      detailKey = best.p.key;
      active = points.points.indexOf(best.p);
      draw();
    }
  });
  $('cmp-list').addEventListener('keydown', (ev) => {
    const n = points ? points.points.length : 0;
    if (!n) return;
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') active = (active + 1) % n;
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') active = active <= 0 ? n - 1 : active - 1;
    else if (ev.key === 'Home') active = 0;
    else if (ev.key === 'End') active = n - 1;
    else if (ev.key === 'Enter' || ev.key === ' ') {
      if (active >= 0) detailKey = points.points[active].key;
      ev.preventDefault();
    } else return;
    ev.preventDefault();
    draw();
  });
  window.addEventListener('resize', () => {
    if (points) draw();
  });

  $('compare-offline-retry').addEventListener('click', () => {
    env.store.start();
  });

  loadSources();
  return { render, exportRows: () => findings };
}