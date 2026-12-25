// The Compare view: one point per finding on two chosen axes, the unknown
// values in a strip of their own, the sign of the priority on every point, and
// the details of a point on the click or the Enter. The list below shows the
// points as the rows of the first page. The axes come from
// site/compare/model.js.

import { el, iconNode, glyph, fmtDate, fmtInt, exploitTag, leadsTag } from '../env-page/dom.js';
import { builtInAxes, comparePoints, offeredAxes, tickMarks, axisScale, headlineParts, DEADLINE_WORDS, PRIORITY_ORDER } from './model.js';
import { priorityText } from '../logic.js';
import { specialReason, OFFLINE_LINE } from '../words.js';
import { pct, LEGEND, exportRow } from '../latest/model.js';
import { canSentence } from '../env/does.js';
import { createNotMineLine } from '../env/not-mine-line.js';

const PRIORITY_SIGN = { 'P1+': ['p1x', true], P1: ['p1', false], P2: ['p2', false], P3: ['p3', false], P4: ['p4', false] };
const SHORT_ROWS = 8; // the same number as in styles.css
const FILTERS = ['all', 'P1+', 'P1', 'P2', 'P3', 'P4'];

// The first letter of a sentence capitalised, so the row's second line reads
// as a sentence whichever way it is filled: "Attackers can …" or, when the
// library has no words for the flaw, "Attackers use it".
// The counts a split gives, for the line of the list.
function splitCounts(split) {
  return { hidden: split.hidden.length, attacked: split.attackedHidden };
}

function capFirst(text) {
  const s = String(text ?? '');
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

export function startComparePage({ env, lineIcons, onSay, getWorld, worldIcon, notMine = null }) {
  const $ = (id) => document.getElementById(id);
  let axes = builtInAxes();
  let xId = 'epss';
  let yId = 'cvss';
  let filter = 'all';
  let active = -1;
  let showAll = false; // the phone's list in full
  let findings = [];
  let points = null;
  let world = null; // the CVEs of the world this week, while there are no systems
  let onWorld = false; // the picture shows them now
  let asked = false;
  const worldKind = new Map(); // product name -> what it is, for its icon
  let hit = []; // the drawn points, for the pointer and the keyboard

  // The line above the list (task 72): the short form, because it stands
  // beside the world rows and their count.
  const hiddenLine = notMine ? createNotMineLine({ notMine, short: true, heading: '#cmp-h1' }) : null;
  if (hiddenLine) {
    const list = $('cmp-list');
    if (list) list.before(hiddenLine.node);
  }

  function valueText(axis, v) {
    if (v === null || v === undefined) return axis.id === 'kev' ? 'not listed' : 'unknown';
    if (axis.id === 'epss') return pct(v);
    if (axis.id === 'cvss') return String(v);
    if (axis.id === 'priority') return PRIORITY_ORDER[v] || String(v);
    if (axis.id === 'deadline') return DEADLINE_WORDS[v] || String(v);
    if (axis.id === 'published' || axis.id === 'kev') return fmtDate(new Date(v).toISOString());
    return String(v);
  }

  // The names of the ends of an axis, as on the first page.
  function axisEnds(axis) {
    if (axis.id === 'epss') return { left: 'Attacks unlikely', right: 'Attacks likely →', top: '' };
    if (axis.id === 'cvss') return { left: '', right: '', top: 'More severe ↑' };
    return { left: '', right: axis.label + ' →', top: '' };
  }

  // The two pickers: only the built-in axes, and only the ones the findings
  // give a value for, so an axis of pure unknowns is never a choice. Each
  // field lists every offered axis once.
  function fillAxes() {
    // a CVE of the world has no system, so no deadline and no count of one
    const list = offeredAxes(findings, onWorld ? axes.filter((a) => a.id !== 'deadline' && a.id !== 'value') : axes);
    if (!list.some((a) => a.id === xId)) xId = (list.find((a) => a.id !== yId) || list[0] || { id: xId }).id;
    if (!list.some((a) => a.id === yId)) yId = (list.find((a) => a.id !== xId) || list[0] || { id: yId }).id;
    for (const [which, sel] of [['x', $('cmp-x')], ['y', $('cmp-y')]]) {
      const keep = which === 'x' ? xId : yId;
      sel.replaceChildren();
      for (const a of list) {
        const opt = el('option', null, a.label);
        opt.value = a.id;
        sel.append(opt);
      }
      if (list.some((a) => a.id === keep)) sel.value = keep;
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

  // Without systems the compare still has something to say: the CVEs to fix
  // first in the world, each with the product it is in. They carry no version
  // and no way in, so there is no deadline and nothing to check by hand. The
  // rows of the products the person does not have are out (task 72).
  function shownWorld(rows) {
    const list = rows || [];
    return notMine ? notMine.split(list).shown : list;
  }

  function collectWorld() {
    findings = worldRows(shownWorld(world.first || []), false);
  }

  // Rows of the world as points. `could` marks the ones that could be about a
  // system without a product: hollow, like every maybe.
  function worldRows(rows, could) {
    return rows
      .filter((t) => filter === 'all' || t.priority === filter)
      .map((t) => ({
        could,
        key: t.name + ' ' + t.cve,
        cve: t.cve,
        system: t.name,
        priority: t.priority,
        days: null,
        triage: false,
        reason: t.kev_added ? 'attackers use it' : '',
        can: t.can ? 'Attackers can ' + t.can : '',
        hand: could,
        // the public exploit of task 69, as the overview row carries it
        exploit: t.exploit === true,
        // world rows are P1+ and P1; none of them leads inside P2 (task 78)
        leads: false,
        result: {
          epss: { score: t.epss },
          cvss: t.cvss == null ? null : { score: t.cvss },
          kev: t.kev_added ? { added: t.kev_added } : null,
          published: null,
          priority: t.priority,
        },
        extra: {},
      }));
  }

  function askWorld() {
    if (asked || !getWorld) return;
    asked = true;
    getWorld()
      .then((answer) => {
        world = answer;
        for (const t of answer.first || []) worldKind.set(t.name, t.kind);
        if (document.body.dataset.view === 'compare') render(env.store.state);
      })
      .catch(() => {
        asked = false; // the next visit asks again; the two ways to start stay
      });
  }

  function iconOfPoint(p) {
    return (onWorld || p.could) && worldIcon ? worldIcon(p.system, worldKind.get(p.system)) : iconNode(systemKind(p.system), systemName(p.system), lineIcons);
  }

  function collect(st) {
    const counts = new Map();
    for (const row of st.findings) counts.set(row.system, (counts.get(row.system) || 0) + 1);
    // One row per finding: the certain ones and the ones to check by hand,
    // the latter marked so the point is drawn hollow and the text says it
    // (task 60).
    const mapRow = (r, hand) => {
      const known = st.byCve.get(r.cve) || {};
      return {
        key: r.system + ' ' + r.cve,
        cve: r.cve,
        system: r.system,
        priority: r.priority,
        days: r.days,
        triage: !!r.triage,
        reason: hand ? 'check by hand' : specialReason(r),
        can: canSentence((st.byCve.get(r.cve) || {}).facts, st.does),
        hand: !!hand,
        // the public exploit of task 69, carried by the judged finding
        exploit: r.exploit === true,
        // the order inside P2 (task 78), carried by the judged finding
        leads: r.leads === true,
        result: {
          epss: known.epss || null,
          cvss: known.cvss || null,
          published: known.published || null,
          kev: known.kev || null,
          priority: r.priority,
          days: r.days,
        },
        extra: {
          systemValue: counts.get(r.system) || 0,
        },
      };
    };
    const keeps = (r) => filter === 'all' || r.priority === filter;
    findings = st.findings.filter(keeps).map((r) => mapRow(r, false));
    for (const r of st.unsure || []) {
      if (keeps(r)) findings.push(mapRow(r, true));
    }
    const could = env.ctx.could().rows;
    for (const t of could) worldKind.set(t.name, t.kind);
    findings.push(...worldRows(could, true));
    // the most urgent leads, whichever of the two lists it came from; inside a
    // priority the certain ones stand before the maybes
    if (could.length) {
      const order = { 'P1+': 0, P1: 1, P2: 2, P3: 3, P4: 4 };
      findings.sort((a, b) => (order[a.priority] ?? 5) - (order[b.priority] ?? 5));
    }
  }

  // The place of every finding on the two chosen axes.
  function place() {
    points = comparePoints(findings, xId, yId, axes);
  }

  // The headline is the answer: a true sentence over the rows of the list,
  // naming the axes and the filter when they are not the default pair, in the
  // two tones of every view: the subject quiet, the claim in red.
  function renderHeadline() {
    const parts = headlineParts(findings, points && points.xAxis, points && points.yAxis, filter);
    const h = $('cmp-h1');
    h.replaceChildren();
    if (parts.quiet) h.append(el('span', 'h-quiet', parts.quiet));
    if (parts.answer) h.append(el('span', 'h-answer', parts.answer));
    $('cmp-lede').textContent = onWorld
      ? 'Each dot is one CVE to fix first, worldwide this week. Add your systems to see only yours.'
      : findings.some((f) => f.could)
        ? 'Each dot is one CVE. The hollow ones could be yours: name the product or the version to know.'
        : 'Each dot is one CVE in one of your systems.';
  }

  // The picture alone. What only moves the mark (a pointer or the focus on a
  // row) draws this and leaves the list: a list built again under the pointer
  // would take the row away between the press and its release.
  function drawPlot() {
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
    // below the axis line: the tick words, then the words of the ends
    const padB = 46;
    const padT = 12;
    // room at the right edge, so the "Attacks likely →" end label and the axis
    // never touch the card
    const padR = 14;
    // a finding without a value on either axis stands in the strip at the right,
    // never at a place that would read as a value
    const unknown = points.points.filter((p) => p.px === null || p.py === null).length;
    const stripW = unknown ? 80 : 0;
    const css = getComputedStyle(document.documentElement);
    const ink2 = css.getPropertyValue('--ink-2').trim() || '#565a62';
    // the y tick words stand left of the axis; the padding grows to the widest
    // of them and keeps the rotated axis name at the far left
    ctx.font = '11px system-ui, sans-serif';
    const ym = tickMarks(points.yAxis, points.spanY[0], points.spanY[1]);
    let padL = 46;
    for (const m of ym) padL = Math.max(padL, 31 + ctx.measureText(m.text).width);
    const xm = tickMarks(points.xAxis, points.spanX[0], points.spanX[1]);
    const plotW = r.width - padL - stripW - padR;
    const plotH = r.height - padT - padB;
    const sx = axisScale(points.xAxis, points.spanX[0], points.spanX[1]);
    const sy = axisScale(points.yAxis, points.spanY[0], points.spanY[1]);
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
    if (unknown) {
      ctx.textAlign = 'right';
      const kevAxis = points.xAxis.id === 'kev' || points.yAxis.id === 'kev';
      ctx.fillText(unknown + (kevAxis ? ' not listed' : ' unknown'), r.width - 6, r.height - padB + 16);
    }
    // the tick words of both axes, outside the plot so no dot stands on them. A
    // word that would touch the one before it is left out, and none is cut by
    // the edge.
    const M = 18;
    ctx.font = '11px system-ui, sans-serif';
    ctx.fillStyle = ink2;
    ctx.textAlign = 'center';
    let last = -Infinity;
    const placed = xm
      .map((m) => ({ text: m.text, t: sx(m.v), half: ctx.measureText(m.text).width / 2 }))
      .filter((m) => m.t !== null)
      .sort((a, b) => a.t - b.t);
    for (const m of placed) {
      const x = Math.min(padL + M + m.t * (plotW - 2 * M), padL + plotW + padR - 6 - m.half);
      if (x - m.half < last + 8) continue;
      last = x + m.half;
      ctx.fillText(m.text, x, r.height - padB + 16);
    }
    ctx.textAlign = 'right';
    for (const m of ym) {
      const t = sy(m.v);
      if (t === null) continue;
      ctx.fillText(m.text, padL - 6, padT + M + (1 - t) * (plotH - 2 * M) + 4);
    }
    let stripIx = 0;
    for (const [index, p] of points.points.entries()) {
      const lost = p.px === null || p.py === null;
      const x = lost ? padL + plotW + 26 + (stripIx % 4) * 12 : padL + M + p.px * (plotW - 2 * M) + p.spread.dx * 5;
      const y = p.py === null ? padT + M + ((stripIx >> 2) % 30) * 12 : padT + M + (1 - p.py) * (plotH - 2 * M) + p.spread.dy * 5;
      if (lost) stripIx += 1;
      const sign = PRIORITY_SIGN[p.priority] || ['ink-2', false];
      const color = css.getPropertyValue(sign[0] === 'p1x' ? '--p1x' : '--' + sign[0]).trim() || '#b4123a';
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
      if (p.hand) {
        // to check by hand: the same sign as its priority, hollow (task 60)
        ctx.strokeStyle = color;
        ctx.lineWidth = 2;
        ctx.stroke();
        ctx.lineWidth = 1;
      } else if (PRIORITY_SIGN[p.priority]) {
        ctx.fillStyle = color;
        ctx.fill();
      } else {
        // not rated yet: the same dashed ring as in the key
        ctx.strokeStyle = color;
        ctx.setLineDash([2, 2]);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      if (index === active) {
        ctx.strokeStyle = css.getPropertyValue('--ink').trim() || '#16171a';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(x, y, 8, 0, Math.PI * 2);
        ctx.stroke();
        ctx.lineWidth = 1;
      }
      hit.push({ x, y, p });
    }
  }

  function draw() {
    drawPlot();
    if (points) renderList();
  }

  // The rows of the list: the CVE first in bold, then the system it was found
  // in, then what attackers can do; the value of the x axis at the right, the
  // chance with the word likely when the axis is the likelihood.
  function renderList() {
    // only a phone shortens the list (styles.css): there it has no scroll of its
    // own and would push the picture out of sight
    const all = $('cmp-all');
    const long = points.points.length > SHORT_ROWS;
    $('cmp-list').classList.toggle('short', long && !showAll);
    all.hidden = !long || showAll;
    all.textContent = 'Show all ' + fmtInt(points.points.length);
    const list = $('cmp-list');
    list.replaceChildren();
    // every point is in the list; it scrolls on its own, so there is no
    // "Show more" button beside a scroll bar
    const slice = points.points;
    slice.forEach((p, i) => {
      const item = el('li');
      // one row takes the Tab, the arrow keys walk from it
      const li = el('button', 'cmp-row');
      li.type = 'button';
      li.tabIndex = i === Math.max(active, 0) ? 0 : -1;
      li.setAttribute('aria-haspopup', 'dialog');
      li.dataset.focusKey = 'cmp-' + p.key;
      li.append(iconOfPoint(p));
      const mid = el('span', 'cmp-row-mid');
      // the CVE and the system and the priority chip on one line, as on the
      // first page: the sign of the priority with its colour
      const nameLine = el('span', 'cmp-row-nameline');
      nameLine.append(el('b', 'cmp-row-cve', p.cve));
      nameLine.append(el('span', 'cmp-row-name', (onWorld || p.could ? '' : 'in ') + systemName(p.system)));
      const chip = el('span', 'cmp-chip');
      chip.append(glyph(PRIORITY_SIGN[p.priority] ? PRIORITY_SIGN[p.priority][0] : 'none'));
      chip.append(el('b', null, priorityText(p.priority)));
      nameLine.append(chip);
      // the order label of task 78 first, then the quiet "Public exploit"
      // label (task 69), beside the priority; a P1+ row has the attacked word
      // alone, and the row wraps when there is no room (styles.css), never
      // pushing the id or the chip out
      const leads = leadsTag(p);
      if (leads) nameLine.append(leads);
      const exploit = exploitTag(p.exploit, p.priority);
      if (exploit) nameLine.append(exploit);
      mid.append(nameLine);
      // the second text line: what attackers can do, and when the record has
      // no words for the flaw, the reason special to it ("attackers use it").
      // For every priority. The first letter is capitalised, so it reads as a
      // sentence. The rows to check by hand say it first (task 60).
      const what = el(
        'span',
        'cmp-row-what',
        p.hand
          ? p.can
            ? (p.could ? 'Could be yours: ' : 'Check by hand: ') + capFirst(p.can)
            : p.could
              ? 'Could be yours'
              : 'Check by hand'
          : capFirst(p.can || p.reason || '')
      );
      if (what.textContent) mid.append(what);
      li.append(mid);
      const right = el('span', 'cmp-row-right');
      // the chance through the one shared function, so a CVE never says 100%
      // here and 99% on the first page, with the word likely beside it
      right.append(
        el('span', 'cmp-row-pc', points.xAxis.id === 'epss' ? pct(p.x) + ' likely' : valueText(points.xAxis, p.x))
      );
      li.append(right);
      li.dataset.key = p.key;
      li.addEventListener('click', () => {
        active = i;
        drawPlot();
        openPoint(p);
      });
      li.addEventListener('mouseenter', () => {
        active = i;
        drawPlot();
      });
      li.addEventListener('focus', () => {
        for (const row of list.querySelectorAll('.cmp-row[tabindex="0"]')) row.tabIndex = -1;
        li.tabIndex = 0;
        active = i;
        drawPlot();
      });
      item.append(li);
      list.append(item);
    });
  }

  // The key: each priority with its sign and colour, the same signs as the
  // chips of the rows and the signs of the picture, the hollow sign of the
  // rows to check by hand, and the unknown of the end.
  const KEY_ITEMS = LEGEND.map((entry) => ({
    glyph: entry.key === 'P1+' ? 'p1x' : entry.key.toLowerCase(),
    name: entry.name,
  })).concat([
    { glyph: 'none', name: 'not rated yet' },
    { glyph: 'hand', name: 'check by hand' },
  ]);

  function renderKey() {
    const box = $('cmp-key');
    if (!box) return;
    box.replaceChildren();
    for (const item of KEY_ITEMS) {
      const span = el('span', 'cmp-key-item');
      span.append(glyph(item.glyph));
      span.append(el('span', null, item.name));
      box.append(span);
    }
  }

  // Open a CVE in the panel of the page: its own finding, or the row of the
  // world while there are no systems.
  function openPoint(p) {
    if (onWorld || p.could) {
      const t = (onWorld ? world.first || [] : env.ctx.could().rows).find((row) => row.cve === p.cve);
      if (t) env.ctx.openWorldCve(t);
      return;
    }
    const st = env.store.state;
    const row = (p.hand ? st.unsure : st.findings).find((r) => r.system === p.system && r.cve === p.cve);
    if (row) env.ctx.openCve(row);
  }

  function tip(p, x, y) {
    const box = $('cmp-tip');
    box.replaceChildren();
    const head = el('span', 'cmp-tip-head');
    head.append(iconOfPoint(p));
    head.append(document.createTextNode(' ' + systemName(p.system)));
    box.append(head);
    box.append(el('span', null, p.cve));
    if (p.hand) box.append(el('span', null, p.could ? 'could be yours' : 'check by hand'));
    box.append(el('span', null, points.xAxis.label + ': ' + valueText(points.xAxis, p.x)));
    box.append(el('span', null, points.yAxis.label + ': ' + valueText(points.yAxis, p.y)));
    box.hidden = false;
    box.style.left = Math.min(x + 12, box.parentElement.clientWidth - 180) + 'px';
    box.style.top = y + 12 + 'px';
  }

  function render(st) {
    if (hiddenLine) {
      // the counts of the rows this list stands at: the world rows while they
      // stand, the "could be yours" rows behind them, and none of the hidden
      // products in the reader's own findings
      const counts = onWorld
        ? notMine && world
          ? splitCounts(notMine.split(world.first || []))
          : { hidden: 0, attacked: 0 }
        : env.ctx.couldHidden
          ? env.ctx.couldHidden()
          : { hidden: 0, attacked: 0 };
      hiddenLine.render(counts);
    }
    const empty = $('compare-empty');
    const body = $('compare-body');
    const systems = st && st.drawing ? st.drawing.systems.filter((s) => s.kind !== 'internet') : [];
    // no connection and systems saved: the compare has no findings to place
    // yet, and says the same line the environment does, with Try again
    const offline = !!(st && st.error && st.error.code !== 'no_data') && systems.length > 0;
    $('compare-empty-main').hidden = offline;
    $('compare-offline').hidden = !offline;
    $('compare-offline-retry').hidden = !offline;
    $('compare-open-env').hidden = !offline;
    if (offline) $('compare-offline').textContent = OFFLINE_LINE;
    onWorld = !systems.length && !!world;
    if (!systems.length && !world) askWorld();
    $('cmp-start').hidden = !onWorld;
    // the world list holds only what to fix first, so the other filters go
    if (onWorld && !['all', 'P1+', 'P1'].includes(filter)) filter = 'all';
    for (const b of document.querySelectorAll('.cmp-filter')) {
      const f = b.dataset.filter;
      b.hidden = onWorld && !['all', 'P1+', 'P1'].includes(f);
      b.classList.toggle('on', f === filter);
    }
    if ((!systems.length && !onWorld) || offline) {
      empty.hidden = false;
      body.hidden = true;
      return;
    }
    empty.hidden = true;
    body.hidden = false;
    if (onWorld) collectWorld();
    else collect(st);
    fillAxes();
    place();
    renderHeadline();
    renderKey();
    draw();
  }

  $('cmp-all').addEventListener('click', () => {
    showAll = true;
    renderList();
    // the button is gone: the focus goes on to the first row it opened
    const rows = $('cmp-list').querySelectorAll('.cmp-row');
    (rows[SHORT_ROWS] || rows[0]).focus({ preventScroll: true });
  });
  $('cmp-x').addEventListener('change', () => {
    xId = $('cmp-x').value;
    // the other field lets this axis go, and the picture follows the new axis
    fillAxes();
    place();
    renderHeadline();
    draw();
  });
  $('cmp-y').addEventListener('change', () => {
    yId = $('cmp-y').value;
    fillAxes();
    place();
    renderHeadline();
    draw();
  });
  // the priority filter of the environment, with the counts
  for (const f of FILTERS) {
    const b = el('button', 'cmp-filter' + (f === filter ? ' on' : ''), f === 'all' ? 'All' : f);
    b.type = 'button';
    b.dataset.filter = f;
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
      active = points.points.indexOf(best.p);
      drawPlot();
      openPoint(best.p);
    }
  });
  $('cmp-list').addEventListener('keydown', (ev) => {
    const n = points ? points.points.length : 0;
    if (!n) return;
    const rows = [...$('cmp-list').querySelectorAll('.cmp-row')].filter((row) => row.offsetParent);
    const at = rows.indexOf(document.activeElement);
    let to;
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') to = (at + 1) % rows.length;
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') to = at <= 0 ? rows.length - 1 : at - 1;
    else if (ev.key === 'Home') to = 0;
    else if (ev.key === 'End') to = rows.length - 1;
    else return;
    ev.preventDefault();
    rows[to].focus();
  });
  window.addEventListener('resize', () => {
    if (points) draw();
  });

  $('compare-offline-retry').addEventListener('click', () => {
    env.store.start();
  });
  // the two ways to start, the same as in the empty environment
  for (const id of ['compare-example', 'cmp-example']) {
    $(id).addEventListener('click', () => {
      if (env && env.ctx && env.ctx.loadExample) env.ctx.loadExample();
    });
  }
  for (const id of ['compare-add', 'cmp-add']) {
    $(id).addEventListener('click', () => {
      window.setTimeout(() => {
        const field = $('empty-q');
        if (field) field.focus({ preventScroll: true });
      }, 0);
    });
  }

  // The export is the store's own findings, the same rows the environment
  // export builds from (task 61): the compare shows them, and its CSV says
  // what the environment CSV says, row by row. The picture draws the rows to
  // check by hand too, so the file holds them; the priority filter holds, as
  // in the picture.
  return {
    render,
    // the rows of the world while they are what the picture shows, else null;
    // the exports hold what the list shows, the hidden products are out
    worldRows: () => {
      const rows = onWorld
        ? shownWorld(world.first || [])
        : findings.length && findings.every((f) => f.could)
          ? shownWorld(env.ctx.could().rows)
          : null;
      return rows && rows.filter((t) => filter === 'all' || t.priority === filter).map(exportRow);
    },
    exportRows: () => {
      const st = env.store.state;
      const shown = (r) => filter === 'all' || r.priority === filter;
      return { rows: (st.findings || []).filter(shown), hand: (st.unsure || []).filter(shown) };
    },
  };
}