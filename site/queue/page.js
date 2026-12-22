// The fix queue: one row per system to patch, the line between the rows that
// chooses how many, and the two exports. The rows come from the store through
// site/queue/model.js; this file only puts them on the page. The priority
// leads: the order and the signs follow P1+ to P4, the deadline is text. The
// chosen rows lie in one panel above the line, the rest below it.

import { el, glyph, iconNode } from '../env-page/dom.js';
import {
  queueRows,
  queueHeadline,
  startBudget,
  attackedTier,
  deadlineText,
  kevDueNote,
  updateText,
  repairsText,
  queueCsv,
  queueText,
  PRIORITY_KEYS,
} from './model.js';
import { INTERNET } from '../env/graph.js';
import { canSentence } from '../env/does.js';

const TIER_GLYPH = { p1plus: 'p1x', p1: 'p1', p2: 'p2', p3: 'p3', p4: 'p4', unscored: 'none' };
const TIER_COLOR = { p1plus: '--p1x', p1: '--p1', p2: '--p2', p3: '--p3', p4: '--p4', unscored: '--p4' };

export function startQueuePage({ env, lineIcons, onSay }) {
  const $ = (id) => document.getElementById(id);
  let budget = 0;
  let rows = [];
  let opened = null; // the system id whose CVEs are open
  let dragging = false;
  let inited = false; // the line has taken its start position already

  const reduced = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function download(name, text, type) {
    const blob = new Blob([text], { type });
    const url = URL.createObjectURL(blob);
    const link = el('a');
    link.href = url;
    link.download = name;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // The bar of one row: one element per priority that is present, never one
  // per CVE, with the counts and their signs below it.
  function barNode(row, css) {
    const box = el('div', 'q-barbox');
    const bar = el('div', 'q-bar');
    for (const tier of PRIORITY_KEYS) {
      const n = row.counts[tier];
      if (!n) continue;
      const seg = el('span', 'q-seg');
      seg.style.flex = String(n);
      seg.style.background = css.getPropertyValue(TIER_COLOR[tier]).trim() || '#8b8f97';
      bar.append(seg);
    }
    box.append(bar);
    const counts = el('div', 'q-counts');
    for (const tier of PRIORITY_KEYS) {
      const n = row.counts[tier];
      if (!n) continue;
      const item = el('span', 'q-count');
      item.setAttribute('aria-label', n + ' ' + tier);
      const g = el('span', 'q-sign');
      g.setAttribute('aria-hidden', 'true');
      g.append(glyph(TIER_GLYPH[tier]));
      item.append(g, el('b', null, String(n)));
      counts.append(item);
    }
    box.append(counts);
    return box;
  }

  function sign(priority) {
    const span = el('span', 'q-sign');
    span.setAttribute('aria-hidden', 'true');
    span.append(glyph(TIER_GLYPH[({ 'P1+': 'p1plus', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' })[priority] || 'unscored']));
    return span;
  }

  // The CVEs of one system, opened under its row: the sign, the CVE, the
  // deadline, the reason and CISA's own date when it has passed.
  function openedNode(st, row) {
    const box = el('div', 'q-opened');
    const css = getComputedStyle(document.documentElement);
    for (const c of row.cves) {
      const line = el('div', 'q-cve');
      const head = el('span', 'q-cve-head');
      head.append(sign(c.priority), el('span', 'q-cve-id', c.cve));
      const tip = el('span', 'q-cve-tip');
      tip.textContent = deadlineText(c.days) + (c.reason ? ' · ' + c.reason : '');
      line.append(head, tip);
      const result = st.byCve && st.byCve.get(c.cve);
      const can = result ? canSentence(result.facts, st.does) : '';
      if (can) line.append(el('span', 'q-cve-can', can));
      const kev = result ? kevDueNote(result, new Date()) : '';
      if (kev) line.append(el('span', 'q-cve-kev', kev));
      if (c.triage) line.append(el('span', 'q-cve-triage', 'Look for signs of compromise first, and save evidence'));
      void css;
      box.append(line);
    }
    return box;
  }

  function rowNode(st, row, css) {
    const section = el('section', 'q-row');
    const open = el('button', 'q-open');
    open.type = 'button';
    open.setAttribute('aria-expanded', String(opened === row.system));
    open.setAttribute('aria-label', 'Open the CVEs of ' + row.name);
    open.append(iconNode(row.kind, row.name, lineIcons));
    open.addEventListener('click', () => {
      opened = opened === row.system ? null : row.system;
      render(env.store.state);
    });
    section.append(open);

    const text = el('div', 'q-text');
    const nameLine = el('div', 'q-nameline');
    nameLine.append(el('span', 'q-name', row.name));
    const sub = el('div', 'q-sub');
    sub.append(document.createTextNode((row.version || '') + (row.triage ? ' · ' : '')));
    if (row.triage) sub.append(el('span', 'q-triage', 'check for signs of attack first'));
    nameLine.append(sub);
    text.append(nameLine);

    const upd = el('div', 'q-update');
    if (row.versionForm === 'unknown') {
      // the version does not look like the ones in the data: say so, with the
      // example and where to find it, and never a repair number or a tick
      let text = 'This version does not look like the ones in the data.';
      if (row.versionExample) text += ' Example: ' + row.versionExample;
      if (row.versionWhere) text += ' (' + row.versionWhere + ')';
      upd.append(el('span', 'q-vform', text));
    } else if (row.lead) {
      const t = el('span', 'q-update-to', updateText(row.lead));
      if (!row.lead.later_than) t.title = 'or later';
      upd.append(t);
      const rep = repairsText(row.lead);
      if (rep) upd.append(el('span', 'q-repairs', rep));
      // the other version, quiet, when both are there: "or X: all N" in the
      // small grey style, with the same repairs text rule as the lead
      if (row.near && row.lead === row.near && row.update) {
        const other = row.update;
        const rep2 = repairsText(other);
        const tail = rep2 ? ': ' + rep2 : ': all ' + other.of;
        upd.append(el('span', 'q-alt', 'or ' + other.version + tail));
      } else if (row.near && row.lead === row.update) {
        const nearRep = repairsText(row.near);
        if (nearRep) upd.append(el('span', 'q-alt', row.near.version + ' ' + nearRep));
      }
    } else {
      const no = el('span', 'q-nofix');
      no.append(document.createTextNode('No fix is named. Look at the vendor’s page. '));
      const link = el('a', 'q-link', row.cves[0] ? row.cves[0].cve : '');
      if (row.cves[0]) link.href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(row.cves[0].cve);
      link.target = '_blank';
      link.rel = 'noopener';
      no.append(link);
      upd.append(no);
    }
    section.append(text);
    section.append(upd);
    section.append(barNode(row, css));

    const right = el('div', 'q-right');
    if (row.versionForm === 'unknown') {
      // a field to correct the version; no Done and no tick for a version the
      // data does not recognise
      const field = el('input', 'q-fixver');
      field.type = 'text';
      field.placeholder = 'the version you run';
      field.setAttribute('aria-label', 'the version you run');
      field.value = row.version || '';
      const ok = el('button', 'btn', 'Set');
      ok.type = 'button';
      ok.addEventListener('click', () => {
        const v = field.value.trim();
        if (v) setVersion(row, v);
      });
      field.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') {
          const v = field.value.trim();
          if (v) setVersion(row, v);
        }
      });
      right.append(field, ok);
    } else if (row.lead) {
      // one Done button per row. When the row has two answers (update and
      // near) or the lead is a "later than", Done opens a small choice in the
      // row: which version runs now, the versions as buttons and a field.
      const twoAnswers = !!(row.update && row.near && row.update.version !== row.near.version);
      const done = el('button', 'btn q-done', 'Done');
      done.type = 'button';
      done.addEventListener('click', () => startDone(row, done, twoAnswers));
      right.append(done);
    }
    section.append(right);

    if (opened === row.system) section.append(openedNode(st, row));
    return section;
  }

  // Done sets the version. With two answers it asks first; when the library
  // only knows the fix is above a version (later_than) it asks for the
  // version you installed. The choice opens inside the row, not a dialog.
  function startDone(row, btn, twoAnswers) {
    const section = btn.closest('.q-row');
    const old = section.querySelector('.q-choose, .q-askver');
    if (old) old.remove();
    const want = row.lead;
    const options = [];
    if (row.update) options.push({ version: row.update.version, later: !!row.update.later_than });
    if (row.near && row.near.version !== (row.update && row.update.version)) {
      options.push({ version: row.near.version, later: !!row.near.later_than });
    }
    const needsChoice = twoAnswers || (options.length > 1);
    const needsLater = want.later_than || (needsChoice && options.some((o) => o.later));
    if (!needsChoice && !needsLater) {
      setVersion(row, want.version);
      return;
    }
    const ask = el('div', needsChoice ? 'q-choose' : 'q-askver');
    if (needsChoice) {
      const head = el('p', 'q-choose-q', 'Which version runs now?');
      ask.append(head);
      const opts = el('div', 'q-choose-opts');
      for (const opt of options) {
        const b = el('button', 'btn q-choose-opt', opt.version);
        b.type = 'button';
        b.addEventListener('click', () => {
          ask.remove();
          setVersion(row, opt.version);
        });
        opts.append(b);
      }
      ask.append(opts);
    }
    const field = el('input');
    field.type = 'text';
    field.placeholder = needsChoice ? 'or the version you run' : 'the version you installed';
    field.setAttribute('aria-label', needsChoice ? 'or the version you run' : 'the version you installed');
    const ok = el('button', 'btn', 'Set');
    ok.type = 'button';
    ok.addEventListener('click', () => {
      const v = field.value.trim();
      if (v) {
        ask.remove();
        setVersion(row, v);
      }
    });
    field.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        const v = field.value.trim();
        if (v) {
          ask.remove();
          setVersion(row, v);
        }
      }
    });
    ask.append(field, ok);
    section.append(ask);
    field.focus();
  }

  function setVersion(row, version) {
    env.ctx.setDrawing(
      (drawing) => ({
        systems: drawing.systems.map((s) => (s.id === row.system ? Object.assign({}, s, { version }) : s)),
        seq: drawing.seq,
      }),
      row.name + ' set to ' + version
    );
  }

  function render(st) {
    const empty = $('queue-empty');
    const body = $('queue-body');
    const systems = st && st.drawing ? st.drawing.systems.filter((s) => s.kind !== INTERNET) : [];
    if (!systems.length) {
      empty.hidden = false;
      body.hidden = true;
      return;
    }
    empty.hidden = true;
    body.hidden = false;
    rows = queueRows(st);
    if (!inited && rows.length) {
      budget = startBudget(rows, attackedTier(rows));
      inited = true;
    }
    const css = getComputedStyle(document.documentElement);
    const head = queueHeadline(rows, budget);
    $('queue-line1').textContent = head.line1;
    $('queue-line2').textContent = head.line2;
    const sub = $('queue-subline');
    sub.replaceChildren(document.createTextNode(head.subline));
    // the systems whose attacked CVEs have no fix yet, as links that open the row
    if (head.noFixSystems.length) {
      head.noFixSystems.forEach((s, i) => {
        if (i) sub.append(document.createTextNode(', '));
        const a = el('button', 'q-nofix-link', s.name);
        a.type = 'button';
        a.addEventListener('click', () => {
          opened = s.system;
          render(env.store.state);
        });
        sub.append(a);
      });
      sub.append(document.createTextNode('.'));
    }

    const chosen = rows.slice(0, budget);
    const rest = rows.slice(budget);
    const panel = $('queue-panel');
    const lower = $('queue-lower');
    panel.replaceChildren();
    lower.replaceChildren();
    for (const row of chosen) panel.append(rowNode(st, row, css));
    for (const row of rest) lower.append(rowNode(st, row, css));
    panel.hidden = !chosen.length;
    lower.hidden = !rest.length;

    // the line between the rows and its handle
    const max = Math.max(1, rows.length);
    const line = $('queue-line');
    line.hidden = false;
    const handle = $('queue-handle');
    handle.textContent = 'I can patch ' + budget;
    handle.style.left = (budget / max) * 100 + '%';
    const range = $('queue-range');
    range.max = String(rows.length);
    range.value = String(budget);
    positionHandle();
  }

  function positionHandle() {
    const line = $('queue-line');
    const handle = $('queue-handle');
    const max = Math.max(1, rows.length);
    handle.style.left = (budget / max) * 100 + '%';
    void line;
  }

  // The handle can be dragged with the mouse or a finger; the hidden range
  // underneath carries the keyboard and the screen reader.
  function dragTo(clientX) {
    const line = $('queue-line');
    const r = line.getBoundingClientRect();
    const frac = Math.min(1, Math.max(0, (clientX - r.left) / r.width));
    const next = Math.round(frac * rows.length);
    if (next !== budget) {
      budget = next;
      $('queue-range').value = String(budget);
      render(env.store.state);
    }
  }

  $('queue-handle').addEventListener('pointerdown', (ev) => {
    dragging = true;
    $('queue-handle').setPointerCapture(ev.pointerId);
    ev.preventDefault();
  });
  $('queue-handle').addEventListener('pointermove', (ev) => {
    if (dragging) dragTo(ev.clientX);
  });
  $('queue-handle').addEventListener('pointerup', () => {
    dragging = false;
  });
  $('queue-range').addEventListener('input', () => {
    budget = Number($('queue-range').value) || 0;
    render(env.store.state);
  });
  $('queue-range').addEventListener('focus', () => $('queue-handle').classList.add('q-focus'));
  $('queue-range').addEventListener('blur', () => $('queue-handle').classList.remove('q-focus'));

  $('queue-copy').addEventListener('click', () => {
    const text = queueText(rows);
    const done = () => onSay && onSay('The queue is on the clipboard.');
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  });

  function fallbackCopy(text, done) {
    const area = el('textarea');
    area.value = text;
    document.body.append(area);
    area.select();
    try {
      document.execCommand('copy');
      done();
    } catch {
      onSay && onSay('The clipboard is not available here.');
    }
    area.remove();
  }

  $('queue-csv').addEventListener('click', () => {
    download('cveque-queue.csv', queueCsv(rows), 'text/csv');
    onSay && onSay('The queue CSV download started.');
  });

  return {
    render,
    reset() {
      budget = 0;
      opened = null;
      inited = false;
    },
  };
}