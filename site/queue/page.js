// The fix queue: one row per system to patch, the line between the rows that
// chooses how many, and the two exports. The rows come from the store through
// site/queue/model.js; this file only puts them on the page. The priority
// leads: the order and the signs follow P1+ to P4, the deadline is text. The
// chosen rows lie in one panel above the line, the rest below it.

import { el, glyph, iconNode, captureFocus, restoreFocus } from '../env-page/dom.js';
import {
  queueRows,
  handRows,
  queueHeadline,
  startBudget,
  attackedTier,
  barWidth,
  deadlineText,
  kevDueNote,
  updateText,
  repairsText,
  otherText,
  queueCsv,
  queueText,
  patchedText,
  goneCount,
  countLabel,
  PRIORITY_KEYS,
  OFFLINE_LINE,
} from './model.js';
import { INTERNET } from '../env/graph.js';
import { canSentence } from '../env/does.js';
import { versionChoice } from '../version-choice.js';

const TIER_GLYPH = { p1plus: 'p1x', p1: 'p1', p2: 'p2', p3: 'p3', p4: 'p4', unscored: 'none' };
const TIER_COLOR = { p1plus: '--p1x', p1: '--p1', p2: '--p2', p3: '--p3', p4: '--p4', unscored: '--p4' };

export function startQueuePage({ env, lineIcons, onSay }) {
  const $ = (id) => document.getElementById(id);
  let budget = 0;
  let rows = [];
  let opened = null; // the system id whose CVEs are open
  let dragging = false;
  let inited = false; // the line has taken its start position already
  // the patched rows of this visit: system id -> {name, version, prev, before}.
  // A row whose version was set stays as one patched line with its Undo; the
  // Undo sets the version back, whatever changed since, so every patched row
  // keeps its Undo and none goes dead.
  const patched = new Map();
  let focusPatched = null; // the system whose patched Undo takes the focus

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
    // the length follows the number of CVEs of the system, not the column
    bar.style.width = barWidth(row.total) + 'px';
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
      item.setAttribute('aria-label', countLabel(n, tier));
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
      if (row.near && row.update && row.near.version !== row.update.version) {
        const other = otherText(row.lead === row.near ? row.update : row.near);
        if (other) upd.append(el('span', 'q-alt', 'or ' + other));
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
      // near) or the lead is a "later than", Done opens the shared small
      // choice in the row: which version runs now.
      const done = el('button', 'btn q-done', 'Done');
      done.type = 'button';
      done.dataset.focusKey = 'q-done-' + row.system;
      done.addEventListener('click', () => startDone(row, done));
      right.append(done);
    }
    section.append(right);

    if (opened === row.system) section.append(openedNode(st, row));
    return section;
  }

  // Done sets the version. With two answers it asks first; when the library
  // only knows the fix is above a version (later_than) it asks for the version
  // you installed. The choice is the one shared component (site/version-choice.
  // js), the same the map card's "Fix" opens, and it opens inside the row.
  function startDone(row, btn) {
    const section = btn.closest('.q-row');
    const old = section.querySelector('.q-choose, .q-askver');
    if (old) old.remove();
    const want = row.lead;
    const versions = [];
    // "later than X" still has the CVE in X, so X is never offered
    if (row.update && !row.update.later_than) versions.push(row.update.version);
    if (row.near && !row.near.later_than && row.near.version !== (row.update && row.update.version)) {
      versions.push(row.near.version);
    }
    const needsLater = !!want.later_than;
    const asks = versions.length > 1 || needsLater;
    if (!asks) {
      setVersion(row, want.version);
      return;
    }
    let choice = null;
    choice = versionChoice({
      question: 'Which version runs now?',
      versions,
      fieldLabel: versions.length ? 'or the version you run' : 'the version you run',
      onPick: (v) => {
        if (choice) choice.remove();
        setVersion(row, v);
      },
    });
    section.append(choice);
    const field = choice.querySelector('input');
    if (field) field.focus();
  }

  function setVersion(row, version) {
    patched.set(row.system, {
      name: row.name,
      version,
      prev: row.version || null,
      before: row.cves.map((c) => c.cve),
    });
    focusPatched = row.system;
    env.ctx.setDrawing(
      (drawing) => ({
        systems: drawing.systems.map((s) => (s.id === row.system ? Object.assign({}, s, { version }) : s)),
        seq: drawing.seq,
      }),
      row.name + ' set to ' + version
    );
  }

  // The patched row of this visit: one line with the version set, the count
  // of the CVEs gone with it, and the Undo that brings the row back.
  function patchedNode(st, sysId) {
    const p = patched.get(sysId);
    const section = el('section', 'q-patched');
    const line = el('div', 'q-patched-line');
    line.append(el('span', 'q-patched-text', patchedText(p.name, p.version, goneCount(p.before, st, sysId))));
    const undo = el('button', 'link', 'Undo');
    undo.type = 'button';
    undo.dataset.focusKey = 'q-unpatch-' + sysId;
    undo.addEventListener('click', () => unpatch(sysId));
    line.append(' ', undo);
    section.append(line);
    return section;
  }

  // The Undo of one patched row: its version back, so the row, the version
  // and the headline come back. It is right whatever changed since, because
  // it names its own system and its own old version.
  function unpatch(sysId) {
    const p = patched.get(sysId);
    if (!p) return;
    patched.delete(sysId);
    env.ctx.setDrawing(
      (drawing) => ({
        systems: drawing.systems.map((s) =>
          s.id === sysId ? Object.assign({}, s, { version: p.prev }) : s
        ),
        seq: drawing.seq,
      }),
      p.prev ? p.name + ' set to ' + p.prev : p.name + ' version cleared'
    );
  }

  // One count of the "Check by hand" rows: the sign with the number, and the
  // words a screen reader gets.
  function handCount(kind, n, word) {
    const item = el('span', 'q-hand-count-item');
    item.setAttribute('aria-label', word);
    const g = el('span', 'q-sign');
    g.setAttribute('aria-hidden', 'true');
    g.append(glyph(kind));
    item.append(g, el('b', null, String(n)));
    return item;
  }

  // The "Check by hand" part under the rows: one row per system with a P1+
  // or P1 to check, with what to do, the counts and "Open". They are not
  // moved by the line and not in the promise of the headline (task 60).
  function handSection(hand) {
    const section = el('section', 'q-hand');
    const head = el('div', 'q-hand-head');
    head.append(el('span', 'q-hand-title', 'Check by hand'));
    const total = hand.reduce((n, r) => n + r.total, 0);
    head.append(el('span', 'q-hand-count', total + (total === 1 ? ' CVE to check' : ' CVEs to check')));
    section.append(head);
    for (const r of hand) {
      const row = el('div', 'q-hand-row');
      row.append(iconNode(r.kind, r.name, lineIcons));
      const text = el('div', 'q-hand-text');
      text.append(el('span', 'q-hand-name', r.name + (r.version ? ' ' + r.version : '')));
      text.append(
        el(
          'span',
          'q-hand-do',
          r.version ? 'Compare your version with the vendor’s advisory' : 'Give its version'
        )
      );
      row.append(text);
      const counts = el('div', 'q-hand-counts');
      if (r.p1plus) counts.append(handCount('p1x', r.p1plus, r.p1plus + ' attacked'));
      if (r.p1) counts.append(handCount('p1', r.p1, r.p1 + ' severe and likely'));
      row.append(counts);
      const open = el('button', 'btn', 'Open');
      open.type = 'button';
      open.dataset.focusKey = 'q-hand-open-' + r.system;
      open.setAttribute('aria-label', 'Open ' + r.name + ' in the environment');
      open.addEventListener('click', () => openInEnv(r.system));
      row.append(open);
      section.append(row);
    }
    return section;
  }

  // "Open" goes to the system in the environment: the drawing selects it and
  // the list opens its row, so the person lands on it in either form.
  function openInEnv(id) {
    window.location.hash = '#environment';
    window.setTimeout(() => {
      if (!env || !env.ctx) return;
      if (env.ctx.select) env.ctx.select(id);
      if (env.ctx.openRow) env.ctx.openRow(id);
    }, 0);
  }

  function render(st) {
    const empty = $('queue-empty');
    const body = $('queue-body');
    const systems = st && st.drawing ? st.drawing.systems.filter((s) => s.kind !== INTERNET) : [];
    // no connection and systems saved: the queue has nothing to judge yet, and
    // says the same line the environment does, with the button to try again
    const offline =
      !!(st && st.error && st.error.code !== 'no_data') && systems.length > 0;
    $('queue-empty-main').hidden = offline;
    $('queue-offline').hidden = !offline;
    $('queue-offline-retry').hidden = !offline;
    $('queue-open-env').hidden = !offline;
    if (offline) $('queue-offline').textContent = OFFLINE_LINE;
    if (!systems.length || offline) {
      empty.hidden = false;
      body.hidden = true;
      return;
    }
    empty.hidden = true;
    body.hidden = false;
    // the answer for a new version comes after the first draw, and the rows are
    // built again: the control with the focus keeps it
    captureFocus();
    rows = queueRows(st);
    if (!inited && rows.length) {
      budget = startBudget(rows, attackedTier(rows));
      inited = true;
    }
    // the systems with a P1+ or P1 to check by hand: the part under the rows,
    // and the headline when no certain row stands at all (task 60)
    const hand = handRows(st).filter((r) => r.p1plus + r.p1 > 0);
    const css = getComputedStyle(document.documentElement);
    const head = queueHeadline(rows, budget);
    if (!rows.length && hand.length) {
      // no certain rows at all: the headline is the ones to check by hand,
      // never an empty page
      const attacked = hand.reduce((n, r) => n + r.p1plus, 0);
      head.line1 = 'Check ' + hand.length + (hand.length === 1 ? ' system' : ' systems') + ' by hand.';
      head.line2 = '';
      const urgent = hand.reduce((n, r) => n + r.p1, 0);
      const [n, word] = attacked ? [attacked, ' attacked CVE'] : [urgent, ' urgent CVE'];
      head.subline = n + word + (n === 1 ? '' : 's') + ' may apply.';
    }
    const quiet = (st.unsure || []).length;
    if (!rows.length && !hand.length && quiet) {
      head.subline = quiet + (quiet === 1 ? ' CVE' : ' CVEs') + ' to check by hand, none of them urgent. Your environment lists them.';
    }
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

    // a patched entry whose version is no longer the one in the drawing was
    // undone or overwritten elsewhere: the line goes and the row stands again
    for (const [id, p] of [...patched]) {
      const sys = st.drawing.systems.find((s) => s.id === id);
      if (!sys || (sys.version || null) !== (p.version || null)) patched.delete(id);
    }
    const rowIds = new Set(rows.map((r) => r.system));
    const patchedTail = [];
    for (const id of patched.keys()) if (!rowIds.has(id)) patchedTail.push(id);

    const chosen = rows.slice(0, budget);
    const rest = rows.slice(budget);
    const panel = $('queue-panel');
    const lower = $('queue-lower');
    panel.replaceChildren();
    lower.replaceChildren();
    // a patched system that still has CVEs keeps its row under the line: an
    // update that repairs 28 of 350 must not hide the other 322
    const place = (into, row) => {
      if (patched.has(row.system)) into.append(patchedNode(st, row.system));
      into.append(rowNode(st, row, css));
    };
    for (const row of chosen) place(panel, row);
    for (const row of rest) place(lower, row);
    // a patched system whose CVEs are all gone is no longer a row; its line
    // stands at the end, so nothing done is lost from sight
    for (const id of patchedTail) lower.append(patchedNode(st, id));
    // the "Check by hand" part stands under the rows, last (task 60)
    if (hand.length) lower.append(handSection(hand));
    panel.hidden = !panel.children.length;
    lower.hidden = !lower.children.length;

    // the line between the rows and its handle; with no certain rows there is
    // nothing for it to choose, so it stays away
    const max = Math.max(1, rows.length);
    const line = $('queue-line');
    line.hidden = !rows.length;
    const handle = $('queue-handle');
    handle.textContent = 'I can patch ' + budget;
    handle.style.left = 'clamp(4.5rem, ' + (budget / max) * 100 + '%, 100% - 4.5rem)';
    const range = $('queue-range');
    range.max = String(rows.length);
    range.value = String(budget);
    positionHandle();
    // the Undo of the row just patched takes the focus, so the keyboard is
    // already on the way back
    if (focusPatched) {
      const id = focusPatched;
      focusPatched = null;
      const btn = document.querySelector('[data-focus-key="q-unpatch-' + id + '"]');
      if (btn) btn.focus({ preventScroll: true });
    } else {
      restoreFocus();
    }
  }

  function positionHandle() {
    const line = $('queue-line');
    const handle = $('queue-handle');
    const max = Math.max(1, rows.length);
    handle.style.left = 'clamp(4.5rem, ' + (budget / max) * 100 + '%, 100% - 4.5rem)';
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
    const st = env && env.store ? env.store.state : null;
    const text = queueText(rows, st);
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
    const st = env && env.store ? env.store.state : null;
    download('cveque-queue.csv', queueCsv(rows, st), 'text/csv');
    onSay && onSay('The queue CSV download started.');
  });

  $('queue-offline-retry').addEventListener('click', () => {
    env.store.start();
  });
  // the two ways to start, the same as in the empty environment: the example
  // company, or the field that adds the first system
  $('queue-example').addEventListener('click', () => {
    if (env && env.ctx && env.ctx.loadExample) env.ctx.loadExample();
  });
  $('queue-add').addEventListener('click', () => {
    window.setTimeout(() => {
      const field = $('empty-q');
      if (field) field.focus({ preventScroll: true });
    }, 0);
  });

  return {
    render,
    reset() {
      budget = 0;
      opened = null;
      inited = false;
      patched.clear();
      focusPatched = null;
    },
  };
}