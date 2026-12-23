// "What to fix first": one group per system, most urgent first. The head of a
// group carries the icon, the name and version, the update that repairs the
// flaws, the reachability once, and the deadline at the right. A CVE is one
// line: its sign, the id, the reason that is special to it, and the priority.
// Three CVEs show at first, then "Show N more"; five groups at first, then
// "Show N more systems".
//
// "Check by hand" is a group of its own at the end: the maybe findings, most
// urgent first, with their real priority, their doubt and their system's
// name, ten rows at first, then "Show N more". They are never mixed into the
// sure counts.
//
// The open rows are kept between renders, so an answer arriving does not shut
// what the reader has open.

import { el, glyph, iconNode, plural, fmtDate } from './dom.js';
import { judge, inOrder } from '../env/brain.js';
import { INTERNET } from '../env/graph.js';
import { canSentence } from '../env/does.js';
import { updateText, repairsText } from '../version-text.js';

// The sign of each priority, as on the list page.
const PRIORITY_GLYPH = { 'P1+': 'p1x', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' };
const FILTER_PRIORITY = { p1: 'P1', p2: 'P2', p3: 'P3', p4: 'P4' };

// What each doubt of a maybe finding says, in words. The "update" doubt is
// about the exact update or patch level the CVE names, which the version you
// run may or may not carry: "A later update may fix it" was wrong for someone
// who runs the old one (task 60).
const WHY_WORDS = {
  platform: 'Applies only together with other software',
  update: 'Depends on the exact update or patch level',
  version: 'Depends on your exact version',
};

// The rows of the "Check by hand" list at a time, then "Show N more", as the
// sure groups do; a system can hold more than a thousand of them.
const HAND_STEP = 10;

// What each estimated fact means, for the line that explains it.
const ESTIMATED_WORDS = {
  kev: 'whether attackers use it',
  automatable: 'whether the attack can be automated (assumed no)',
  impact: 'how much control it gives (assumed full)',
  network: 'whether it works over the network',
  weakness: 'the type of weakness',
};

// The sign of one priority, without a number (the row's id and reason carry
// the rest of the line).
function prioritySign(priority) {
  const span = el('span', 'sign');
  span.setAttribute('aria-hidden', 'true');
  span.append(glyph(PRIORITY_GLYPH[priority] || 'none'));
  return span;
}

function deadlineText(days) {
  return days === null || days === undefined ? 'at the next upgrade' : days + ' days';
}

// The small deadline note on a CVE row.
function deadlineSmall(days) {
  if (days === 3) return 'fix within 3 days';
  if (days === 14) return 'fix within 14 days';
  if (days === 60) return 'fix within two months';
  return 'at the next upgrade';
}

// The detail id of one CVE row: ids are letters, digits and dashes, so the
// system id and the CVE id are safe to join.
function detailId(systemId, cve) {
  return 'cvedet-' + systemId + '-' + cve;
}

// The reason that is special to this flaw, in a few words, in the same words
// as the queue and the compare.
function specialReason(row) {
  const has = (code) => (row.reasons || []).some((r) => r.code === code);
  if (row.attacked) return 'attackers use it';
  if (has('automation_yes')) return 'can be automated';
  if (has('impact_total')) return 'gives full control';
  if (row.held) return 'a guard holds it';
  return 'no known attacks';
}

export function createFixes(ctx) {
  const $ = (id) => document.getElementById(id);
  const list = $('fix-list');
  const openCves = new Set(); // system id + CVE
  const shownMore = new Set(); // system ids whose CVE list is fully shown
  let showAllGroups = false; // the five-groups-at-first switch
  let handShownAll = false; // the "Check by hand" list in full
  let pendingFocus = null; // a focus key to put the cursor on after a render

  function cveKey(systemId, cve) {
    return systemId + '\u0000' + cve;
  }

  function matchesFilter(row, filter) {
    if (!filter || filter === 'hand') return true;
    if (filter === 'p1plus') return row.priority === 'P1+';
    return row.priority === FILTER_PRIORITY[filter];
  }

  function render(st, filter) {
    const byId = new Map(st.drawing.systems.map((s) => [s.id, s]));
    // the reachability, judged once for all systems, shown once per group
    const reach = new Map();
    const real = st.drawing.systems.filter((s) => s.kind !== INTERNET);
    if (st.knowledge && real.length) {
      const rows = judge(st.drawing, real.map((s) => ({ system: s.id })), st.knowledge);
      rows.forEach((row, i) => {
        const reason = row.reasons.find((r) => r.code.startsWith('exposure_'));
        reach.set(real[i].id, {
          exposed: row.exposed,
          via: reason ? reason.via || null : null,
        });
      });
    }
    const reachLabel = (id) => {
      const r = reach.get(id);
      if (!r) return '';
      if (!r.exposed) return 'not reachable from outside';
      if (r.via) {
        const sys = byId.get(r.via);
        return 'through ' + (sys ? sys.name : r.via);
      }
      return 'reachable from the internet';
    };

    const sections = [];
    const showHand = filter === 'hand';

    // the sure findings, by system
    const bySystem = new Map();
    for (const row of st.findings) {
      if (!bySystem.has(row.system)) bySystem.set(row.system, []);
      bySystem.get(row.system).push(row);
    }
    // the systems in the order of their first CVE in inOrder (st.findings is
    // already sorted that way), so the most urgent system leads
    const systemIds = [];
    const seenSys = new Set();
    for (const row of inOrder(st.findings)) {
      if (seenSys.has(row.system)) continue;
      seenSys.add(row.system);
      systemIds.push(row.system);
    }

    if (!showHand) {
      const shown = showAllGroups ? systemIds : systemIds.slice(0, 5);
      for (const sysId of shown) {
        const rows = bySystem.get(sysId).filter((r) => matchesFilter(r, filter));
        if (!rows.length) continue;
        sections.push(group(st, sysId, rows, reachLabel(sysId)));
      }
      if (!showAllGroups && systemIds.length > 5) {
        const more = el('button', 'fix-more', 'Show ' + (systemIds.length - 5) + ' more systems');
        more.type = 'button';
        more.dataset.focusKey = 'more-groups';
        more.addEventListener('click', () => {
          showAllGroups = true;
          ctx.render();
        });
        sections.push(more);
      }
    }

    // "Check by hand" at the end, on its own
    if (st.unsure.length && (!filter || showHand)) {
      const rows = st.unsure.filter((r) => (showHand ? true : matchesFilter(r, filter)));
      if (rows.length) sections.push(handGroup(st, rows));
    }

    if (!sections.length) {
      list.replaceChildren(emptyNote(st, filter));
      return;
    }
    list.replaceChildren(...sections);
    if (pendingFocus) {
      const target = list.querySelector('[data-focus-key="' + pendingFocus + '"]');
      pendingFocus = null;
      if (target) target.focus({ preventScroll: true });
    }
  }

  function group(st, sysId, rows, reach) {
    const system = st.drawing.systems.find((s) => s.id === sysId);
    const section = el('section', 'fix-group');
    const info = st.systemInfo.get(sysId) || {};

    const head = el('div', 'fix-group-head');
    head.append(iconNode(system ? system.kind : sysId, system ? system.name : sysId, ctx.lineIcons));
    const text = el('div', 'fix-head-text');
    text.append(
      el('span', 'fix-head-name', system ? system.name + (system.version ? ' ' + system.version : '') : sysId)
    );
    if (info.update) {
      // the one text for the update and the repair count: "Update to later
      // than 8.4.8" when the library only knows the fix is above it, never
      // "8.4.8 or later", and the repairs from repairsText
      const to = updateText(info.update);
      const rep = repairsText(info.update);
      text.append(el('span', 'fix-head-update', rep ? to + ': ' + rep : to));
    }
    if (reach) text.append(el('span', 'fix-head-reach', reach));
    head.append(text);
    head.append(el('span', 'fix-head-deadline', deadlineText(rows[0].days)));
    section.append(head);

    const ul = el('ul', 'fix-cves');
    const showAll = shownMore.has(sysId);
    const shown = showAll ? rows : rows.slice(0, 3);
    for (const row of shown) ul.append(cveRow(st, row, false));
    section.append(ul);

    if (!showAll && rows.length > 3) {
      const more = el('button', 'fix-more', 'Show ' + (rows.length - 3) + ' more');
      more.type = 'button';
      more.dataset.focusKey = 'more-' + sysId;
      more.addEventListener('click', () => {
        shownMore.add(sysId);
        pendingFocus = 'cve-' + sysId + '-' + rows[3].cve;
        ctx.render();
      });
      section.append(more);
    }
    return section;
  }

  function handGroup(st, rows) {
    const section = el('section', 'fix-group fix-hand');
    const head = el('div', 'fix-group-head');
    const text = el('div', 'fix-head-text');
    text.append(el('span', 'fix-head-name', 'Check by hand'));
    head.append(text);
    head.append(el('span', 'fix-head-deadline', plural(rows.length, 'CVE') + ' to check'));
    section.append(head);
    const ul = el('ul', 'fix-cves');
    // the rows come in order, most urgent first (the store sorts them the
    // same way as the findings); ten at a time, then "Show N more" (task 60)
    const shown = handShownAll ? rows : rows.slice(0, HAND_STEP);
    for (const row of shown) ul.append(cveRow(st, row, true));
    section.append(ul);
    if (!handShownAll && rows.length > HAND_STEP) {
      const more = el('button', 'fix-more', 'Show ' + (rows.length - HAND_STEP) + ' more');
      more.type = 'button';
      more.dataset.focusKey = 'more-hand';
      more.addEventListener('click', () => {
        handShownAll = true;
        ctx.render();
      });
      section.append(more);
    }
    return section;
  }

  function cveRow(st, row, hand) {
    const li = el('li', 'fix-cve');
    const key = cveKey(row.system, row.cve);
    const isOpen = openCves.has(key);
    const result = st.byCve.get(row.cve);

    const btn = el('button', 'fix-cve-row');
    btn.type = 'button';
    btn.setAttribute('aria-expanded', String(isOpen));
    btn.setAttribute('aria-controls', detailId(row.system, row.cve));
    btn.dataset.focusKey = 'cve-' + row.system + '-' + row.cve;
    btn.append(prioritySign(row.priority));
    btn.append(el('span', 'fix-cve-id', row.cve));
    if (hand) {
      // the system's name above the doubt, so a row of the shared "Check by
      // hand" list says where its CVE is (task 60)
      const system = st.drawing.systems.find((s) => s.id === row.system);
      const reason = el('span', 'fix-cve-reason');
      reason.append(el('span', 'fix-cve-sys', system ? system.name : row.system));
      reason.append(document.createTextNode(WHY_WORDS[row.why] || row.why || ''));
      btn.append(reason);
    } else {
      btn.append(el('span', 'fix-cve-reason', specialReason(row)));
    }
    btn.append(el('span', 'fix-cve-days', deadlineSmall(row.days)));
    const pr = el('span', 'fix-cve-pr', row.priority || 'Unscored');
    btn.append(pr);
    if (row.priority && row.base && row.priority !== row.base) {
      btn.append(el('span', 'fix-cve-was', 'was ' + row.base));
    }
    btn.addEventListener('click', () => {
      if (openCves.has(key)) openCves.delete(key);
      else openCves.add(key);
      ctx.render();
    });
    li.append(btn);

    if (isOpen) li.append(cveDetail(st, row, result, hand));
    return li;
  }

  function cveDetail(st, row, result, hand) {
    const box = el('div', 'fix-cve-detail');
    box.id = detailId(row.system, row.cve);

    // the priority the lookup gave, with the reason it gave
    const why = result && (result.priority_reason || result.reason);
    if (row.priority) {
      box.append(
        el('p', 'fix-prio', 'Priority ' + row.priority + (why ? ': ' + why : ''))
      );
    }
    // what attackers can do, from the library's words for its first CWE
    const can = result ? canSentence(result.facts, st.does) : '';
    if (can) box.append(el('p', 'fix-can', can));
    // what changed here, and why, when the environment lowered it
    const lowered = (row.reasons || []).find((r) => r.code === 'lowered');
    if (lowered) box.append(el('p', 'fix-lowered', lowered.text));
    // CISA's deadline is extra information, with the reasons that drive it
    box.append(el('p', 'fix-deadline', 'CISA’s deadline: ' + deadlineText(row.days) + '.'));

    const ul = el('ul', 'fix-reasons');
    for (const r of row.reasons || []) ul.append(el('li', null, r.text));
    box.append(ul);

    if (hand) {
      const why = WHY_WORDS[row.why] || row.why;
      if (why) box.append(el('p', 'fix-why', why));
    }
    if (row.triage) {
      box.append(el('p', 'fix-triage', 'Look for signs of compromise first, and save evidence'));
    }
    const fixed = st.fixedIn.get(cveKey(row.system, row.cve));
    box.append(el('p', 'fix-fixed', fixed ? 'Fixed in ' + fixed : 'No fixed version yet'));
    if (result && result.kev) {
      const kev = result.kev;
      const bits = [];
      if (kev.added) bits.push('added ' + fmtDate(kev.added));
      // a date that has passed is named as a memory: "was due 24 Dec 2021"
      const dueDate = kev.due ? new Date(kev.due) : null;
      const passed = !!dueDate && !Number.isNaN(dueDate.getTime()) && dueDate < new Date();
      if (kev.due) bits.push((passed ? 'was due ' : 'due ') + fmtDate(kev.due));
      let text = 'CISA lists it as attacked';
      if (bits.length) text += ' (' + bits.join(', ') + ')';
      if (kev.ransomware) text += ', ransomware';
      box.append(el('p', 'fix-kev', text + '.'));
    }
    if (row.estimated && row.estimated.length) {
      const words = row.estimated.map((e) => ESTIMATED_WORDS[e] || e);
      box.append(el('p', 'fix-estimated', 'Worked out instead of known: ' + words.join(', ') + '.'));
    }
    const link = el('a', 'nvd-link', 'Open in NVD');
    link.href = 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(row.cve);
    link.target = '_blank';
    link.rel = 'noopener';
    box.append(link);
    return box;
  }

  function emptyNote(st, filter) {
    const p = el('p', 'fix-empty');
    if (filter) {
      p.textContent = 'No CVEs match this filter.';
      return p;
    }
    const waiting = st.summary && st.summary.systems ? st.summary.systems.waiting : 0;
    if (waiting) p.textContent = 'Waiting for the first answer…';
    else if (st.summary && st.summary.not_affected) {
      p.textContent = 'Nothing affects the versions you run.';
    } else {
      p.textContent = 'Your CVEs will appear here once the lookup answers.';
    }
    return p;
  }

  return { render };
}