// "What to fix first": the findings, grouped by system, most urgent first.
// The head of a group says what to do ("Tomcat 9.0.80, update to 9.0.99 or
// later, repairs 12 of 14") and the deadline of its most urgent CVE. Five CVEs
// show at first, then "Show N more". A CVE row opens for all its reasons, the
// triage line, the fixed version, the KEV entry and what was estimated.
//
// "Check by hand" is a group of its own at the end: the maybe findings, each
// with its doubt. They are never mixed into the sure counts.
//
// The open rows and the filter are kept between renders, so an answer arriving
// does not shut what the reader has open.

import { el, glyph, deadlineGlyph, plural, fmtDate } from './dom.js';

// What each doubt of a maybe finding says, in words.
const WHY_WORDS = {
  platform: 'Applies only together with other software',
  update: 'A later update may fix it',
  version: 'Depends on your exact version',
};

// What each estimated fact means, for the line that explains it.
const ESTIMATED_WORDS = {
  kev: 'whether attackers use it',
  automatable: 'whether the attack can be automated (assumed no)',
  impact: 'how much control it gives (assumed full)',
  network: 'whether it works over the network',
  weakness: 'the type of weakness',
};

function deadlineText(days) {
  return days === null || days === undefined ? 'at the next upgrade' : days + ' days';
}

function dayRankOf(days) {
  return days === null || days === undefined ? Infinity : days;
}

// The detail id of one CVE row: ids are letters, digits and dashes, so the
// system id and the CVE id are safe to join.
function detailId(systemId, cve) {
  return 'cvedet-' + systemId + '-' + cve;
}

export function createFixes(ctx) {
  const $ = (id) => document.getElementById(id);
  const list = $('fix-list');
  const openCves = new Set(); // system id + CVE
  const shownMore = new Set(); // system ids whose CVE list is fully shown
  let pendingFocus = null; // a focus key to put the cursor on after a render

  function cveKey(systemId, cve) {
    return systemId + '\u0000' + cve;
  }

  function matchesFilter(row, filter) {
    if (!filter || filter === 'hand') return true;
    if (filter === 'next') return row.days === null || row.days === undefined;
    return row.days === Number(filter);
  }

  function render(st, filter) {
    const sections = [];
    const showHand = filter === 'hand';

    // the sure findings, by system
    const bySystem = new Map();
    for (const row of st.findings) {
      if (!bySystem.has(row.system)) bySystem.set(row.system, []);
      bySystem.get(row.system).push(row);
    }
    const systemIds = [...bySystem.keys()];
    // most urgent first: the shortest deadline of the system, then the name
    systemIds.sort((a, b) => {
      const ra = Math.min(...bySystem.get(a).map((r) => dayRankOf(r.days)));
      const rb = Math.min(...bySystem.get(b).map((r) => dayRankOf(r.days)));
      if (ra !== rb) return ra - rb;
      const na = st.drawing.systems.find((s) => s.id === a);
      const nb = st.drawing.systems.find((s) => s.id === b);
      return (na ? na.name : a).localeCompare(nb ? nb.name : b);
    });

    if (!showHand) {
      for (const sysId of systemIds) {
        const rows = bySystem.get(sysId).filter((r) => matchesFilter(r, filter));
        if (!rows.length) continue;
        sections.push(group(st, sysId, rows));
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

  function group(st, sysId, rows) {
    const system = st.drawing.systems.find((s) => s.id === sysId);
    const section = el('section', 'fix-group');
    const info = st.systemInfo.get(sysId) || {};

    const head = el('div', 'fix-group-head');
    head.append(deadlineGlyph(rows[0].days));
    let headText = system ? system.name : sysId;
    if (system && system.version) headText += ' ' + system.version;
    if (info.update) {
      headText +=
        ', update to ' + info.update.version + ' or later, repairs ' +
        info.update.repairs + ' of ' + info.update.of;
    }
    head.append(el('span', 'fix-head-text', headText));
    head.append(el('span', 'fix-head-deadline', deadlineText(rows[0].days)));
    section.append(head);

    const ul = el('ul', 'fix-cves');
    const showAll = shownMore.has(sysId);
    const shown = showAll ? rows : rows.slice(0, 5);
    for (const row of shown) ul.append(cveRow(st, row, false));
    section.append(ul);

    if (!showAll && rows.length > 5) {
      const more = el('button', 'fix-more', 'Show ' + (rows.length - 5) + ' more');
      more.type = 'button';
      more.dataset.focusKey = 'more-' + sysId;
      more.addEventListener('click', () => {
        shownMore.add(sysId);
        pendingFocus = 'cve-' + sysId + '-' + rows[5].cve;
        ctx.render();
      });
      section.append(more);
    }
    return section;
  }

  function handGroup(st, rows) {
    const section = el('section', 'fix-group fix-hand');
    const head = el('div', 'fix-group-head');
    head.append(glyph('none'));
    head.append(el('span', 'fix-head-text', 'Check by hand'));
    head.append(el('span', 'fix-head-deadline', plural(rows.length, 'CVE') + ' to check'));
    section.append(head);
    const ul = el('ul', 'fix-cves');
    for (const row of rows) ul.append(cveRow(st, row, true));
    section.append(ul);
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
    btn.append(deadlineGlyph(row.days));
    btn.append(el('span', 'fix-cve-id', row.cve));
    btn.append(el('span', 'fix-cve-deadline', deadlineText(row.days)));
    if (result && result.priority) btn.append(el('span', 'fix-cve-pr', result.priority));
    let preview;
    if (hand) preview = WHY_WORDS[row.why] || row.why || '';
    else preview = (row.reasons || []).slice(0, 2).map((r) => r.text).join('; ');
    if (preview) btn.append(el('span', 'fix-cve-reasons', preview));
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
      if (kev.due) bits.push('due ' + fmtDate(kev.due));
      let text = 'In CISA’s known-attacks list';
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