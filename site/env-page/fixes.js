// "What to fix first": one group per system, most urgent first. The head of a
// group carries the icon, the name and version, the update that repairs the
// flaws, the reachability once, and the deadline at the right. A CVE is one
// line: its sign, the id, the reason that is special to it, and the priority.
// Three CVEs show at first, then "Show N more"; five groups at first, then
// "Show N more systems". Every opened list has its way back, "Show less".
//
// "Check by hand" is a group of its own at the end: the maybe findings, most
// urgent first, with their real priority, their doubt and their system's
// name, ten rows at first, then a hundred more at a time. They are never mixed into the
// sure counts.
//
// A row opens its CVE in the panel of the page (site/cve-panel.js).

import { el, glyph, iconNode, plural, ownSentence, exploitTag, leadsTag, fmtInt, signFor, moreButton, lessButton, backToHead } from './dom.js';
import { priorityText } from '../logic.js';
import { uncheckedGroupsOf, unnamedSentence, unknownSentence, failedSentence, silentSentence } from './sentences.js';
import { inOrder, reachOf } from '../env/brain.js';
import { updateText, repairsText } from '../version-text.js';
import { specialReason } from '../words.js';
import { WHY_WORDS } from './about.js';
import { reachText } from './details.js';
import { branchIcon, displayName as repoName, cardRowWhere } from './repo.js';
import { likely } from '../latest/model.js';
import { createNotMineLine } from '../env/not-mine-line.js';

// The priorities each counter stands for, as the data writes them.
const FILTER_PRIORITY = { p1: 'P1', p2: 'P2', p3: 'P3', p4: 'P4' };

// The rows of the "Check by hand" list at first, and what "Show N more" adds
// at a time; a system can hold more than a thousand of them.
const HAND_STEP = 10;
const MORE_STEP = 100;

// The sign of one priority, without a number (the row's id and reason carry
// the rest of the line). A row the data has not rated wears the hollow sign of
// the "not rated yet" counter, never the dashed circle of "check by
// hand", so the two are told apart at a glance.
function prioritySign(priority) {
  const span = el('span', 'sign');
  span.setAttribute('aria-hidden', 'true');
  span.append(glyph(signFor(priority)));
  return span;
}

function deadlineText(days) {
  return days === null || days === undefined ? 'at the next upgrade' : days + ' days';
}

// The small deadline note on a CVE row. A row to check by hand is no
// deadline: the version decides it, not the day, so the note says "if it
// hits you" and never "fix within". Exported so the rule has a test.
export function deadlineSmall(days, hand) {
  if (hand) {
    if (days === 3) return 'if it hits you: 3 days';
    if (days === 14) return 'if it hits you: 14 days';
    if (days === 60) return 'if it hits you: 60 days';
    return 'at the next upgrade';
  }
  if (days === 3) return 'fix within 3 days';
  if (days === 14) return 'fix within 14 days';
  if (days === 60) return 'fix within two months';
  return 'at the next upgrade';
}

export function createFixes(ctx) {
  const $ = (id) => document.getElementById(id);
  const list = $('fix-list');
  const shownMore = new Set(); // system ids whose CVE list is fully shown
  let showAllGroups = false; // the five-groups-at-first switch
  let couldShown = HAND_STEP; // the rows of "Could be yours" on screen
  let handShown = HAND_STEP; // the rows of "Check by hand" on screen
  let pendingFocus = null; // a focus key to put the cursor on after a render

  // The line inside the "Could be yours" group: the short form,
  // because the group stands beside the count of its rows.
  const couldLine = ctx.notMine ? createNotMineLine({ notMine: ctx.notMine, short: true, heading: '#fix-title' }) : null;

  function matchesFilter(row, filter) {
    if (!filter || filter === 'hand') return true;
    if (filter === 'p1plus') return row.priority === 'P1+';
    // the CVEs the data has not rated: no priority of a P1+ to P4
    if (filter === 'unscored') return !row.priority || row.priority === 'Unscored';
    return row.priority === FILTER_PRIORITY[filter];
  }

  function render(st, filter) {
    const byId = new Map(st.drawing.systems.map((s) => [s.id, s]));
    // the reachability, judged once for all systems (env/brain.js), shown once
    // per group through the one reachText of the details
    const reach = reachOf(st.drawing, st.knowledge);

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
        sections.push(group(st, sysId, rows, reachText(reach.get(sysId), byId)));
      }
      if (!showAllGroups && systemIds.length > 5) {
        sections.push(
          moreButton('Show ' + (systemIds.length - 5) + ' more systems', 'more-groups', () => {
            showAllGroups = true;
            ctx.render();
          }, 'fix-more')
        );
      } else if (systemIds.length > 5) {
        sections.push(
          moreButton('Show fewer systems', 'less-groups', () => {
            showAllGroups = false;
            ctx.render();
            backToHead($('fix-title'), list.querySelector('[data-focus-key="more-groups"]'));
          }, 'fix-more')
        );
      }
    }

    // "Check by hand" at the end, on its own. The "not rated yet" filter
    // lists the certain CVEs the data has not rated, and the hand
    // rows are a different thing, so it does not reach them.
    if (st.unsure.length && (!filter || showHand) && filter !== 'unscored') {
      const rows = st.unsure.filter((r) => (showHand ? true : matchesFilter(r, filter)));
      if (rows.length) sections.push(handGroup(st, rows));
    }

    // what could be about the systems without a product, from the world list
    const could = filter ? [] : ctx.could().rows;
    if (could.length) sections.push(couldGroup(could));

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
    head.append(
      system && system.repo
        ? branchIcon()
        : iconNode(system ? system.kind : sysId, system ? system.name : sysId, ctx.lineIcons)
    );
    const text = el('div', 'fix-head-text');
    // a repo group wears the name a person reads (owner/name beside a fork)
    text.append(
      el(
        'span',
        'fix-head-name',
        system
          ? system.repo
            ? repoName(st, system)
            : system.name + (system.version ? ' ' + system.version : '')
          : sysId
      )
    );
    if (info.update) {
      // the one text for the update and the repair count: "Update to later
      // than 8.4.8" when the library only knows the fix is above it, never
      // "8.4.8 or later", and the repairs from repairsText
      const to = updateText(info.update);
      const rep = repairsText(info.update);
      text.append(el('span', 'fix-head-update', rep ? to + ': ' + rep : to));
      // the quiet second sentence: how many known CVEs the advised
      // version has of its own, the urgent part in the P1 colour
      const own = ownSentence(info.update, 'fix-head-own');
      if (own) text.append(own);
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
      section.append(
        moreButton('Show ' + (rows.length - 3) + ' more', 'more-' + sysId, () => {
          shownMore.add(sysId);
          pendingFocus = 'cve-' + sysId + '-' + rows[3].cve;
          ctx.render();
        }, 'fix-more')
      );
    }
    if (showAll && rows.length > 3) {
      section.append(
        lessButton('less-' + sysId, () => {
          shownMore.delete(sysId);
          collapsed('more-' + sysId);
        })
      );
    }
    return section;
  }

  // A list was closed again: draw it short and go back to its head.
  function collapsed(moreKey) {
    ctx.render();
    const button = list.querySelector('[data-focus-key="' + moreKey + '"]');
    backToHead(button && button.closest('.fix-group'), button);
  }

  function handGroup(st, rows) {
    const section = el('section', 'fix-group fix-hand');
    const head = el('div', 'fix-group-head');
    const text = el('div', 'fix-head-text');
    text.append(el('span', 'fix-head-name', 'Check by hand'));
    head.append(text);
    // the count of the heading: the CVEs once. When the counter says
    // fewer CVEs than the list has rows, the heading says both: "15,834 CVEs
    // in 5 systems".
    const unique = new Set(rows.map((r) => r.cve)).size;
    const systems = new Set(rows.map((r) => r.system)).size;
    const count =
      unique < rows.length
        ? fmtInt(unique) + ' CVE' + (unique === 1 ? '' : 's') + ' in ' + plural(systems, 'system') + ' to check'
        : plural(rows.length, 'CVE') + ' to check';
    head.append(el('span', 'fix-head-deadline', count));
    section.append(head);
    const ul = el('ul', 'fix-cves');
    // the rows come in order, most urgent first (the store sorts them the
    // same way as the findings)
    const shown = rows.slice(0, handShown);
    for (const row of shown) ul.append(cveRow(st, row, true));
    section.append(ul);
    if (handShown < rows.length) {
      const next = Math.min(MORE_STEP, rows.length - handShown);
      section.append(
        moreButton('Show ' + next + ' more', 'more-hand', () => {
          pendingFocus = 'cve-' + rows[handShown].system + '-' + rows[handShown].cve;
          handShown += MORE_STEP;
          ctx.render();
        }, 'fix-more')
      );
    }
    if (handShown > HAND_STEP && rows.length > HAND_STEP) {
      section.append(
        lessButton('less-hand', () => {
          handShown = HAND_STEP;
          collapsed('more-hand');
        })
      );
    }
    return section;
  }

  // The CVEs of the world that could be about a system whose product nobody has
  // named: the same rows, never counted with the certain ones.
  function couldGroup(rows) {
    const section = el('section', 'fix-group fix-could');
    const head = el('div', 'fix-group-head');
    const text = el('div', 'fix-head-text');
    text.append(
      el('span', 'fix-head-name', 'Could be yours'),
      el('span', 'fix-head-update', 'From the world list. Name the product of a system to see only yours.')
    );
    head.append(text, el('span', 'fix-head-deadline', plural(rows.length, 'CVE')));
    section.append(head);
    if (couldLine) {
      couldLine.render(ctx.couldHidden ? ctx.couldHidden() : { hidden: 0, attacked: 0 });
      section.append(couldLine.node);
    }
    const ul = el('ul', 'fix-cves');
    for (const row of rows.slice(0, couldShown)) {
      const li = el('li', 'fix-cve');
      const btn = el('button', 'fix-cve-row');
      btn.type = 'button';
      btn.setAttribute('aria-haspopup', 'dialog');
      btn.dataset.focusKey = 'could-list-' + row.cve;
      // the world row carries the public exploit as it stands; a
      // world row is P1+ or P1, so the order label never stands
      // here, and the one read serves both
      const idSpan = el('span', 'fix-cve-id', row.cve);
      const leads = leadsTag(row);
      if (leads) idSpan.append(leads);
      const exploit = exploitTag(row.exploit, row.priority);
      if (exploit) idSpan.append(exploit);
      btn.append(prioritySign(row.priority), idSpan, el('span', 'fix-cve-reason', row.name));
      btn.append(el('span', 'fix-cve-days', row.epss == null ? 'chance not known' : likely(row.epss).join(' ')), el('span', 'fix-cve-pr', priorityText(row.priority)));
      btn.addEventListener('click', () => ctx.openWorldCve(row));
      li.append(btn);
      ul.append(li);
    }
    section.append(ul);
    if (couldShown < rows.length) {
      const next = Math.min(MORE_STEP, rows.length - couldShown);
      section.append(
        moreButton('Show ' + next + ' more', 'more-could', () => {
          pendingFocus = 'could-list-' + rows[couldShown].cve;
          couldShown += MORE_STEP;
          ctx.render();
        }, 'fix-more')
      );
    }
    if (couldShown > HAND_STEP && rows.length > HAND_STEP) {
      section.append(
        lessButton('less-could', () => {
          couldShown = HAND_STEP;
          collapsed('more-could');
        })
      );
    }
    return section;
  }

  function cveRow(st, row, hand) {
    const li = el('li', 'fix-cve');

    const btn = el('button', 'fix-cve-row');
    btn.type = 'button';
    btn.setAttribute('aria-haspopup', 'dialog');
    btn.dataset.focusKey = 'cve-' + row.system + '-' + row.cve;
    btn.append(prioritySign(row.priority));
    // the id and the two quiet labels on one span: the order label
    // first and the "Public exploit" label second; each wraps under
    // the id when there is no room, never pushing the id or the priority out
    const idSpan = el('span', 'fix-cve-id', row.cve);
    const leads = leadsTag(row);
    if (leads) idSpan.append(leads);
    const exploit = exploitTag(row.exploit, row.priority);
    if (exploit) idSpan.append(exploit);
    btn.append(idSpan);
    if (hand) {
      // the system's name above the doubt, so a row of the shared "Check by
      // hand" list says where its CVE is
      const system = st.drawing.systems.find((s) => s.id === row.system);
      const reason = el('span', 'fix-cve-reason');
      reason.append(el('span', 'fix-cve-sys', system ? system.name : row.system));
      reason.append(document.createTextNode(WHY_WORDS[row.why] || row.why || ''));
      btn.append(reason);
    } else {
      // a repo's CVE names its package and its fixed version in the reason
      const system = st.drawing.systems.find((s) => s.id === row.system);
      const ofRepo = !!system && !!system.repo;
      btn.classList.toggle('of-repo', ofRepo);
      btn.append(el('span', 'fix-cve-reason', ofRepo ? cardRowWhere(st, system, row) : specialReason(row)));
    }
    btn.append(el('span', 'fix-cve-days', deadlineSmall(row.days, hand)));
    // the priority as it stands on the screen: "Not rated yet", never the
    // inner "Unscored"; the exports keep the inner value
    const pr = el('span', 'fix-cve-pr', priorityText(row.priority));
    btn.append(pr);
    if (row.priority && row.base && row.priority !== row.base) {
      btn.append(el('span', 'fix-cve-was', 'was ' + row.base));
    }
    btn.addEventListener('click', () => ctx.openCve(row));
    li.append(btn);
    return li;
  }

  function emptyNote(st, filter) {
    const p = el('p', 'fix-empty');
    if (filter) {
      p.textContent = 'No CVEs match this filter.';
      return p;
    }
    const waiting = st.summary && st.summary.systems ? st.summary.systems.waiting : 0;
    if (waiting) {
      p.textContent = 'Waiting for the first answer…';
      return p;
    }
    // The systems nobody could check say their sentences instead of a promise
    // that will not come: the promise stood only while a lookup could still
    // answer, and a system without a product, with a product the records say
    // too little about, with a product NVD does not know, or with a failed
    // lookup is never waited on.
    const groups = uncheckedGroupsOf(st.drawing, st.systemInfo, st.knowledge);
    const said = [
      unnamedSentence(groups.unnamed),
      unknownSentence(groups.unknown),
      failedSentence(groups.failed),
      silentSentence(groups.silent),
    ]
      .filter(Boolean)
      .join(' ');
    if (st.summary && st.summary.not_affected) {
      p.textContent = said
        ? 'Nothing affects the versions that were checked. ' + said
        : 'Nothing affects the versions you run.';
    } else {
      p.textContent = said || 'No CVEs to show.';
    }
    return p;
  }

  return { render };
}