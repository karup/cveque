// The fix queue in numbers and words, without any DOM. One row per system to
// patch, each with a single bar of its priority shares (never one element per
// CVE) and the counts with their signs below it. The headline is the answer
// for the position of the line; the line itself sits between the rows. The
// priority leads: order and signs follow P1+ to P4, the deadline is text and
// sorts inside a priority. The rows come from the store's findings and its
// system info, so the queue and the environment tell the same story.

import { updateText } from '../version-text.js';
import { LOAD_FAILED } from '../local/errors.js';

// The key of one CVE on one system, as the store's maps hold them.
export function cveKey(systemId, cve) {
  return systemId + '\u0000' + cve;
}

// The deadline of a row, as text: the days the lookup gave, or the next
// upgrade when there is no date.
export function deadlineText(days) {
  if (days === null || days === undefined) return 'at the next upgrade';
  if (days === 3) return 'fix within 3 days';
  if (days === 14) return 'fix within 14 days';
  if (days === 60) return 'fix within two months';
  return days + ' days';
}

// The reason that is special to this flaw, in a few words. One word for one
// thing: the P1+ word is "attacked". The rest say "no known attacks", because
// nobody can say that a flaw is not attacked.
export function specialReason(row) {
  const has = (code) => (row.reasons || []).some((r) => r.code === code);
  if (row.attacked) return 'attackers use it';
  if (has('automation_yes')) return 'can be automated';
  if (has('impact_total')) return 'gives full control';
  if (row.held) return 'a guard holds it';
  return 'no known attacks';
}

// CISA's own due date, when the entry is older than the deadline the page
// counts: the date has already passed, so it is named as a memory, "was due".
export function kevDueNote(result, today) {
  const due = result && result.kev && result.kev.due;
  if (!due) return '';
  const d = new Date(due);
  const now = new Date(today);
  if (Number.isNaN(d.getTime()) || Number.isNaN(now.getTime())) return '';
  if (d >= now) return '';
  return "CISA's deadline was " + fmtDay(due);
}

function fmtDay(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' })
    .format(date);
}

const PRIORITY_KEYS = ['p1plus', 'p1', 'p2', 'p3', 'p4', 'unscored'];
const PRIORITY_LABEL = { p1plus: 'P1+', p1: 'P1', p2: 'P2', p3: 'P3', p4: 'P4', unscored: 'not rated yet' };

// The patched line of the queue, one sentence: the version set and the count
// of the CVEs gone with it. Task 46, point 3.
export function patchedText(name, version, gone) {
  let text = name + ' set to ' + version + '.';
  if (gone === null) return text + ' Checking what is left.';
  if (gone === 1) text += ' 1 CVE is gone.';
  else if (gone > 1) text += ' ' + gone + ' CVEs are gone.';
  return text;
}

// How many of the CVEs a system had before its version was set are really gone.
// Counted from the answer for the version that runs now, never from what the
// named update would repair: the person may have chosen the smaller update or
// typed their own. A CVE that is "check by hand" now is not gone. null while
// there is no answer.
export function goneCount(before, st, systemId) {
  const info = st.systemInfo && st.systemInfo.get(systemId);
  if (!info || info.state === 'waiting') return null;
  if (info.state !== 'ok') return 0;
  const left = new Set();
  for (const list of [st.findings, st.unsure]) {
    for (const r of list || []) if (r.system === systemId) left.add(r.cve);
  }
  return before.filter((cve) => !left.has(cve)).length;
}

// The words a screen reader gets for one count of the queue: never the tier
// key, which is a name of the data and not of the page.
const TIER_WORDS = {
  p1plus: 'attacked',
  p1: 'severe and likely',
  p2: 'severe',
  p3: 'likely',
  p4: 'can wait',
  unscored: 'not rated yet',
};

export function countLabel(n, tier) {
  return n + ' ' + (TIER_WORDS[tier] || tier);
}

// The tier a finding belongs to, by the priority the lookup gave.
function tierOf(priority) {
  if (priority === 'P1+') return 'p1plus';
  if (priority === 'P1') return 'p1';
  if (priority === 'P2') return 'p2';
  if (priority === 'P3') return 'p3';
  if (priority === 'P4') return 'p4';
  return 'unscored';
}

// The one line the environment, the queue and the compare tell when the data
// could not be loaded and the systems are saved in this browser: the one
// sentence of site/local/errors.js, with the word that the systems are safe. The button
// beside it says "Try again".
export const OFFLINE_LINE = LOAD_FAILED + ' Your systems are safe in this browser.';

/**
 * queueRows(st) puts the store's findings into one row per system to patch,
 * the most urgent system first. Each row carries the system's name and
 * version, the update that repairs it (with later_than when the library says
 * the fix is above a version), whether triage is asked, the shares of the
 * priorities as counts, and its CVEs with the priority, the deadline and
 * whether the update repairs each one.
 */
export function queueRows(st) {
  const findings = st.findings || [];
  const byId = new Map((st.drawing && st.drawing.systems ? st.drawing.systems : []).map((s) => [s.id, s]));
  const bySystem = new Map();
  for (const row of findings) {
    if (!bySystem.has(row.system)) bySystem.set(row.system, []);
    bySystem.get(row.system).push(row);
  }
  const order = [];
  const seen = new Set();
  for (const row of findings) {
    if (seen.has(row.system)) continue;
    seen.add(row.system);
    order.push(row.system);
  }
  return order
    .map((id) => {
      const system = byId.get(id);
      const rows = bySystem.get(id) || [];
      const info = (st.systemInfo && st.systemInfo.get(id)) || {};
      const counts = { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0 };
      for (const r of rows) counts[tierOf(r.priority)] += 1;
      const update = info.update || null;
      const near = info.near || null;
      const cves = rows.map((r) => {
        const by = (st.repairedBy && st.repairedBy.get(cveKey(id, r.cve))) || null;
        return {
          cve: r.cve,
          priority: r.priority,
          tier: tierOf(r.priority),
          days: r.days,
          triage: !!r.triage,
          reason: specialReason(r),
          // the library says which version repairs this CVE; without that,
          // nothing counts as repaired
          byUpdate: !!(by && by.update),
          byNear: !!(by && by.near),
        };
      });
      // Which update leads, by the rule:
      // - without repaired_by data the page knows no fix, so the named update
      //   leads and nothing counts as repaired;
      // - with it, near leads only when it repairs at least one attacked CVE
      //   (P1+ or P1) and covers every attacked one that update repairs.
      const attacked = (c) => c.tier === 'p1plus' || c.tier === 'p1';
      const hasRepairedData = !!(st.repairedBy && st.repairedBy.size);
      let lead = update;
      let nearCoversAll = false;
      if (hasRepairedData) {
        const attackedRows = cves.filter(attacked);
        const nearRepairsAny = attackedRows.some((c) => c.byNear);
        nearCoversAll =
          !!near &&
          nearRepairsAny &&
          attackedRows.every((c) => !c.byUpdate || c.byNear);
        if (nearCoversAll) lead = near;
      }
      for (const c of cves) {
        c.repaired = hasRepairedData ? (nearCoversAll ? c.byNear : c.byUpdate) : false;
      }
      return {
        system: id,
        name: system ? system.name : id,
        kind: system ? system.kind : id,
        version: system && system.version ? system.version : null,
        versionForm: info.version_form || null,
        versionExample: info.version_example || null,
        versionWhere: info.version_where || null,
        update,
        near,
        lead,
        alt: nearCoversAll ? update : near,
        hasRepairedData,
        triage: rows.some((r) => r.triage),
        counts,
        total: rows.length,
        cves,
      };
    })
    .filter((r) => r.cves.length);
}

/**
 * handRows(st): one entry per system that has CVEs to check by hand, in the
 * order of urgency (the store keeps st.unsure sorted that way). Each carries
 * the system's name, kind and version, the counts of the P1+ and the P1
 * among them, the rest and the total. The queue shows the systems with a P1+
 * or P1 to check as its "Check by hand" part; they are not moved by the line
 * and not in the promise of the headline (task 60).
 */
export function handRows(st) {
  const byId = new Map(
    (st && st.drawing && st.drawing.systems ? st.drawing.systems : []).map((s) => [s.id, s])
  );
  const order = [];
  const bySystem = new Map();
  for (const row of (st && st.unsure) || []) {
    if (!bySystem.has(row.system)) {
      bySystem.set(row.system, []);
      order.push(row.system);
    }
    bySystem.get(row.system).push(row);
  }
  return order.map((id) => {
    const system = byId.get(id);
    const rows = bySystem.get(id) || [];
    let p1plus = 0;
    let p1 = 0;
    for (const r of rows) {
      if (r.priority === 'P1+') p1plus += 1;
      else if (r.priority === 'P1') p1 += 1;
    }
    return {
      system: id,
      name: system ? system.name : id,
      kind: system ? system.kind : id,
      version: system && system.version ? system.version : null,
      p1plus,
      p1,
      rest: rows.length - p1plus - p1,
      total: rows.length,
    };
  });
}

// The length of the bar of one row: the square root of the number of CVEs of
// the system times sixteen, and never less than 60 px, so a single CVE still
// has a bar to look at and the lengths tell the sizes apart without a crowd.
export function barWidth(total) {
  const n = Number(total) || 0;
  return Math.max(60, Math.round(Math.sqrt(n) * 16));
}

// The tier the headline counts as "attacked": P1+ when the view has any, else
// P1. The next tier below it is what the second line names.
export function attackedTier(rows) {
  const p1plus = rows.reduce((n, r) => n + r.counts.p1plus, 0);
  return p1plus > 0 ? 'p1plus' : 'p1';
}

const NEXT_TIER = { p1plus: 'p1', p1: 'p2', p2: 'p3', p3: 'p4', p4: 'unscored', unscored: null };

// The numbers of the whole queue: how many attacked CVEs there are, how many a
// named update repairs, and how many have no fix yet.
export function queueTotals(rows, tier) {
  let attacked = 0;
  let repaired = 0;
  for (const r of rows) {
    for (const c of r.cves) {
      if (c.tier !== tier) continue;
      attacked += 1;
      if (c.repaired) repaired += 1;
    }
  }
  return { attacked, repaired, noFix: attacked - repaired };
}

// The smallest number of systems, from the top, that removes every attacked
// CVE a named update repairs; at least 1. Without repaired_by data there is no
// promise, so the budget is every system with an attacked CVE: the list says
// "Patch these N systems first." and no more.
export function startBudget(rows, tier) {
  const hasData = rows.some((r) => r.hasRepairedData);
  if (!hasData) {
    const withAttacked = rows.filter((r) => r.counts[tier] > 0);
    return Math.max(1, withAttacked.length || rows.length);
  }
  let repaired = 0;
  const target = queueTotals(rows, tier).repaired;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (r.update) {
      for (const c of r.cves) if (c.tier === tier && c.repaired) repaired += 1;
    }
    if (repaired >= target && target > 0) return i + 1;
  }
  return Math.max(1, Math.min(rows.length, 1));
}

/**
 * The answer of the headline and the lines around it for a chosen number of
 * systems: the first line names the systems, the second what is gone, the
 * line below says what has no fix yet, and the last what is left.
 */
export function queueHeadline(rows, budget) {
  const tier = attackedTier(rows);
  const next = NEXT_TIER[tier];
  const totals = queueTotals(rows, tier);
  // whether the library gave repaired_by for any CVE: without it the page
  // promises nothing and says only "Patch these N systems first."
  const hasData = rows.some((r) => r.hasRepairedData);
  const chosen = rows.slice(0, budget);
  let gone = 0;
  let nextRepaired = 0;
  const noFixSystems = [];
  for (const r of rows) {
    const hasNoFix = r.cves.some((c) => c.tier === tier && !c.repaired);
    if (hasNoFix) noFixSystems.push({ system: r.system, name: r.name });
  }
  for (const r of chosen) {
    if (!r.update) continue;
    for (const c of r.cves) {
      if (!c.repaired) continue;
      if (c.tier === tier) gone += 1;
      if (next && c.tier === next) nextRepaired += 1;
    }
  }
  const out = {
    tier,
    budget,
    gone,
    attacked: totals.attacked,
    removable: totals.repaired,
    noFix: totals.noFix,
    noFixSystems,
    line1: hasData
      ? 'Patch ' + budget + (budget === 1 ? ' system' : ' systems')
      : budget === 1
        ? 'Patch this system first.'
        : 'Patch these ' + budget + ' systems first.',
    line2: '',
    subline: '',
    leftLine: '',
  };
  // "attacked" is the word of P1+ only; the P1 rows are severe and likely
  const word = tier === 'p1plus' ? 'attacked' : 'urgent';
  if (!rows.length) {
    out.line1 = 'Nothing to patch.';
    return out;
  }
  if (!totals.attacked) {
    out.line1 = 'Nothing urgent to patch.';
    out.subline = 'The rest is below, most severe first.';
    return out;
  }
  if (!hasData) {
    // no repaired_by: no promise, no "missing fix" sentence, just the order
    out.line2 = '';
    out.subline = 'Move the line to the number you have time for.';
    return out;
  }
  if (totals.repaired === 0) {
    out.line1 = 'No named update';
    out.line2 = 'repairs the ' + word + ' CVEs yet.';
  } else if (totals.noFix === 0 && gone >= totals.attacked) {
    out.line2 = 'and all ' + totals.attacked + ' ' + word + ' CVEs are gone.';
    if (totals.attacked === 1) out.line2 = 'and the ' + word + ' CVE is gone.';
  } else {
    out.line2 = 'and ' + gone + ' of ' + totals.attacked + ' ' + word + ' CVEs are gone.';
  }
  out.subline = 'Move the line to the number you have time for.';
  if (next) {
    const nextTotal = rows.reduce((n, r) => n + r.counts[next], 0);
    const left = nextTotal - nextRepaired;
    // the verb follows the number: "1 P2 is left", "3 P2 are left" (task 61)
    if (left > 0) out.subline += ' ' + left + ' ' + PRIORITY_LABEL[next] + (left === 1 ? ' is' : ' are') + ' left after these.';
  }
  if (totals.noFix > 0) {
    out.subline += ' ' + totals.noFix + ' ' + word + (totals.noFix === 1 ? ' CVE has' : ' CVEs have') + ' no fix yet: ';
  }
  return out;
}

// The rows of the CSV and of "Copy as text": one row per CVE of the queue,
// with the system, its version, the update, the deadline, the triage, the
// priority, the reason and how certain the row is. The rows to check by hand
// stand in it too, with "check by hand" in the certain column (task 60).
const QUEUE_HEADER = [
  'System',
  'Version',
  'Update to',
  'CVE',
  'Deadline',
  'Triage',
  'Priority',
  'Reason',
  'Certain',
];

// How certain one row of the export is: "Yes" when nothing was estimated,
// the names of what was worked out otherwise ("No: kev, impact"), and
// "check by hand" for the rows that are not certain at all.
function certainCell(estimated) {
  return estimated ? 'No: ' + estimated : 'Yes';
}

export function queueCsvRows(rows, st) {
  const out = [];
  const byId = new Map(
    (st && st.drawing && st.drawing.systems ? st.drawing.systems : []).map((s) => [s.id, s])
  );
  const estimatedOf = new Map();
  for (const f of (st && st.findings) || []) {
    estimatedOf.set(cveKey(f.system, f.cve), (f.estimated || []).join(', '));
  }
  // the rows to check by hand, by system, in the order the store keeps them
  const handBySystem = new Map();
  for (const u of (st && st.unsure) || []) {
    if (!handBySystem.has(u.system)) handBySystem.set(u.system, []);
    handBySystem.get(u.system).push(u);
  }
  const handRow = (u) => {
    const sys = byId.get(u.system);
    return [
      sys ? sys.name : u.system,
      sys && sys.version ? sys.version : '',
      '',
      u.cve,
      deadlineText(u.days),
      u.triage ? 'look for signs of compromise first' : '',
      u.priority || '',
      specialReason(u),
      'check by hand',
    ];
  };
  const seen = new Set();
  for (const r of rows) {
    seen.add(r.system);
    for (const c of r.cves) {
      out.push([
        r.name,
        r.version || '',
        updateText(r.update),
        c.cve,
        deadlineText(c.days),
        c.triage ? 'look for signs of compromise first' : '',
        c.priority || '',
        c.reason || '',
        certainCell(estimatedOf.get(cveKey(r.system, c.cve))),
      ]);
    }
    // the system's rows to check stand after its certain ones
    for (const u of handBySystem.get(r.system) || []) out.push(handRow(u));
  }
  // a system with rows to check but no certain ones stands at the end
  for (const [system, list] of handBySystem) {
    if (seen.has(system)) continue;
    for (const u of list) out.push(handRow(u));
  }
  return out;
}

// "Update to X" / "Update to later than X" and the repair count live in one
// shared place (site/version-text.js), so every view says the same thing; they
// are re-exported here because the queue and its tests have always read them
// from this file.
export { updateText, repairsText, otherText } from '../version-text.js';

// One cell, quoted as RFC 4180 asks and safe in a spreadsheet: a text cell
// that starts with = + - @ tab or CR gets a leading apostrophe, as toCsv on
// the list page does.
function csvCell(value) {
  const s = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
  return /[",\r\n]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
}

export function queueCsv(rows, st) {
  const lines = [QUEUE_HEADER.map(csvCell).join(',')];
  for (const row of queueCsvRows(rows, st)) lines.push(row.map(csvCell).join(','));
  return lines.join('\r\n');
}

// The same rows as text, for the clipboard: tab separated, one row per line.
export function queueText(rows, st) {
  const lines = [QUEUE_HEADER.join('\t')];
  for (const row of queueCsvRows(rows, st)) lines.push(row.join('\t'));
  return lines.join('\n');
}

export { PRIORITY_KEYS, PRIORITY_LABEL };