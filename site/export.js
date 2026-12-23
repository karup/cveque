// The rows of the environment and the compare exports, in one place: the two
// views show the same findings, so their CSV and text hold the same rows,
// built by this one function (task 61). Pure: no DOM, no fetch. The page
// (site/app.js) formats the table into CSV and into text.

import { updateText } from './version-text.js';

// The environment's columns, as the task lists them. "Check by hand" rows are
// in it with certain = the reason; they are never left out.
export const FINDINGS_HEADER = [
  'System',
  'Version',
  'CVE',
  'Priority here',
  'Priority general',
  'Reason',
  'Fix within days',
  'Deadline reason',
  'CVSS',
  'EPSS',
  'KEV added',
  'Reachable',
  'Fixed in',
  'Update to',
  'Certain',
  'Estimated',
  'Data date',
  'CVEs in that version',
  'Urgent in that version',
];

// The deadline reason in a few words, from the four answers the table asks:
// whether the internet reaches it, whether attackers use it, whether the attack
// can be automated, and how much control the flaw gives.
export function deadlineReason(f) {
  const bits = [];
  if (f.exposed) bits.push('reachable from the internet');
  else bits.push('not reachable from the internet');
  if (f.attacked) bits.push('attackers use it');
  const auto = f.reasons && f.reasons.some((r) => r.code === 'automation_yes');
  if (auto) bits.push('the attack can be automated');
  const full = f.reasons && f.reasons.some((r) => r.code === 'impact_total');
  if (full) bits.push('gives full control');
  return bits.join('; ');
}

// Whether the data for this row is certain, or why not: the names of what was
// worked out instead of known. "Yes" when nothing was estimated.
export function certainText(f) {
  const est = (f && f.estimated) || [];
  if (!est.length) return 'Yes';
  return 'No: ' + est.join(', ');
}

/**
 * The environment's rows as the task's columns, from the store's state: the
 * judged findings first, then the "check by hand" rows the view shows (`hand`),
 * with certain = the reason, never left out. The rows are the
 * store's own findings, so the environment and the compare tell the same
 * story row by row (task 61).
 */
export function findingsTable(st, rows, hand = []) {
  const byId = new Map((st.drawing.systems || []).map((s) => [s.id, s]));
  const date = (st.meta && st.meta.built_at) || '';
  const cellFor = (f, byHand) => {
    const sys = byId.get(f.system);
    const info = (st.systemInfo && st.systemInfo.get(f.system)) || {};
    const r = (st.byCve && st.byCve.get(f.cve)) || {};
    const upd = info.update;
    const reasons = (f.reasons || []).map((x) => x.text).join('; ');
    return [
      sys ? sys.name : f.system,
      (sys && sys.version) || info.version || '',
      f.cve,
      f.priority || '',
      f.base || '',
      reasons,
      f.days == null ? '' : f.days,
      deadlineReason(f),
      r.cvss ? r.cvss.score : '',
      r.epss ? r.epss.score : '',
      r.kev ? r.kev.added : '',
      f.exposed ? 'Yes' : 'No',
      (st.fixedIn && st.fixedIn.get(f.system + '\u0000' + f.cve)) || '',
      upd ? updateText(upd) : '',
      byHand ? f.why || 'check by hand' : certainText(f),
      ((f.estimated || []).join(', ')) || '',
      date,
      // the own CVEs of the advised version (task 64): how many it has of its
      // own and how many of those are urgent; empty when there is no update
      upd && upd.own != null ? upd.own : '',
      upd && upd.own_urgent != null ? upd.own_urgent : '',
    ];
  };
  const body = rows.map((f) => cellFor(f, false));
  // the check-by-hand rows, with certain = the reason, never left out
  const seen = new Set(rows.map((f) => f.system + '\u0000' + f.cve));
  for (const u of hand) {
    if (seen.has(u.system + '\u0000' + u.cve)) continue; // already in the sure rows
    body.push(cellFor(u, true));
  }
  return { header: FINDINGS_HEADER, body };
}