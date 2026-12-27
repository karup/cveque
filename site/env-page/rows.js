// The rows of the drawing's two lists, chosen before anything is drawn: the
// list beside the drawing (its rows, its title, its one line of why and the
// systems that wait for a version) and the card's "Its CVEs" (the rows of one
// system, in their order). Pure: no DOM and no page, so a unit test loads it
// without one.

import { prioRank } from '../env/brain.js';
import { INTERNET } from '../env/graph.js';

// The priority each priority counter stands for, as the data writes them.
const COUNTER_PRIORITY = { p1plus: 'P1+', p1: 'P1', p2: 'P2', p3: 'P3', p4: 'P4' };

// The priorities the "Check by hand" list of the drawing stands for: an
// attacked or urgent CVE whose version is unknown.
const HAND_URGENT = { 'P1+': true, P1: true };

// The line of why of a drawing's list: the order its rows stand in.
const WHY_DRAWING = 'Attacked ones first, then the shortest deadline, then what most systems depend on.';

// The line of why of the "Check by hand" list: the rows are not certain, so
// the version is what decides them, not the day.
const WHY_HAND = 'These are attacked or urgent. Whether they hit you depends on your version.';

// The same when no version is missing: a version the data cannot compare, or a
// condition it cannot read.
const WHY_HAND_OTHER = 'These are attacked or urgent. The data cannot say whether they hit you.';

/**
 * The rows one counter stands for: "check by hand" the unsure rows, "not
 * rated yet" the ones the data has not rated, a priority counter the findings
 * of that priority. The counters are the keys of page.js; a null filter never
 * reaches here, its callers say so before they call.
 */
export function counterRows(state, filter) {
  if (filter === 'hand') return state.unsure || [];
  if (filter === 'unscored') return state.findings.filter((r) => !r.priority || r.priority === 'Unscored');
  return state.findings.filter((r) => r.priority === COUNTER_PRIORITY[filter]);
}

/**
 * The choice of the list beside the drawing: { rows, title, why, ask, world }.
 * state is the store's state; opts: { filter, worldRows } - the pressed
 * counter (or null) and, for a drawing without systems, the world's rows as
 * the short line shows them.
 *
 * A drawing without systems shows the world's rows. A pressed counter narrows
 * the list to its CVEs. Otherwise the drawing's own choice: certain P1+ or P1
 * first ("Fix first"); else the P1+ and P1 to check by hand ("Check by
 * hand"), the CVEs the certain findings already hold left out, as the
 * counters count them, and the systems of those rows that wait for their
 * version - a system without one, and a repo that is a product whose tag names
 * no version - at most three, to ask for it; else the rest ("Nothing urgent,
 * the rest").
 */
export function firstChoice(state, { filter = null, worldRows = null } = {}) {
  const drawing = (state && state.drawing) || { systems: [] };
  const findings = (state && state.findings) || [];
  const unsure = (state && state.unsure) || [];
  const real = drawing.systems.some((s) => s.kind !== INTERNET);
  if (!real) {
    return {
      world: true,
      rows: worldRows || [],
      title: 'Worldwide this week',
      why: 'Attacked ones first, then the most likely.',
      ask: [],
    };
  }
  if (filter) {
    const rows = counterRows(state, filter);
    return {
      world: false,
      rows,
      title:
        filter === 'hand' ? 'Check by hand' : filter === 'unscored' ? 'Not rated yet' : rows.length ? rows[0].priority : '',
      why: WHY_DRAWING,
      ask: [],
    };
  }
  const urgent = findings.filter((r) => r.priority === 'P1+' || r.priority === 'P1');
  if (urgent.length) {
    return { world: false, rows: urgent, title: 'Fix first', why: WHY_DRAWING, ask: [] };
  }
  // the ones to check by hand: the CVEs the certain findings hold are left
  // out, as the counters count them (summarize in site/env/store.js)
  const held = new Set(findings.map((r) => r.cve));
  const hand = unsure.filter((r) => HAND_URGENT[r.priority] && !held.has(r.cve));
  if (hand.length) {
    const byId = new Map(drawing.systems.map((s) => [s.id, s]));
    const ask = [];
    for (const row of hand) {
      const system = byId.get(row.system);
      if (!system) continue;
      if (system.repo) {
        // a repo waits for its tag: it joins when it is a product and its tag
        // names no version; a repo that is no product never joins
        const info = state.systemInfo && state.systemInfo.get(system.id);
        const product = info && info.product;
        if (!product || product.version) continue;
      } else if (system.version) {
        continue;
      }
      if (ask.includes(system)) continue;
      ask.push(system);
      if (ask.length === 3) break;
    }
    return { world: false, rows: hand, title: 'Check by hand', why: ask.length ? WHY_HAND : WHY_HAND_OTHER, ask };
  }
  return { world: false, rows: findings, title: 'Nothing urgent, the rest', why: WHY_DRAWING, ask: [] };
}

/**
 * The number a list head shows beside its title: the CVEs once, as the
 * counters count them. The rows keep one per system, so a CVE on two systems
 * stands once here and the head agrees with the number of the menu. Pure.
 */
export function headingCount(rows) {
  return new Set((rows || []).map((r) => r.cve)).size;
}

/**
 * The rows of one system's card ("Its CVEs"), without a pressed counter: the
 * certain findings and the ones to check by hand, by priority (P1+, P1, P2,
 * P3, P4, then not rated), inside one priority the certain ones first, then
 * the ones to check by hand, and inside these the order the store gives them.
 * A new sorted list; the input is not changed.
 */
export function cardRows(state, systemId) {
  const sure = ((state && state.findings) || []).filter((r) => r.system === systemId);
  const hand = ((state && state.unsure) || []).filter((r) => r.system === systemId);
  const toHand = (row) => (row.sure === false ? 1 : 0);
  return [...sure, ...hand].sort((a, b) => prioRank(a.priority) - prioRank(b.priority) || toHand(a) - toHand(b));
}
