// "Could be yours": a system on the drawing whose product nobody has named yet
// (a plain "Firewall") is never looked up, so its number would be 0 while the
// world list is full of firewalls. The library says which kinds of CVE belong
// in which box (environment.places); the rows of the world with such a kind
// stand with the system until its product is named. They are never counted as
// the reader's own, and never as findings. Pure, so the tests read it.

import { INTERNET } from '../env/graph.js';

/** The systems whose product nobody has named, and that the data has a kind for. */
export function awaited(st) {
  const places = (st && st.environment && st.environment.places) || null;
  if (!places || !st.drawing) return [];
  return st.drawing.systems.filter((system) => {
    if (system.kind === INTERNET || !Array.isArray(places[system.kind])) return false;
    const info = st.systemInfo && st.systemInfo.get(system.id);
    return !!info && info.state === 'no_product';
  });
}

/**
 * Which of the world's CVEs could be about the systems without a product.
 * Returns {bySystem: Map(system id -> rows), rows, attacked}: every row once, in
 * the order of the world list, and how many of them attackers use already.
 */
export function couldBeYours(st, world) {
  const out = { bySystem: new Map(), rows: [], attacked: 0 };
  const first = (world && world.first) || [];
  if (!first.length) return out;
  const used = new Set();
  for (const system of awaited(st)) {
    const kinds = st.environment.places[system.kind];
    const rows = first.filter((row) => kinds.includes(row.kind));
    if (!rows.length) continue;
    out.bySystem.set(system.id, rows);
    for (const row of rows) used.add(row.cve);
  }
  out.rows = first.filter((row) => used.has(row.cve));
  out.attacked = out.rows.filter((row) => row.priority === 'P1+').length;
  return out;
}

/**
 * The products behind the rows of one system, to choose from: {id, name,
 * priority, count}, the one with the most urgent CVE first, because the rows
 * are in that order. A row whose product the data does not name is no choice.
 */
export function productsOf(rows) {
  const byId = new Map();
  for (const row of rows || []) {
    if (!row.product) continue;
    const hit = byId.get(row.product);
    if (hit) hit.count += 1;
    else byId.set(row.product, { id: row.product, name: row.name, priority: row.priority, count: 1 });
  }
  return [...byId.values()];
}
