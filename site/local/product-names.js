// The search of the product names of products.txt, in the order of the
// library: the product equal to the query, then the products starting with it,
// then the rest; inside each group the most CVEs first, then the id. A file in
// the order of its ids would name unknown products first. The names of one
// `same` group of the environment's joined file are one hit: the id of the
// group, at the best place any of its names would have, the group's `cves`
// count from the file, and `also` with the other names. No DOM, no fetch.

const SEPARATORS = /[\s_-]+/g;

// Lower case, with space, "_" and "-" all one space, for the names and for the
// query alike: "big box", "big_box" and "BIG-BOX" all find "big_box".
export function searchKey(text) {
  return typeof text === 'string' ? text.toLowerCase().replace(SEPARATORS, ' ').trim() : '';
}

/** The rows of products.txt, one line each: the id, a tab, the CVE count. */
export function parseProductNames(text) {
  const rows = [];
  for (const line of text.split('\n')) {
    const tab = line.indexOf('\t');
    const id = tab === -1 ? line : line.slice(0, tab);
    if (id === '') continue;
    const colon = id.indexOf(':');
    const vendor = colon === -1 ? null : id.slice(0, colon);
    const product = colon === -1 ? id : id.slice(colon + 1);
    const count = tab === -1 ? 0 : Number(line.slice(tab + 1));
    rows.push({
      id,
      vendor,
      product,
      cves: Number.isSafeInteger(count) ? count : 0,
      vkey: searchKey(vendor),
      pkey: searchKey(product),
    });
  }
  return rows;
}

/**
 * At most limit products whose vendor or product holds the query, best first.
 * joined, when given, is the maps of parseJoined: the names of one `same`
 * group are one hit, the group at the best place any of its names would have
 * (store.py, search_products).
 */
export function searchProductNames(rows, query, limit, joined) {
  const needle = searchKey(query);
  if (!needle) return [];
  const found = [];
  for (const row of rows) {
    if (!row.pkey.includes(needle) && !row.vkey.includes(needle)) continue;
    const group = row.pkey === needle ? 0 : row.pkey.startsWith(needle) ? 1 : 2;
    found.push({ row, group });
  }
  // the sort is stable and the rows come by id, so equal ones stay by id
  found.sort((a, b) => a.group - b.group || b.row.cves - a.row.cves);
  const out = [];
  const emitted = new Set();
  for (const { row } of found) {
    const gid = joined && joined.sameOf ? joined.sameOf.get(row.id) : undefined;
    if (gid === undefined) {
      out.push({ id: row.id, vendor: row.vendor, product: row.product, cves: row.cves });
      continue;
    }
    if (emitted.has(gid)) continue; // the group is one hit, at its best place
    emitted.add(gid);
    const names = (joined.members && joined.members.get(gid)) || [gid];
    const colon = gid.indexOf(':');
    const hit = {
      id: gid,
      vendor: colon === -1 ? gid : gid.slice(0, colon),
      product: colon === -1 ? '' : gid.slice(colon + 1),
      cves: joined.cvesOf && joined.cvesOf.get(gid) !== undefined ? joined.cvesOf.get(gid) : 0,
    };
    const others = names.filter((name) => name !== gid);
    if (others.length > 0) hit.also = others;
    out.push(hit);
  }
  return out.slice(0, limit);
}
