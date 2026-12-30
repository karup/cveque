// The search of the product names of products.txt, in the order of the
// library. A row is found when its product or vendor key holds the whole
// query (as today), or it is the maker of the query, or the maker and the
// product stand for it: the query cut at a place where its first words glue
// into a form of the vendor, and the words after the cut, without their
// company words at the beginning, equal the product's words glued (exact) or
// every one of them is the beginning of some word of the product (part). A
// cut after which only company words stand stays too, with all the words
// after it, and counts only for an exact product, never for a part: "microsoft
// project" finds microsoft:project as exact, and "juniper networks" keeps its
// maker answer, because no such product exists under the maker. The
// groups, the first that fits ("big" is the row's own `cves` at least
// MIN_CVES): the big product equal to the query or exact by the rule, then
// the three big products of the maker with the most CVEs (equal counts: the
// lower id first), then the big products the rule calls part, then the
// smaller products equal or exact, then the products starting with the query
// or the parts, then the rest; inside a group the most CVEs first, then the
// id. A file in the order of its ids would name unknown products first. The
// names of one `same` group of the environment's joined file are one hit: the
// id of the group, at the best place any of its names would have, the group's
// `cves` count from the file, and `also` with the other names. No DOM, no
// fetch.

const SEPARATORS = /[\s_-]+/g;

// The CVEs a row must hold of its own to stand in the first groups. The count
// is the row's own, never the count of a joined group.
const MIN_CVES = 10;

// Lower case, with space, "_" and "-" all one space, for the names and for the
// query alike: "big box", "big_box" and "BIG-BOX" all find "big_box".
export function searchKey(text) {
  return typeof text === 'string' ? text.toLowerCase().replace(SEPARATORS, ' ').trim() : '';
}

// The signs stripped from both ends of a word of the maker rule, and the word
// "&", which reads as "and".
const END_SIGNS = /^[.,()\\]+|[.,()\\]+$/g;

/**
 * The words of a text for the maker rule: the search key split at spaces, "&"
 * read as "and", the signs . , ( ) \ stripped from both ends of the other
 * words, and the empty ones left out. "Veeam Backup & Replication" gives
 * ["veeam", "backup", "and", "replication"], "Arista Networks, Inc." gives
 * ["arista", "networks", "inc"].
 */
export function wordsOf(text) {
  const out = [];
  for (const word of searchKey(text).split(' ')) {
    const w = word === '&' ? 'and' : word.replace(END_SIGNS, '');
    if (w !== '') out.push(w);
  }
  return out;
}

// The company words a maker's name may carry: they stand at the end of the
// vendor's name and fall away when the forms are compared, but at least one
// word stays.
const COMPANY_WORDS = new Set(
  ('inc incorporated corp corporation co company ltd limited llc gmbh ag ab plc ' +
    'software networks network systems technologies technology labs communications ' +
    'foundation group project').split(' ')
);

// The words joined without anything between them: "red" "hat" glue to
// "redhat", as the vendor "redhat" writes it.
function glue(words) {
  return words.join('');
}

// The list without its company words at the end; at least one word stays.
function baseOf(words) {
  let end = words.length;
  while (end > 1 && COMPANY_WORDS.has(words[end - 1])) end -= 1;
  return words.slice(0, end);
}

// The forms of one list of words: the whole glued and the base glued, "juniper
// networks" giving "junipernetworks" and "juniper", "arista networks inc"
// giving "aristanetworksinc" and "arista".
function formsOfWords(words) {
  const whole = glue(words);
  const base = glue(baseOf(words));
  return base === whole ? [whole] : [whole, base];
}

// The forms of a vendor, worked out once per vendor and not per query: the
// file holds many rows of one vendor, and every query asks the same vendor.
const vendorFormCache = new Map();
function vendorFormsOf(vendor) {
  let forms = vendorFormCache.get(vendor);
  if (forms === undefined) {
    forms = formsOfWords(wordsOf(vendor));
    vendorFormCache.set(vendor, forms);
  }
  return forms;
}

/**
 * The query prepared once for the maker rule: its forms and its cuts. A cut
 * stands where the query's first words glue into a form of the vendor and the
 * words after the cut, without their company words at the beginning, are not
 * empty: "trend micro apex one" cuts at 2 ("trendmicro", "apex one" after
 * it), "php group php" at 1 ("php", "group php" after it, whose "group" falls
 * away at the beginning). A cut after which only company words stand stays
 * too, with ALL the words after it, and counts only for an exact product,
 * never for a part: "microsoft project" cuts at 1 ("microsoft", "project"
 * after it), so it finds microsoft:project as exact and never a part of the
 * maker's other products; "juniper networks", "arista networks", "veeam
 * software" and "red hat inc" keep their maker answers, because no such
 * product exists under them.
 */
function preparedOf(query) {
  const words = wordsOf(query);
  const cuts = [];
  for (let k = 1; k < words.length; k++) {
    let at = k;
    while (at < words.length && COMPANY_WORDS.has(words[at])) at += 1;
    if (at >= words.length) {
      // every word after the cut is a company word: the cut stays with all
      // the words after it, and counts only for an exact product
      const rest = words.slice(k);
      cuts.push({ prefix: glue(words.slice(0, k)), words: rest, glue: glue(rest), exactOnly: true });
      continue;
    }
    const rest = words.slice(at);
    cuts.push({ prefix: glue(words.slice(0, k)), words: rest, glue: glue(rest), exactOnly: false });
  }
  return { forms: formsOfWords(words), cuts };
}

// Is the vendor the maker of the query: the forms of the query and the forms
// of the vendor have a text in common. "juniper networks" is the maker
// "juniper", "red hat" the maker "redhat", "arista networks" the maker
// "arista networks, inc.".
function isMakerOf(forms, vforms) {
  if (vforms === null) return false;
  for (const f of forms) {
    for (const g of vforms) {
      if (f === g) return true;
    }
  }
  return false;
}

// What the rule "maker and product" says of one vendor and product for a
// prepared query: 'exact' when the product's words glue to the words after a
// cut, 'part' when every word after a cut is the beginning of some word of
// the product ("virtualbox" in vm_virtualbox, "idrac" in idrac9_firmware),
// else null. One exact cut is enough for exact; else one part cut is enough
// for part. A cut that stands after only company words ("microsoft project")
// never counts for a part, only for an exact.
function ruleOf(cuts, vforms, product) {
  if (vforms === null || cuts.length === 0) return null;
  let pWords = null;
  let pGlue = null;
  let exact = false;
  let part = false;
  for (const cut of cuts) {
    if (!vforms.includes(cut.prefix)) continue;
    if (pWords === null) {
      pWords = wordsOf(product);
      pGlue = glue(pWords);
    }
    if (!exact && cut.glue === pGlue) exact = true;
    else if (!part && !cut.exactOnly && cut.words.every((t) => pWords.some((p) => p.startsWith(t)))) part = true;
    if (exact && part) break;
  }
  return exact ? 'exact' : part ? 'part' : null;
}

/**
 * What one hit of the search is of a text: 'exact' or 'part' by the rule "maker
 * and product", 'maker' when only the maker stands, null when nothing stands.
 * The hit is asked by its own id and by the other ids of its joined group in
 * `also`; the best answer stands. Pure.
 */
export function hitMatch(hit, text) {
  if (typeof text !== 'string' || searchKey(text) === '') return null;
  const names = [hit && hit.id, ...((hit && hit.also) || [])];
  if (!names.some((name) => typeof name === 'string' && name !== '')) return null;
  const prepared = preparedOf(text);
  let maker = false;
  let part = false;
  for (const name of names) {
    if (typeof name !== 'string' || name === '') continue;
    const colon = name.indexOf(':');
    const vendor = colon === -1 ? null : name.slice(0, colon);
    const product = colon === -1 ? name : name.slice(colon + 1);
    const vforms = vendor === null ? null : vendorFormsOf(vendor);
    if (isMakerOf(prepared.forms, vforms)) maker = true;
    const byRule = ruleOf(prepared.cuts, vforms, product);
    if (byRule === 'exact') return 'exact';
    if (byRule === 'part') part = true;
  }
  return part ? 'part' : maker ? 'maker' : null;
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
  const prepared = preparedOf(query);
  const found = [];
  // The rows of the maker with at least MIN_CVES CVEs of their own: the three
  // with the most CVEs, equal counts the lower id first, stand in the maker's
  // group; the rest of the maker keeps its place below.
  const makerBig = [];
  for (const row of rows) {
    const holds = row.pkey.includes(needle) || row.vkey.includes(needle);
    const vforms = row.vendor === null ? null : vendorFormsOf(row.vendor);
    const maker = isMakerOf(prepared.forms, vforms);
    const byRule = ruleOf(prepared.cuts, vforms, row.product);
    if (!holds && !maker && !byRule) continue;
    if (maker && row.cves >= MIN_CVES) makerBig.push(row);
    found.push({ row, maker, byRule });
  }
  makerBig.sort((a, b) => b.cves - a.cves || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const makerTop = new Set(makerBig.slice(0, 3).map((row) => row.id));
  for (const item of found) {
    const { row, maker, byRule } = item;
    const big = row.cves >= MIN_CVES;
    // the first group that fits
    if (big && (row.pkey === needle || byRule === 'exact')) item.group = 0;
    else if (big && maker && makerTop.has(row.id)) item.group = 1;
    else if (big && byRule === 'part') item.group = 2;
    else if (row.pkey === needle || byRule === 'exact') item.group = 3;
    else if (row.pkey.startsWith(needle) || byRule === 'part') item.group = 4;
    else item.group = 5;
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
