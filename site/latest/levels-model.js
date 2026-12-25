// The levels view's rules, with no DOM: the ways and places a row of the
// overview's `first` falls into, the links between them with their numbers,
// and the filter of one way or one place. Every row lands on exactly one way
// and one place, so a test can hold that against the mock overviews and
// against made-up kinds. Priority always comes from the answer; nothing here
// invents one.

// The ways, by the row's `way`, in the order the picture shows them. The last
// is the catch-all: a way the data does not name, or none at all.
export const WAYS = [
  { id: 'direct', name: 'Straight in', sub: 'no account, no click' },
  { id: 'account', name: 'With an account', sub: 'needs a sign-in' },
  { id: 'click', name: 'Someone clicks', sub: 'a person has to click' },
  { id: 'open', name: 'Someone opens a file', sub: 'a person has to open it' },
  { id: 'near', name: 'Same network', sub: 'from close by' },
  { id: 'in', name: 'On the machine', sub: 'already has a foothold there' },
  { id: 'none', name: 'Not known', sub: 'the CVE does not say' },
];

// The real way values the data holds; anything else is "Not known".
const WAY_IDS = new Set(['direct', 'account', 'click', 'open', 'near', 'in']);

// The places, by the row's `kind`, in the order the picture shows them. The
// last holds no kind of its own: null and every kind not named land there.
export const PLACES = [
  { id: 'firewall', name: 'Firewall, network', icon: 'firewall', accepts: ['edge', 'network', 'balancer'] },
  { id: 'web', name: 'Websites', icon: 'webapp', accepts: ['cms', 'web', 'lib', 'lib-frame', 'lib-page', 'language'] },
  { id: 'mail', name: 'Email', icon: 'mail', accepts: ['mail'] },
  { id: 'calls', name: 'Phones, meetings', icon: 'calls', accepts: ['calls'] },
  { id: 'devices', name: 'Laptops, devices', icon: 'laptop', accepts: ['laptop', 'phone', 'browser', 'office', 'device'] },
  { id: 'accounts', name: 'Accounts', icon: 'ldap', accepts: ['directory', 'lib-sign'] },
  { id: 'ai', name: 'AI services', icon: 'ai', accepts: ['ai'] },
  { id: 'business', name: 'Business software', icon: 'shop', accepts: ['shop', 'data', 'desk', 'files', 'lib-data', 'lib-file'] },
  { id: 'servers', name: 'Servers', icon: 'server', accepts: ['server', 'virtual', 'manage', 'watch', 'repo', 'build'] },
  { id: 'backup', name: 'Backup', icon: 'backup', accepts: ['backup'] },
  { id: 'other', name: 'Other software', icon: 'library', accepts: null },
];

// A kind to its place id, so the lookup is one pass and not one per place.
const KIND_TO_PLACE = new Map();
for (const place of PLACES) {
  for (const kind of place.accepts || []) KIND_TO_PLACE.set(kind, place.id);
}

/** The way of a row: one of the six the data names, or "none". Pure. */
export function wayIdOf(row) {
  const way = row && row.way;
  return typeof way === 'string' && WAY_IDS.has(way) ? way : 'none';
}

/** The place of a row: the place that names its kind, or "other". Pure. */
export function placeIdOf(row) {
  const kind = row && row.kind;
  if (typeof kind !== 'string') return 'other';
  return KIND_TO_PLACE.get(kind) || 'other';
}

/**
 * The levels of the overview's rows, in their order. Returns the ways and
 * places that hold a CVE (with their counts), the links between the nodes
 * with their numbers, and the rows with the way and place they landed on.
 * `first` empty gives empty ways, places and links, so the picture says it
 * holds nothing. Pure.
 */
export function buildLevels(rows) {
  const list = Array.isArray(rows) ? rows : [];
  const wayCount = new Map();
  const placeCount = new Map();
  const linkCount = new Map();
  const items = [];
  for (const [i, row] of list.entries()) {
    const way = wayIdOf(row);
    const place = placeIdOf(row);
    wayCount.set(way, (wayCount.get(way) || 0) + 1);
    placeCount.set(place, (placeCount.get(place) || 0) + 1);
    // the outside: "Someone inside" leads to `in`, "Internet" to the rest
    const outside = way === 'in' ? 'ins' : 'net';
    bump(linkCount, outside + '>' + 'w' + way);
    bump(linkCount, 'w' + way + '>' + 'p' + place);
    items.push({ i, row, way, place });
  }
  const ways = WAYS.filter((w) => wayCount.has(w.id)).map((w) => ({ ...w, n: wayCount.get(w.id) }));
  const places = PLACES.filter((p) => placeCount.has(p.id)).map((p) => ({ ...p, n: placeCount.get(p.id) }));
  const links = [];
  for (const [key, n] of linkCount) {
    const [a, b] = key.split('>');
    links.push({ a, b, n });
  }
  return { ways, places, links, items };
}

function bump(map, key) {
  map.set(key, (map.get(key) || 0) + 1);
}

/**
 * The rows a filter keeps, in rank order. `filter` is null, or {kind:'way',
 * value} or {kind:'place', value}. Pure.
 */
export function filterItems(items, filter) {
  if (!filter) return items;
  if (filter.kind === 'way') return items.filter((it) => it.way === filter.value);
  if (filter.kind === 'place') return items.filter((it) => it.place === filter.value);
  return items;
}

// The outside node of a row, for the picture's lines: "ins" for `in`, else
// "net". Pure.
export function outsideOf(item) {
  return item.way === 'in' ? 'ins' : 'net';
}