// The drawing, as immutable data. A drawing is:
//
//   { systems: [{ id, kind, name, version, products, tags, uses: [id, ...],
//                 repo? }], seq }
//
// "products" is a list of NVD product names a system runs, or null to take
// the cpe list of its kind from the knowledge.
//
// "tags" are the reader's own words for a system ("production", "team blue"),
// at most 8. They stay in the browser: they never leave it, and they have
// no influence on the priority.
//
// "repo" stands only on a system that carries a GitHub repo (see
// addRepoSystem and emptyRepo below); systems without one have no such key.
//
// "uses" points from a system to what it uses or hands traffic to: a web
// server uses the apps behind it, a guard uses what it protects, a part (a
// library, a language, a Linux) is used by the system it runs in. Every
// function here gives a new drawing back and never changes the one it got.
//
// Functions that need to know what a kind is (a guard, a part, a system
// that holds data) take the knowledge from knowledge.js as their last
// argument. Without it they do the plain thing: no trait is known.

import { repoKey, isRepoAddress } from '../repos/address.js';

// The kind that stands for the internet.
export const INTERNET = 'internet';

/**
 * A drawing with nothing in it.
 */
export function emptyDrawing() {
  return { systems: [], seq: 0 };
}

/**
 * Add a system. Its id is the next free one. The name defaults to the kind;
 * the page passes the name from the knowledge when it has one.
 */
export function addSystem(drawing, kind, options = {}) {
  const system = {
    id: 't' + (drawing.seq + 1),
    kind,
    name: options.name || kind,
    version: options.version === undefined ? null : options.version,
    products: options.products === undefined ? null : options.products,
    tags: options.tags === undefined ? null : [...options.tags],
    uses: [],
  };
  return { systems: [...drawing.systems, system], seq: drawing.seq + 1 };
}

/**
 * The drawing with the internet in it: the internet first when it is not
 * there yet, else the drawing as it is. Every add starts from it, so no way
 * in is ever missing. Pure.
 */
export function withInternet(drawing) {
  if (drawing.systems.some((s) => s.kind === INTERNET)) return drawing;
  return addSystem(drawing, INTERNET, { name: 'Internet' });
}

/**
 * The reader's own tags of one system, a new list of at most 8. The caller
 * keeps the limits; this only writes them.
 */
export function setTags(drawing, id, tags) {
  const systems = drawing.systems.map((s) =>
    s.id === id ? { ...s, tags: [...(tags || [])] } : s
  );
  return { systems, seq: drawing.seq };
}

/**
 * Remove a system and every connection to it. A guard's connections are
 * closed again: what the guard protected is now met where the guard stood,
 * so its users use what the guard used. Other systems just lose the
 * connection, as in the prototype.
 *
 * A limit of the model, as the review notes: when a guard with several
 * targets is removed, every one of its users takes all of the guard's uses,
 * including targets it never used itself. Only a guard with a single target
 * (or one whose users each used all of them) is restored exactly.
 */
export function removeSystem(drawing, id, knowledge) {
  const gone = systemOf(drawing, id);
  if (!gone) return drawing;
  const guards = !!(knowledge && (knowledge.get(gone.kind) || {}).inFront);
  const users = new Set(usersOf(drawing, id).map((s) => s.id));
  const systems = drawing.systems
    .filter((s) => s.id !== id)
    .map((s) => {
      if (!guards || !users.has(s.id)) return drop(s, id);
      return closeUp(s, gone, id);
    });
  return { systems, seq: drawing.seq };
}

/**
 * Put a system back into the present drawing after it left and the drawing was
 * changed since (the Undo). Pure. The system comes back with its
 * version, its products and its place in the list, and its links come back in
 * both directions, but only to the systems that still stand: the connections
 * the removal closed up again (what it used, handed to its users directly) are
 * taken out again when they were not there before, a connection that would
 * make a loop is left out, and when the id stands already nothing happens.
 * `before` is the drawing from before the system left.
 */
export function restoreSystem(drawing, system, before) {
  if (!system || typeof system !== 'object') return drawing;
  if (systemOf(drawing, system.id)) return drawing;
  const old = (before && Array.isArray(before.systems) && before.systems) || [];
  const usesOf = (id) => {
    const row = old.find((s) => s.id === id);
    return row && Array.isArray(row.uses) ? row.uses : [];
  };
  // the systems that used this one before it left, in the order of `before`
  const formerUsers = old.filter((s) => (s.uses || []).includes(system.id)).map((s) => s.id);
  const alive = new Set(drawing.systems.map((s) => s.id));
  // the connections the removal closed up again: what the removed system used,
  // given to its users directly, and not in their uses before
  const closedOf = new Map();
  for (const id of formerUsers) {
    const was = new Set(usesOf(id));
    const closed = (system.uses || []).filter((t) => !was.has(t));
    if (closed.length) closedOf.set(id, closed);
  }
  let systems = drawing.systems.map((s) => {
    const closed = closedOf.get(s.id);
    if (!closed || !s.uses.some((u) => closed.includes(u))) return s;
    return { ...s, uses: s.uses.filter((u) => !closed.includes(u)) };
  });
  // the system itself, at its place in the list, with its links to the systems
  // that still stand
  const at = Math.max(0, Math.min(old.findIndex((s) => s.id === system.id), systems.length));
  const restored = {
    ...system,
    uses: (system.uses || []).filter((t) => t !== system.id && alive.has(t)),
  };
  systems = [...systems.slice(0, at), restored, ...systems.slice(at)];
  let next = { systems, seq: drawing.seq };
  // the links back, one by one, and none that would make a loop
  for (const from of formerUsers) {
    const now = systemOf(next, from);
    if (!now || now.uses.includes(system.id)) continue;
    const linked = connect(next, from, system.id);
    if (linked.drawing) next = linked.drawing;
  }
  return next;
}

/**
 * "from" now uses "to". Refuses a system that uses itself and a connection
 * that would make a loop, and gives the reason. On success the reason is
 * null and the drawing is the new one; on refusal the drawing is null.
 */
export function connect(drawing, from, to) {
  const systems = index(drawing);
  if (!systems.has(from) || !systems.has(to)) {
    return { drawing: null, reason: 'No such system' };
  }
  if (from === to) return { drawing: null, reason: 'A system cannot use itself' };
  if (reaches(drawing, to, from)) {
    return { drawing: null, reason: 'That would make a loop' };
  }
  const next = drawing.systems.map((s) =>
    s.id === from && !s.uses.includes(to) ? { ...s, uses: [...s.uses, to] } : s
  );
  return { drawing: { systems: next, seq: drawing.seq }, reason: null };
}

/**
 * Remove one connection. Gives the new drawing whatever the connections
 * were.
 */
export function disconnect(drawing, from, to) {
  const systems = drawing.systems.map((s) =>
    s.id === from ? { ...s, uses: s.uses.filter((u) => u !== to) } : s
  );
  return { systems, seq: drawing.seq };
}

/**
 * Change what a system is. The name stays; the page may rename it after.
 */
export function changeKind(drawing, id, kind) {
  return {
    systems: drawing.systems.map((s) => (s.id === id ? { ...s, kind } : s)),
    seq: drawing.seq,
  };
}

/**
 * Change a system's name.
 */
export function rename(drawing, id, name) {
  return {
    systems: drawing.systems.map((s) => (s.id === id ? { ...s, name } : s)),
    seq: drawing.seq,
  };
}

/**
 * Set the version a system runs, as read from an image tag. The version must be
 * text or null: the library's answer is an object, and putting that object in
 * as a version is the bug this guard exists for. Anything else is refused with
 * an error (the store's change() catches it, so the drawing is left as it was).
 */
export function setVersion(drawing, id, version) {
  if (version !== null && typeof version !== 'string') {
    throw new TypeError('The version must be text or null');
  }
  return {
    systems: drawing.systems.map((s) => (s.id === id ? { ...s, version } : s)),
    seq: drawing.seq,
  };
}

/**
 * Set the NVD product names a system runs, or null to take the cpe list of
 * its kind from the knowledge. The limits (at most 10 names, each up to 128
 * characters) are checked by files.js when a file is read.
 */
export function setProducts(drawing, id, products) {
  const value = products === undefined ? null : products;
  return {
    systems: drawing.systems.map((s) => (s.id === id ? { ...s, products: value } : s)),
    seq: drawing.seq,
  };
}

// --- the repo systems ------------------------------------------------------

// The limits of a repo: at most 30 repo systems in a drawing, at most 5,000
// CVE rows and at most 100 harmful packages in one repo. The rest of the rows
// is counted in the repo's "more", and the system says so.
export const MAX_REPO_SYSTEMS = 30;
export const MAX_REPO_CVES = 5000;
export const MAX_HARMFUL = 100;

// The statuses of a repo check, as site/repos/ask.js gives them.
export const REPO_STATUSES = Object.freeze([
  'ok',
  'partial',
  'not-found',
  'no-ref',
  'no-packages',
  'limit',
  'too-many',
  'failed',
]);

/**
 * The repo of a system that has not been checked yet. The fields are:
 *
 *   owner, name, ref     the address (ref text or null)
 *   checked              ISO time or null (not checked yet)
 *   status               one of REPO_STATUSES, or null before a check
 *   notes, limitUntil    as checkRepos gives them
 *   packages, noVersion  counts
 *   without              the number of flaws without a CVE number
 *   harmful              [{name, version}] of packages known as malware; the
 *                        optional `sure` stands only as `false`: a name that
 *                        only shares its name with a harmful package
 *   step                 {name, version, to, clears} or null
 *   cves                 rows [cve, package, version, fixed]; own flaws have
 *                        package '' and fixed text or null
 *   more                 the rows left out over the limit
 *   source               optional: 'github' when GitHub's own list (the SBOM,
 *                        read without a tag) gave the packages
 */
export function emptyRepo(owner, name, ref) {
  return {
    owner,
    name,
    ref: ref === undefined ? null : ref,
    checked: null,
    status: null,
    notes: [],
    limitUntil: null,
    packages: 0,
    noVersion: 0,
    without: 0,
    harmful: [],
    step: null,
    cves: [],
    more: 0,
  };
}

/**
 * Add a system that carries a GitHub repo: an ordinary system of the kind
 * "webapp", with products and version null and the repo "not checked yet".
 * Gives null when the drawing already holds MAX_REPO_SYSTEMS repo systems, or
 * the same repo with the same ref (owner and name aside case) is there
 * already. Pure.
 */
export function addRepoSystem(drawing, repo) {
  if (!repo || typeof repo !== 'object') return null;
  const owner = repo.owner;
  const name = repo.name;
  const ref = repo.ref === undefined ? null : repo.ref;
  if (!isRepoAddress(owner, name, ref)) return null;
  const key = repoKey(owner, name, ref);
  let repos = 0;
  for (const s of drawing.systems) {
    if (!s.repo) continue;
    repos += 1;
    if (repoKey(s.repo.owner, s.repo.name, s.repo.ref) === key) return null;
  }
  if (repos >= MAX_REPO_SYSTEMS) return null;
  const system = {
    id: 't' + (drawing.seq + 1),
    kind: 'webapp',
    name,
    version: null,
    products: null,
    tags: null,
    uses: [],
    repo: emptyRepo(owner, name, ref),
  };
  return { systems: [...drawing.systems, system], seq: drawing.seq + 1 };
}

/**
 * Change the ref a repo system asks for. The result of the old check is
 * emptied: the repo is "not checked yet" again, so no CVE of the old version
 * stays. The ref must be text or null (anything else throws, as setVersion
 * does). A system without a repo is left as it is, and so is a repo whose new
 * ref GitHub could not have, or that would stand in the drawing twice.
 */
export function setRepoRef(drawing, id, ref) {
  if (ref !== null && typeof ref !== 'string') {
    throw new TypeError('The ref must be text or null');
  }
  const own = drawing.systems.find((s) => s.id === id);
  if (!own || !own.repo || !isRepoAddress(own.repo.owner, own.repo.name, ref)) return drawing;
  const key = repoKey(own.repo.owner, own.repo.name, ref);
  const twin = (s) => s.repo && s.id !== id && repoKey(s.repo.owner, s.repo.name, s.repo.ref) === key;
  if (drawing.systems.some(twin)) return drawing;
  let changed = false;
  const systems = drawing.systems.map((s) => {
    if (s.id !== id || !s.repo) return s;
    if (s.repo.ref === ref) return s;
    changed = true;
    return { ...s, repo: emptyRepo(s.repo.owner, s.repo.name, ref) };
  });
  return changed ? { systems, seq: drawing.seq } : drawing;
}

/**
 * Put a check result into a repo system: the repo object of the shape of
 * emptyRepo, with its lists copied, so the drawing never shares them with
 * the caller. A system without a repo is left as it is.
 */
export function setRepoCheck(drawing, id, check) {
  if (!check || typeof check !== 'object') return drawing;
  let changed = false;
  const systems = drawing.systems.map((s) => {
    if (s.id !== id || !s.repo) return s;
    changed = true;
    return { ...s, repo: copyRepo(check) };
  });
  return changed ? { systems, seq: drawing.seq } : drawing;
}

function copyRepo(check) {
  const out = { ...check };
  out.notes = Array.isArray(check.notes) ? check.notes.slice() : [];
  out.harmful = Array.isArray(check.harmful)
    ? check.harmful.map((h) => (h && typeof h === 'object' ? { ...h } : h))
    : [];
  out.cves = Array.isArray(check.cves)
    ? check.cves.map((r) => (Array.isArray(r) ? r.slice() : r))
    : [];
  out.step = check.step && typeof check.step === 'object' ? { ...check.step } : null;
  return out;
}

/**
 * Put a guard in front of some systems: every connection that pointed at a
 * target now points at the guard, and the guard uses the targets. A system
 * never stands in front of itself. options.filter limits which systems are
 * rewired (a function of the system); settle uses it to keep narrow guards
 * away from what staff do not reach.
 */
export function putInFront(drawing, guardId, targetIds, options = {}) {
  if (!systemOf(drawing, guardId)) return drawing; // the guard must be in the drawing
  const filter = options.filter || null;
  const targets = unique(targetIds.filter((id) => id !== guardId));
  const systems = drawing.systems.map((s) => {
    if (s.id === guardId) return { ...s, uses: targets };
    if (filter && !filter(s)) return s;
    let moved = false;
    const uses = s.uses.map((u) => {
      if (!targets.includes(u)) return u;
      moved = true;
      return guardId;
    });
    if (!moved) return s;
    return { ...s, uses: unique(uses) };
  });
  return { systems, seq: drawing.seq };
}

/**
 * Where a system dropped on nothing in particular goes, as in the
 * prototype: a guard stands in front of what it protects, a Linux goes
 * under the containers and servers that have no Linux yet, a backup goes
 * behind the systems that hold data. Everything else stays where it is.
 */
export function settle(drawing, id, knowledge) {
  const system = systemOf(drawing, id);
  if (!system) return drawing;
  const flags = knowledge ? knowledge.get(system.kind) : null;
  const net = drawing.systems.find((s) => s.kind === INTERNET);
  if (flags && flags.inFront && net) {
    return settleGuard(drawing, id, system, flags, net, knowledge);
  }
  if (knowledge && knowledge.role(system.kind) === 'linux') {
    return settleLinux(drawing, id, knowledge);
  }
  if (knowledge && knowledge.role(system.kind) === 'backup') {
    return settleBackup(drawing, id, knowledge);
  }
  return drawing;
}

/**
 * Where a new system goes that was put on nothing in particular: where settle
 * puts it, and on the internet when it then stands alone. Nobody said that it
 * cannot be reached, and a system nothing reaches gets lower priorities; the
 * person takes the line away when it is not true. Every other way to add a
 * system does the same.
 */
export function place(drawing, id, knowledge) {
  const settled = settle(drawing, id, knowledge);
  const system = systemOf(settled, id);
  const net = settled.systems.find((s) => s.kind === INTERNET);
  if (!system || !net || system.uses.length || usersOf(settled, id).length) return settled;
  return connect(settled, net.id, id).drawing || settled;
}

/**
 * The systems that use this one directly, in drawing order.
 */
export function usersOf(drawing, id) {
  return drawing.systems.filter((s) => s.uses.includes(id));
}

/**
 * True when "a" uses "b", or is "b", following the connections.
 */
export function reaches(drawing, a, b) {
  if (a === b) return true;
  const systems = index(drawing);
  const seen = new Set([a]);
  const queue = [a];
  while (queue.length) {
    const system = systems.get(queue.shift());
    if (!system) continue;
    for (const u of system.uses) {
      if (u === b) return true;
      if (!seen.has(u)) {
        seen.add(u);
        queue.push(u);
      }
    }
  }
  return false;
}

/**
 * The system a part runs in: the host of a library is the app that uses it,
 * and so on up. Nothing can stand between a system and its own parts, so a
 * guard does not count as the host. Gives the id, or null for a system the
 * drawing does not hold.
 */
export function hostOf(drawing, id, knowledge) {
  const system = systemOf(drawing, id);
  if (!system) return null;
  const flags = knowledge ? knowledge.get(system.kind) : null;
  if (flags && flags.partOfHost) {
    const user = usersOf(drawing, id).find((u) => u.kind !== INTERNET);
    if (user) return hostOf(drawing, user.id, knowledge);
  }
  return id;
}

/**
 * Everything that (also) depends on this system, through any chain. Counted
 * are the systems that genuinely depend on it: neither the ones that only
 * hand traffic on nor guards, because those work whatever stands behind
 * them. The chain goes through them, and the internet is not counted. One
 * function for every place that counts dependents.
 *
 * Every system is visited once, however many paths lead to it: a layered
 * drawing, where each system uses all of the next layer, would otherwise
 * walk the same system again for every path and grow three times per layer.
 */
export function dependents(drawing, id, knowledge) {
  // Who uses whom, built once, so the walk costs one visit per system.
  const users = new Map(drawing.systems.map((s) => [s.id, []]));
  for (const s of drawing.systems) {
    for (const u of s.uses) {
      const list = users.get(u);
      if (list) list.push(s);
    }
  }
  const out = new Set();
  const seen = new Set([id]);
  const walk = (start) => {
    for (const user of users.get(start) || []) {
      if (seen.has(user.id)) continue;
      seen.add(user.id);
      if (user.kind === INTERNET) continue;
      const flags = knowledge ? knowledge.get(user.kind) : null;
      const handsOn = !!(flags && flags.passesTraffic);
      const guards = !!(flags && flags.inFront);
      if (!handsOn && !guards) out.add(user.id);
      walk(user.id);
    }
  };
  walk(id);
  return [...out];
}

/**
 * How deep each system sits, for the layers of the page: a system is one
 * step above every system that uses it; a system nothing uses is at 1, and
 * the internet at 0. A system nothing reaches, that uses something but is
 * used by nothing, sits one step below what it uses, as in the prototype.
 * Gives a Map of id to depth.
 */
export function depths(drawing) {
  const systems = index(drawing);
  const depth = new Map();
  const value = (id) => {
    if (depth.has(id)) return depth.get(id);
    depth.set(id, 0); // a loop stops here; the real value replaces it
    const users = usersOf(drawing, id);
    const system = systems.get(id);
    const v = users.length
      ? 1 + Math.max(...users.map((u) => value(u.id)))
      : system && system.kind === INTERNET
        ? 0
        : 1;
    depth.set(id, v);
    return v;
  };
  for (const s of drawing.systems) value(s.id);
  const hop = hops(drawing);
  for (const s of drawing.systems) {
    const reached = hop.get(s.id) !== null;
    if (reached || usersOf(drawing, s.id).length || !s.uses.length) continue;
    const below = Math.min(...s.uses.map((u) => depth.get(u) ?? 1));
    depth.set(s.id, Math.max(1, below - 1));
  }
  return depth;
}

/**
 * How many steps each system is from the internet, following the
 * connections. Gives a Map of id to the number of steps; null where the
 * internet has no way in (the prototype used Infinity).
 */
export function hops(drawing) {
  const hop = new Map(drawing.systems.map((s) => [s.id, null]));
  const systems = index(drawing);
  const start = drawing.systems.filter((s) => s.kind === INTERNET);
  for (const s of start) hop.set(s.id, 0);
  const queue = start.slice();
  while (queue.length) {
    const s = queue.shift();
    for (const u of s.uses) {
      if (!systems.has(u) || hop.get(u) !== null) continue;
      hop.set(u, hop.get(s.id) + 1);
      queue.push(systems.get(u));
    }
  }
  return hop;
}

/**
 * A way in from the internet: the internet itself, or a system that hands
 * traffic on. Takes the system, not the id.
 */
export function entry(system, knowledge) {
  if (system.kind === INTERNET) return true;
  const flags = knowledge ? knowledge.get(system.kind) : null;
  return !!(flags && flags.passesTraffic);
}

/**
 * What staff use and visitors do not reach: made for staff, or neither web,
 * nor traffic, nor a part, nor the internet. Takes the system, not the id.
 */
export function inside(system, knowledge) {
  const flags = knowledge ? knowledge.get(system.kind) : null;
  if (flags && flags.adminOnly) return true;
  if (system.kind === INTERNET) return false;
  return !(flags && (flags.answersWeb || flags.passesTraffic || flags.partOfHost));
}

// A guard in front: what it covers depends on how wide it is.
function settleGuard(drawing, id, system, flags, net, knowledge) {
  // A filter for some traffic covers everything, an entry point covers the
  // public systems, the rest guards what staff use.
  const some = !!(flags.stops && (flags.stops.web !== undefined || flags.stops.weakness));
  const wide = some || !!flags.answersWeb;
  let targets;
  if (wide) {
    targets = net.uses.filter((u) => u !== id && openTo(knowledge, u, some, drawing));
  } else {
    targets = drawing.systems
      .filter((s) => s.id !== id && inside(s, knowledge))
      .filter((s) => usersOf(drawing, s.id).some((u) => entry(u, knowledge)))
      .map((s) => s.id);
  }
  if (!targets.length) {
    // Nothing to protect yet: the internet uses it, so it is at least
    // reachable from the internet.
    const linked = connect(drawing, net.id, id);
    return linked.drawing || drawing;
  }
  let next = putInFront(drawing, id, targets, {
    filter: wide ? (s) => s.id === net.id : (s) => entry(s, knowledge),
  });
  if (!wide && usersOf(next, id).length === 0) {
    // Nothing was rewired: the internet uses it, as above.
    const linked = connect(next, net.id, id);
    if (linked.drawing) next = linked.drawing;
  }
  return next;
}

// Whether a system of the internet is public: a filter for some traffic
// covers everything, otherwise only what answers web or hands traffic on,
// and not what is made for staff or stands guard itself.
function openTo(knowledge, targetId, some, drawing) {
  if (some) return true;
  const target = systemOf(drawing, targetId);
  if (!target) return false;
  const flags = knowledge.get(target.kind);
  if (!flags) return false;
  return (
    (flags.answersWeb || flags.passesTraffic) && !flags.adminOnly && !flags.inFront
  );
}

// Linux goes under the containers and servers that have no Linux yet.
function settleLinux(drawing, id, knowledge) {
  const systems = index(drawing);
  const take = (s) => {
    const role = knowledge.role(s.kind);
    if (role !== 'container' && role !== 'server') return s;
    const hasLinux = s.uses.some((u) => {
      const used = systems.get(u);
      return used && knowledge.role(used.kind) === 'linux';
    });
    if (hasLinux) return s;
    return { ...s, uses: [...s.uses, id] };
  };
  return { systems: drawing.systems.map(take), seq: drawing.seq };
}

// A backup goes behind every system that holds data.
function settleBackup(drawing, id, knowledge) {
  const take = (s) => {
    const flags = knowledge.get(s.kind);
    if (!flags || !flags.holdsData) return s;
    return { ...s, uses: [...s.uses, id] };
  };
  return { systems: drawing.systems.map(take), seq: drawing.seq };
}

function systemOf(drawing, id) {
  return index(drawing).get(id) || null;
}

function index(drawing) {
  return new Map(drawing.systems.map((s) => [s.id, s]));
}

function drop(s, id) {
  if (!s.uses.includes(id)) return s;
  return { ...s, uses: s.uses.filter((u) => u !== id) };
}

// Close a guard up again where it stood: its uses take its place, in order.
function closeUp(s, gone, id) {
  const uses = [];
  for (const u of s.uses) {
    if (u !== id) {
      uses.push(u);
      continue;
    }
    for (const v of gone.uses) {
      if (!uses.includes(v)) uses.push(v);
    }
  }
  return { ...s, uses };
}

function unique(ids) {
  return [...new Set(ids)];
}