// Files in and files out: a docker-compose.yml read into a drawing, and a
// drawing saved as JSON and read back. readCompose follows the prototype's
// compose; fromFile trusts nothing: every limit gives a short sentence and
// never a stack.

import { INTERNET, addSystem, connect, emptyDrawing } from './graph.js';

// The limits of a saved file, as the task sets them.
export const MAX_FILE_LENGTH = 1024 * 1024; // 1 MiB of text
export const MAX_SYSTEMS = 200;
export const MAX_CONNECTIONS = 2000;
export const MAX_NAME = 80;

// The mark of a saved drawing.
const FORMAT = 'cveque-environment';
// What was saved under the old name is still read
const OLD_FORMAT = 'cve-prioritizer-environment';
const VERSION = 1;
// id, kind and version are at most this long; the name has its own limit.
const MAX_FIELD = 64;

/**
 * Read a docker-compose.yml into a drawing, as the prototype's compose
 * does: every service becomes a system (its product when the image is
 * known, else an unknown kind named after the service), a distribution in
 * the tag goes underneath, depends_on and ports become connections, and the
 * tag becomes the version. Gives {drawing, notes}.
 *
 * The limits of fromFile are used here too: over 1 MiB of text or over 200
 * services is a short error, a long service name is cut to 80, and over
 * 2,000 connections is a note with the rest left out. No loop over the text
 * is quadratic.
 */
export function readCompose(text, knowledge) {
  if (String(text ?? '').length > MAX_FILE_LENGTH) throw new Error('That file is too large');
  const services = parseCompose(text);
  const notes = [];
  if (!services.length) {
    notes.push('No services found in that file');
    return { drawing: emptyDrawing(), notes };
  }
  if (services.length > MAX_SYSTEMS) throw new Error('That file has too many systems');
  let drawing = addSystem(emptyDrawing(), INTERNET, { name: nameOf(knowledge, INTERNET) });
  const netId = drawing.systems[0].id;
  const made = new Map(); // service name -> {id, kind}
  let connections = 0;
  let full = false;
  // link adds one connection, up to the limit of fromFile; over it, a note.
  const link = (from, to) => {
    if (full) return;
    if (connections >= MAX_CONNECTIONS) {
      full = true;
      notes.push('That file has too many connections');
      return;
    }
    const linked = connect(drawing, from, to);
    if (linked.drawing) {
      drawing = linked.drawing;
      connections += 1;
    } else {
      notes.push(linked.reason); // a connection the drawing cannot hold
    }
  };
  for (const service of services) {
    const image = (service.image || service.name).toLowerCase();
    const { product } = knowledge.kindOfImage(image);
    const kind = product || 'box';
    const added = addSystem(drawing, kind, {
      name: product ? nameOf(knowledge, kind) : cutName(service.name),
      version: versionOf(image),
    });
    drawing = added;
    made.set(service.name, { id: added.systems[added.systems.length - 1].id, kind });
  }
  // A distribution in the image: one system per distribution and version, under the
  // services that name it. A service that is the distribution needs none.
  const distributions = new Map();
  for (const service of services) {
    const { distribution, distributionVersion } = knowledge.kindOfImage(
      service.image.toLowerCase()
    );
    const madeService = made.get(service.name);
    if (!distribution || madeService.kind === distribution) continue;
    // Alpine 3.19 and Alpine 3.20 are two systems with different flaws.
    const key = `${distribution} ${distributionVersion || ''}`;
    if (!distributions.has(key)) {
      const added = addSystem(drawing, distribution, {
        name: nameOf(knowledge, distribution),
        version: distributionVersion,
      });
      drawing = added;
      distributions.set(key, added.systems[added.systems.length - 1].id);
    }
    link(madeService.id, distributions.get(key));
  }
  // depends_on, then the ports that face the internet.
  for (const service of services) {
    const from = made.get(service.name).id;
    for (const dep of service.deps) {
      const to = made.get(dep);
      if (!to) continue; // a dependency the file does not hold: ignored
      link(from, to.id);
    }
    if (service.ports) link(netId, from);
  }
  return { drawing, notes: capNotes(notes) };
}

// A name from a file is cut to the limit of fromFile, not refused.
function cutName(name) {
  return name.length > MAX_NAME ? name.slice(0, MAX_NAME) : name;
}

// Notes repeat names from the file, so there are at most 20 of them, and
// then one line saying how many were left out.
function capNotes(notes) {
  if (notes.length <= 20) return notes;
  return [...notes.slice(0, 20), `and ${notes.length - 20} more`];
}

/**
 * Save a drawing as JSON text.
 */
export function toFile(drawing) {
  const file = {
    format: FORMAT,
    version: VERSION,
    systems: drawing.systems.map((s) => ({
      id: s.id,
      kind: s.kind,
      name: s.name,
      version: s.version,
      products: s.products === undefined ? null : s.products,
      tags: s.tags && s.tags.length ? [...s.tags] : null,
      uses: [...s.uses],
    })),
  };
  return JSON.stringify(file, null, 2) + '\n';
}

// The file name a drawing saves under, with the local day:
// cveque-environment-2026-12-22.json. The day is the reader's own local day,
// not the UTC one: in the evening the file must not carry tomorrow's date
// (task 61).
export function environmentFileName(date = new Date()) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `cveque-environment-${y}-${m}-${d}.json`;
}

/**
 * Read a saved drawing back. Nothing is trusted: the limits give a short
 * Error, unknown fields are ignored, unknown kinds are kept, and loops and
 * dangling connections are removed and mentioned in notes. Gives
 * {drawing, notes}. The sequence number of the drawing is not saved; it is
 * counted from the ids, so a drawing built with addSystem comes back whole.
 *
 * The knowledge may be given (task 62): then a system whose kind the
 * knowledge does not know, and the format does not reserve for itself
 * ("internet", "box"), gets a note. The drawing still opens, with the plain
 * box icon; the note only says that the kind is unknown.
 */
export function fromFile(text, knowledge = null) {
  if (text.length > MAX_FILE_LENGTH) throw new Error('That file is too large');
  let file;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error('That is not valid JSON');
  }
  if (!file || typeof file !== 'object' || Array.isArray(file)) {
    throw new Error('That is not an environment file');
  }
  if (file.format !== FORMAT && file.format !== OLD_FORMAT) throw new Error('That is not an environment file');
  if (file.version !== VERSION) throw new Error('That file has an unknown version');
  const rows = file.systems;
  if (!Array.isArray(rows)) throw new Error('That file has no systems');
  if (rows.length > MAX_SYSTEMS) throw new Error('That file has too many systems');
  const ids = new Set();
  const systems = rows.map((row, at) => readSystem(row, at, ids));
  // The connection limit counts what the file holds, before the cleanup.
  const connections = systems.reduce((sum, s) => sum + s.uses.length, 0);
  if (connections > MAX_CONNECTIONS) throw new Error('That file has too many connections');
  const notes = [];
  const kept = new Map(); // system id -> the connections kept so far
  for (const system of systems) {
    const uses = [];
    for (const target of unique(system.uses)) {
      const problem = problemOf(system, target, kept, ids);
      if (problem) {
        notes.push(problem);
        continue;
      }
      uses.push(target);
      const out = kept.get(system.id) || [];
      out.push(target);
      kept.set(system.id, out);
    }
    system.uses = uses;
  }
  // A kind the knowledge does not know gets a note, so a drawing with an
  // unknown kind opens and says what it does not know (task 62).
  if (knowledge) {
    for (const system of systems) {
      if (system.kind === INTERNET || system.kind === 'box') continue;
      if (!knowledge.get(system.kind)) {
        notes.push(`The kind of ${system.name} is not known: ${system.kind}`);
      }
    }
  }
  return { drawing: { systems, seq: seqOf(systems) }, notes: capNotes(notes) };
}

// One row of the file as a system, or a short Error. ids collects the ids
// seen so far, so twice the same id is refused.
//
// The id and the kind take only [A-Za-z0-9_.:-], 1 to 64 characters (task
// 62): a name like "constructor" or "toString" is plain text then, and no
// lookup can reach a built-in member through it. "__proto__" stays refused
// as an id, as it always was.
const SAFE_NAME_RE = /^[A-Za-z0-9_.:-]+$/;

function readSystem(row, at, ids) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) {
    throw new Error(`System ${at + 1} in that file is not valid`);
  }
  if (typeof row.id !== 'string' || !row.id || row.id === '__proto__') {
    throw new Error(`System ${at + 1} in that file has no valid id`);
  }
  if (row.id.length > MAX_FIELD) {
    throw new Error(`System ${at + 1} in that file has an id that is too long`);
  }
  if (!SAFE_NAME_RE.test(row.id)) {
    throw new Error(`System ${at + 1} in that file has no valid id`);
  }
  if (ids.has(row.id)) throw new Error('Two systems in that file share an id');
  ids.add(row.id);
  if (typeof row.kind !== 'string' || !row.kind) {
    throw new Error(`System ${row.id} has no kind`);
  }
  if (row.kind.length > MAX_FIELD) {
    throw new Error(`System ${row.id} has a kind that is too long`);
  }
  if (!SAFE_NAME_RE.test(row.kind)) {
    throw new Error(`System ${row.id} has no valid kind`);
  }
  if (typeof row.name !== 'string' || !row.name) {
    throw new Error(`System ${row.id} has no name`);
  }
  if (row.name.length > MAX_NAME) throw new Error(`The name of ${row.id} is too long`);
  if (!Array.isArray(row.uses)) throw new Error(`System ${row.id} has no connections`);
  const version = typeof row.version === 'string' ? row.version : null;
  if (version !== null && version.length > MAX_FIELD) {
    throw new Error(`The version of ${row.id} is too long`);
  }
  return {
    id: row.id,
    kind: row.kind,
    name: row.name,
    version,
    products: readProducts(row, row.id),
    tags: readTags(row, row.id),
    uses: row.uses.filter((target) => typeof target === 'string'),
  };
}

// The reader's own tags of one row: null when the file has none (older files
// are fine), else a list of at most 8 tags of up to 24 characters.
const MAX_TAGS = 8;
const MAX_TAG_LENGTH = 24;

function readTags(row, id) {
  if (row.tags === undefined || row.tags === null) return null;
  const list = row.tags;
  if (!Array.isArray(list) || list.length > MAX_TAGS) {
    throw new Error(`The tags of ${id} are not valid`);
  }
  for (const tag of list) {
    if (typeof tag !== 'string' || !tag.trim() || tag.length > MAX_TAG_LENGTH) {
      throw new Error(`The tags of ${id} are not valid`);
    }
  }
  return [...new Set(list.map((tag) => tag.trim()))];
}

// The NVD product names of one row: null when the file has none (older
// files are fine), else a list of at most 10 names of up to 128 characters.
const MAX_PRODUCTS = 10;
const MAX_PRODUCT_LENGTH = 128;

function readProducts(row, id) {
  if (row.products === undefined || row.products === null) return null;
  const list = row.products;
  if (!Array.isArray(list) || list.length > MAX_PRODUCTS) {
    throw new Error(`The products of ${id} are not valid`);
  }
  for (const name of list) {
    if (typeof name !== 'string' || name.length > MAX_PRODUCT_LENGTH) {
      throw new Error(`The products of ${id} are not valid`);
    }
  }
  return [...list];
}

// Why a connection cannot stay, or null when it can: the target must be in
// the file, must not be the system itself, and must not lead back to it.
function problemOf(system, target, kept, ids) {
  if (!ids.has(target)) {
    return `Removed a connection from ${system.name} to ${target}: there is no system ${target}`;
  }
  if (target === system.id) return `Removed a connection from ${system.name} to itself`;
  const seen = new Set([target]);
  const queue = [target];
  while (queue.length) {
    const at = queue.shift();
    if (at === system.id) {
      return `Removed a connection from ${system.name} to ${target}: it would make a loop`;
    }
    for (const next of kept.get(at) || []) {
      if (!seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return null;
}

function unique(ids) {
  return [...new Set(ids)];
}

// The sequence number a drawing of these systems starts from: above every
// id of the form tN, and above the count, so no new id collides.
function seqOf(systems) {
  let seq = systems.length;
  for (const system of systems) {
    const match = /^t(\d+)$/.exec(system.id);
    if (match) seq = Math.max(seq, Number(match[1]));
  }
  return seq;
}

function nameOf(knowledge, kind) {
  const entry = knowledge.get(kind);
  return entry && entry.name ? entry.name : kind;
}

// The tag of an image is its version; a digest names the build, not a
// version. "localhost:5000/redis:7" has the tag after the last colon, and
// "postgres@sha256:…" has none. A version is digits and dots, maybe a
// letter and maybe a v in front; what follows a dash (alpine, debian, a
// build number) is not the version, so "1.25-alpine" gives "1.25" and
// "latest", "alpine" and "stable" give nothing.
function versionOf(image) {
  if (image.includes('@')) return null;
  const at = image.lastIndexOf(':');
  if (at < 0) return null;
  const tag = image.slice(at + 1);
  if (!tag || tag.includes('/')) return null;
  // A date names a build, not a version.
  if (/^\d{4}-?\d{2}-?\d{2}/.test(tag)) return null;
  // A release candidate is older than its release, so that part stays: without
  // it a flaw that the release repaired would look repaired here too.
  const match = /^v?(\d+(?:\.\d+)*[a-z]?(?:-?(?:rc|beta|alpha)[.\d]*)?)(?:-.*)?$/.exec(tag);
  return match ? match[1] : null;
}

// The comment of one line, cut in a single walk of the line with quotes
// respected (task 62): a # inside "…" or '…' is part of the value, and a
// comment starts at a # that stands after whitespace, as the old
// /\s+#.*$/ did. The walk is one pass over the line, so a line of a million
// spaces or hash marks costs a million steps and not a million squared: the
// old regex tried a match at every position and froze the page.
function stripComment(raw) {
  let quote = null;
  let prevSpace = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#' && prevSpace) {
      return raw.slice(0, i);
    }
    prevSpace = ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v' || ch === '\r';
  }
  return raw;
}

// Read the services of a compose file, as the prototype's parser does:
// names, image, depends_on (as a list and as a map), and whether ports are
// set. Line ends of any kind, comments and inline comments are handled. A
// service named twice: the last definition wins, as in the prototype.
function parseCompose(text) {
  const byName = new Map();
  let current = null;
  let section = null;
  let inServices = false;
  let indent = 0;
  for (const raw of String(text ?? '').split(/\r?\n/)) {
    const line = stripComment(raw);
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const at = line.search(/\S/);
    if (at === 0) {
      inServices = /^services:/.test(line);
      current = null;
      continue;
    }
    if (!inServices) continue;
    if (!indent) indent = at;
    if (at === indent) {
      const name = line.trim().replace(/:$/, '').replace(/["']/g, '');
      current = { name, image: '', deps: [], ports: false };
      byName.set(name, current);
      section = null;
      continue;
    }
    if (!current) continue;
    const match = /^\s*([\w-]+):\s*(.*)$/.exec(line);
    if (match && at === indent * 2) {
      section = match[1];
      if (section === 'image') current.image = match[2].replace(/["']/g, '').trim();
      const list = /^\[(.*)\]$/.exec(match[2]);
      if (list && section === 'depends_on') {
        // A loop, not a spread: a very long inline list must not overflow.
        for (const v of list[1].split(',')) current.deps.push(v.trim().replace(/["']/g, ''));
      }
      if (list && section === 'ports') current.ports = true;
    } else if (section === 'depends_on' && at <= indent * 3) {
      const item = /^\s*-?\s*["']?([\w.-]+)/.exec(line);
      if (item) current.deps.push(item[1]);
    } else if (section === 'ports') {
      current.ports = true;
    }
  }
  return [...byName.values()];
}