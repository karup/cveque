// The answer of the lookup, worked out in the browser: the systems and the
// public files of the set to the same answer the contract names
// (docs/api-contract.md). The version rules
// live in versions.js, the update advice in repairs.js (the library's
// service.py, ported function by function) and the priority rules in rules.js;
// this file reads the product files, widens the products by their joined
// group (environment.joined), judges the rows, merges them per CVE, leaves
// the rejected CVEs out, works out the update, the near and the repaired_by
// of every affected CVE, and hands the named CVEs to scores.js for the
// results. The version texts of the answer go through answerVersion.
//
// Requests are only GETs of names from index.json, through the reader of
// files.js: no address ever holds a product, a version or a count (one test
// watches every request). A product file is read once and kept while the page
// is open, up to maxCacheBytes of product file text (the raw JSON text
// length); when the cap passes, the least recently used product file is
// dropped. The default cap is 64 MB.

import { ERROR_CODES, fail, checkNotAborted } from './errors.js';
import {
  normalizeVersion,
  answerVersion,
  judge,
  bestOf,
  versionFormFit,
  fixedInLine,
  patchSplit,
  patchedBases,
  isModelNumber,
  tokenize,
  tokenInfo,
} from './versions.js';
import { repairFromRows, namedVersionTexts, exactSetKey } from './repairs.js';
import { scoreList, metaOf, CVE_ID_RE } from './scores.js';
import { prioritize, limitsOf } from './rules.js';

// The bounds of one request. The description bounds the work: at most 30,000
// named CVEs and 2,000,000 judged rows. docs/api-contract.md names the request shape:
// at most 100 systems and 40 products per system in one request; the caller
// splits larger drawings. The error codes are the ones errors.js has.
const MAX_SYSTEMS = 100;
export const MAX_PRODUCTS = 40; // as the library: Microsoft Office alone holds 17
const MAX_NAMED_CVES = 30000;
const MAX_JUDGED_ROWS = 2000000;

// The memory the kept product files may take, in raw JSON text bytes. The
// largest bucket file today is the linux kernel one at 24 MB; 64 MB keeps
// several of them and bounds the page.
const MAX_CACHE_BYTES = 64 * 1024 * 1024;

/**
 * parseJoined(environment) reads the joined groups of the environment file
 * into the maps the lookup and the search use (the library's
 * environment.joined_maps, plus the cves count the search reads out of the
 * file): null when the set carries no joined file, else {sameOf, members,
 * seeOf, names, cvesOf}. A malformed joined file is an error with a sentence,
 * like the rest of that file.
 * - sameOf: name to its group id, every name of a same group included;
 * - members: group id to every name of the group, the id first;
 * - seeOf: see id to its targets, one way, from the id only;
 * - names: every id named anywhere, so an asked id the group knows is never
 *   an unknown product even without a snapshot;
 * - cvesOf: group id to its cves count from the file.
 */
export function parseJoined(environment) {
  if (environment == null) return null;
  const joined = environment.joined;
  if (joined == null) return null; // a set without joined is read as one without groups
  if (typeof joined !== 'object' || Array.isArray(joined)) {
    fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined file that is not readable.');
  }
  const groups = joined.joined;
  if (!Array.isArray(groups)) {
    fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined file that is not readable.');
  }
  const sameOf = new Map();
  const members = new Map();
  const seeOf = new Map();
  const names = new Set();
  const cvesOf = new Map();
  const seenIds = new Set();
  for (const group of groups) {
    if (!group || typeof group !== 'object' || Array.isArray(group)) {
      fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined group that is not readable.');
    }
    const gid = group.id;
    if (typeof gid !== 'string' || gid === '') {
      fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined group without its id.');
    }
    if (seenIds.has(gid)) {
      fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined id that is used twice.');
    }
    seenIds.add(gid);
    names.add(gid);
    if (group.cves !== undefined) {
      if (!Number.isSafeInteger(group.cves) || group.cves < 0) {
        fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined count that is not a number.');
      }
      cvesOf.set(gid, group.cves);
    }
    if (group.same !== undefined) {
      if (!Array.isArray(group.same)) {
        fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined group whose same list is not readable.');
      }
      const all = [gid];
      for (const name of group.same) {
        if (typeof name !== 'string' || name === '') {
          fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined name that is not text.');
        }
        if (name === gid) {
          fail(ERROR_CODES.VALIDATION, 'The knowledge holds a group that names itself.');
        }
        all.push(name);
        names.add(name);
      }
      members.set(gid, all);
      for (const name of all) {
        if (sameOf.has(name)) {
          fail(ERROR_CODES.VALIDATION, 'The knowledge holds a name that stands in two same groups.');
        }
        sameOf.set(name, gid);
      }
    }
    if (group.see !== undefined) {
      if (!Array.isArray(group.see)) {
        fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined group whose see list is not readable.');
      }
      for (const name of group.see) {
        if (typeof name !== 'string' || name === '') {
          fail(ERROR_CODES.VALIDATION, 'The knowledge holds a joined name that is not text.');
        }
        if (name === gid) {
          fail(ERROR_CODES.VALIDATION, 'The knowledge holds a group that names itself.');
        }
        names.add(name);
      }
      seeOf.set(gid, [...group.see]);
    }
  }
  return { sameOf, members, seeOf, names, cvesOf };
}

/**
 * widenProducts(productIds, sameOf, membersOf, seeOf) gives {normal, see} for
 * one system's asked products, widened by their joined group (the library's
 * service._widen_products). normal is judged as it is: an asked product that
 * stands in a same group brings in every name of that group (both ways). see
 * is the targets of the asked products that are a see id (one way, from the
 * id only); a target that is also judged normally is not capped. The order of
 * the asked products is kept.
 */
export function widenProducts(productIds, sameOf, membersOf, seeOf) {
  const normal = [];
  const see = [];
  const seenNormal = new Set();
  const seenSee = new Set();
  for (const productId of productIds) {
    const group = sameOf === null || sameOf === undefined ? undefined : sameOf.get(productId);
    const groupNames =
      group === undefined
        ? [productId]
        : membersOf.get(group) || [productId];
    for (const name of groupNames) {
      if (!seenNormal.has(name)) {
        seenNormal.add(name);
        normal.push(name);
      }
    }
    const targets = seeOf === null || seeOf === undefined ? [] : seeOf.get(productId) || [];
    for (const name of targets) {
      if (!seenSee.has(name) && !seenNormal.has(name)) {
        seenSee.add(name);
        see.push(name);
      }
    }
  }
  return { normal, see };
}

// The update or near answer as the answer shows it: a copy with its version
// run through cleanVersion, so the stored rows and the repair counts are not
// touched (service.py, _advice_for_answer). None stays none. The lookup
// cleans the version with answerVersion; updateNearFromRows names no cleaner
// and keeps the text the rows store, as the export cases show.
function publicPartOf(plan, cleanVersion = (version) => version) {
  if (plan === null || plan === undefined) return null;
  return {
    version: cleanVersion(plan.version),
    later_than: plan.later_than,
    repairs: plan.repairs,
    maybe: plan.maybe,
    of: plan.of,
    own: plan.own,
    own_urgent: plan.own_urgent,
  };
}

// The exact versions the rows of one product name, per CVE: the version field
// of the rows without a range, gathered under the key of the product (the
// group id of the name, or the name itself), so one CVE holds one set per
// product name and the names of one joined group share it.
function addExacts(exacts, rows, key) {
  for (const row of rows) {
    if ((row.start || '').trim() || (row.end || '').trim()) continue;
    const field = typeof row.version === 'string' ? row.version.trim() : '';
    if (field === '' || field === '*' || field === '-') continue;
    let byKey = exacts.get(row.cve);
    if (byKey === undefined) {
      byKey = new Map();
      exacts.set(row.cve, byKey);
    }
    let set = byKey.get(key);
    if (set === undefined) {
      set = new Set();
      byKey.set(key, set);
    }
    set.add(field);
  }
}

// One pass over the rows of every CVE of a map, without building a list (the
// kernel names hundreds of thousands of rows). The entries are {row, key};
// only the row is read here.
function* rowsOfMap(rowsByCve) {
  for (const entries of rowsByCve.values()) for (const { row } of entries) yield row;
}

// The model rule's "known": the first token of a version text, when it is a
// whole number, as its canonical digit string, or null. The first token of
// "8.0.1" is "8"; of "2019" it is "2019"; of "abc" or "" it is none.
function firstWholeDigits(text) {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  if (trimmed === '') return null;
  const tokens = tokenize(trimmed);
  if (tokens.length === 0) return null;
  const info = tokenInfo(tokens[0]);
  return info.kind === 'n' ? info.digits : null;
}

// The bigger of two canonical digit strings: both are canonical, so the longer
// is the larger and equal lengths compare as text (the way compareDigits reads
// them). null is smaller than any string.
function biggerDigits(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  if (a.length !== b.length) return a.length > b.length ? a : b;
  return a > b ? a : b;
}

async function sha1Prefix(text) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) fail(ERROR_CODES.INTERNAL, 'This browser cannot find the product file.');
  const digest = await subtle.digest('SHA-1', new TextEncoder().encode(text));
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex.slice(0, 2);
}

/**
 * createLookup(options) builds the lookup. options:
 * - files: the reader of files.js (fetch, base address, optional cache).
 * - index: the loaded index.json, or null and the reader loads it.
 * - environment: the environment file of the set, for the version forms of
 *   the products; without it no product carries a version form.
 * - table: the parsed scores.bin (a ScoreTable), for the rejected flag, the
 *   ranking and the results; without it the answers carry no ranking and no
 *   results, and the rejected CVEs cannot be left out.
 * - rejectedIds: a Set of rejected CVE ids, for when there is no table.
 * - names, kev, weakness: for the results, as scoreList takes them.
 * - maxSystems, maxProducts, maxNamedCves, maxJudgedRows, maxCacheBytes: the
 *   bounds above; a smaller one is for tests.
 *
 * The lookup gives:
 * - lookup(systems, options): the answer of POST /lookup for the systems,
 *   {meta, systems, results}. options: {facts, thresholds, signal}.
 */
export function createLookup(options = {}) {
  const {
    files,
    environment = null,
    table = null,
    rejectedIds = null,
    names = null,
    kev = null,
    weakness = null,
    maxSystems = MAX_SYSTEMS,
    maxProducts = MAX_PRODUCTS,
    maxNamedCves = MAX_NAMED_CVES,
    maxJudgedRows = MAX_JUDGED_ROWS,
    maxCacheBytes = MAX_CACHE_BYTES,
  } = options;
  if (!files || typeof files.getText !== 'function') {
    fail(ERROR_CODES.VALIDATION, 'No data reader was given.');
  }
  for (const [name, value] of [
    ['maxSystems', maxSystems],
    ['maxProducts', maxProducts],
    ['maxNamedCves', maxNamedCves],
    ['maxJudgedRows', maxJudgedRows],
    ['maxCacheBytes', maxCacheBytes],
  ]) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      fail(ERROR_CODES.VALIDATION, 'The ' + name + ' bound is wrong.');
    }
  }

  // products.txt: the product ids the snapshot knows, read once and kept.
  let knownProducts = null;
  // The kept product files: name to {data, bytes}, least recently used first.
  const bucketCache = new Map();
  let cachedBytes = 0;
  // The rejected CVEs, worked out from the table once and kept.
  let rejected = rejectedIds instanceof Set ? rejectedIds : null;

  function rejectedSet() {
    if (rejected) return rejected;
    if (!table) return null;
    rejected = new Set();
    const flags = table.columns.flags;
    for (let i = 0; i < table.count; i++) {
      if (flags[i] & 64) rejected.add(table.idAt(i));
    }
    return rejected;
  }

  // The version forms of the knowledge: product id to its versions field.
  const forms = new Map();
  if (environment != null) {
    if (typeof environment !== 'object' || Array.isArray(environment)) {
      fail(ERROR_CODES.VALIDATION, 'The knowledge is not readable.');
    }
    const products = environment.products;
    if (!Array.isArray(products)) {
      fail(ERROR_CODES.VALIDATION, 'The knowledge names no products.');
    }
    for (const product of products) {
      if (!product || typeof product !== 'object' || Array.isArray(product)) {
        fail(ERROR_CODES.VALIDATION, 'The knowledge holds an entry that is not an entry.');
      }
      const versions = product.versions;
      if (versions == null) continue;
      if (typeof versions !== 'object' || Array.isArray(versions) || !Array.isArray(versions.starts)) {
        fail(ERROR_CODES.VALIDATION, 'The knowledge holds a version form that is not readable.');
      }
      const cpe = product.cpe;
      if (!Array.isArray(cpe)) {
        fail(ERROR_CODES.VALIDATION, 'The knowledge holds an entry without its products.');
      }
      for (const c of cpe) {
        if (typeof c !== 'string' || c === '') {
          fail(ERROR_CODES.VALIDATION, 'The knowledge holds an entry without a product id.');
        }
        if (!forms.has(c)) {
          forms.set(c, {
            starts: versions.starts,
            add: Array.isArray(versions.add) ? versions.add : null,
            example: typeof versions.example === 'string' ? versions.example : null,
            where: typeof versions.where === 'string' ? versions.where : null,
          });
        }
      }
    }
  }

  // The joined groups of the knowledge, or null when the set carries none:
  // the maps the widening of the products and the search of the names read.
  const joined = parseJoined(environment);

  async function loadKnownProducts(index, signal) {
    if (knownProducts) return knownProducts;
    let name = null;
    let count = 0;
    for (const n of Object.keys(index.files)) {
      if (/^products\.[0-9a-f]+\.txt$/.test(n)) {
        name = n;
        count++;
      }
    }
    if (count === 0) fail(ERROR_CODES.NOT_FOUND, 'The data set holds no product list.');
    if (count > 1) fail(ERROR_CODES.INTERNAL, 'The data set holds more than one product list.');
    const text = await files.getText(name, signal);
    knownProducts = new Set();
    for (const line of text.split('\n')) {
      if (line === '') continue;
      const tab = line.indexOf('\t');
      const id = tab === -1 ? '' : line.slice(0, tab);
      if (id === '') fail(ERROR_CODES.VALIDATION, 'The product list holds a line that is not readable.');
      knownProducts.add(id);
    }
    return knownProducts;
  }

  // One row, checked: the fields a lookup judges with. A cut or odd file must
  // give an error, never a wrong or empty list, so every row is checked here.
  function checkRow(row) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      fail(ERROR_CODES.VALIDATION, 'A product file holds a row that is not readable.');
    }
    if (typeof row.cve !== 'string' || !CVE_ID_RE.test(row.cve)) {
      fail(ERROR_CODES.VALIDATION, 'A product file holds a row without a CVE id.');
    }
    for (const field of ['version', 'version_update', 'start', 'end']) {
      if (row[field] !== undefined && typeof row[field] !== 'string') {
        fail(ERROR_CODES.VALIDATION, 'A product file holds a row field that is not text.');
      }
    }
    for (const field of ['start_incl', 'end_incl', 'platform']) {
      if (row[field] !== undefined && typeof row[field] !== 'boolean') {
        fail(ERROR_CODES.VALIDATION, 'A product file holds a row flag that is not a flag.');
      }
    }
  }

  async function productRows(index, productId, signal) {
    checkNotAborted(signal);
    const bucket = await sha1Prefix(productId);
    const prefix = 'p/' + bucket + '.';
    let found = null;
    let many = false;
    for (const n of Object.keys(index.files)) {
      if (n.startsWith(prefix)) {
        if (found !== null) many = true;
        found = n;
      }
    }
    if (found === null) fail(ERROR_CODES.NOT_FOUND, 'That product file is not in the set.');
    if (many) fail(ERROR_CODES.INTERNAL, 'The data set holds more than one file of that shape.');
    const name = found;
    let entry = bucketCache.get(name);
    if (entry) {
      bucketCache.delete(name); // least recently used first
      bucketCache.set(name, entry);
      return rowsOfProduct(entry, productId);
    }
    const text = await files.getText(name, signal);
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      fail(ERROR_CODES.VALIDATION, 'A product file is not readable.');
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      fail(ERROR_CODES.VALIDATION, 'A product file is not readable.');
    }
    entry = { data, bytes: text.length };
    bucketCache.set(name, entry);
    cachedBytes += text.length;
    while (cachedBytes > maxCacheBytes && bucketCache.size > 1) {
      const oldest = bucketCache.keys().next().value;
      cachedBytes -= bucketCache.get(oldest).bytes;
      bucketCache.delete(oldest);
    }
    return rowsOfProduct(entry, productId);
  }

  function rowsOfProduct(entry, productId) {
    if (!Object.prototype.hasOwnProperty.call(entry.data, productId)) {
      fail(ERROR_CODES.VALIDATION, 'A product file does not hold the product it should.');
    }
    const rows = entry.data[productId];
    if (!Array.isArray(rows)) {
      fail(ERROR_CODES.VALIDATION, 'A product file holds the rows of a product wrong.');
    }
    for (const row of rows) checkRow(row);
    return rows;
  }

  // The update and the near of a set of rows on their own. The rows are the
  // affects rows of the affected CVEs, so every CVE the rows name is affected;
  // this is the very algorithm the lookup runs over the rows it judged, with
  // the affected CVEs named instead of judged out of the rows. The rows carry
  // no product name here (the update cases hold them so), so every row of a
  // CVE falls into one exact-version set, as the library does. There is no
  // table of scores here, so own_urgent is null and the leave-the-line step
  // is skipped, as in the export cases, which carry no CVE metadata to score.
  // It gives the public part of the two answers, without the repaired sets;
  // the version texts stay as the rows store them, as the export cases show
  // (the lookup cleans them with answerVersion when it builds its answer).
  function updateNearFromRows(versionText, rows) {
    const version = normalizeVersion(versionText);
    const rowsByCve = new Map();
    for (const row of rows) {
      if (!rowsByCve.has(row.cve)) rowsByCve.set(row.cve, []);
      rowsByCve.get(row.cve).push({ row, key: null });
    }
    const { update, near } = repairFromRows(rowsByCve, rowsByCve.size, version, null, null, null);
    return { update: publicPartOf(update), near: publicPartOf(near) };
  }

  async function lookup(systems, { facts = false, thresholds = null, signal = null } = {}) {
    checkNotAborted(signal);
    if (!Array.isArray(systems)) fail(ERROR_CODES.VALIDATION, 'The systems must be a list.');
    if (systems.length > maxSystems) {
      fail(ERROR_CODES.VALIDATION, 'That is more systems than one request takes.');
    }
    const index = files.getIndex() || (await files.loadIndex(signal));
    const known = await loadKnownProducts(index, signal);
    const rej = rejectedSet();
    let defaults = { cvss_threshold: 6.0, epss_threshold: 0.2 };
    if (index && index.defaults) {
      defaults = {
        cvss_threshold: index.defaults.cvss_threshold,
        epss_threshold: index.defaults.epss_threshold,
      };
    }
    const limits = limitsOf(thresholds, defaults);

    const answers = [];
    let judgedRowsTotal = 0;
    const namedAll = [];
    const namedSeen = new Set();

    // The urgent own CVEs (P1+ or P1 at the thresholds of this request) for
    // the own_urgent count and the leave-the-line step, through the priority
    // rules of rules.js over the rows of the table. Without a table of scores
    // there is no scorer: own_urgent stays null and the leave-the-line step
    // is skipped, as the library does without one.
    const ownScorer = table
      ? (ids) => {
          const urgent = [];
          for (const id of ids) {
            const row = table.findById(id);
            if (row === null) continue;
            const inputs = table.inputsOf(row);
            const named = prioritize(
              inputs.kev,
              inputs.attacked,
              inputs.cvss,
              inputs.epss,
              limits.cvss_threshold,
              limits.epss_threshold
            );
            if (named.priority === 'P1+' || named.priority === 'P1') urgent.push(id);
          }
          return urgent;
        }
      : null;

    for (const system of systems) {
      checkNotAborted(signal);
      if (!system || typeof system !== 'object' || Array.isArray(system)) {
        fail(ERROR_CODES.VALIDATION, 'A system is not readable.');
      }
      if (typeof system.ref !== 'string') {
        fail(ERROR_CODES.VALIDATION, 'A system is without its reference.');
      }
      const products = system.products;
      if (!Array.isArray(products)) fail(ERROR_CODES.VALIDATION, 'A system names no products.');
      if (products.length > maxProducts) {
        fail(ERROR_CODES.VALIDATION, 'That is more products than one system takes.');
      }
      for (const p of products) {
        if (typeof p !== 'string' || p === '') {
          fail(ERROR_CODES.VALIDATION, 'A system holds a product that is not text.');
        }
      }
      const given = normalizeVersion(system.version);

      // The products are widened by their joined group before anything is
      // judged: a same group brings its other names in (both ways, judged as
      // they are), a see adds its targets one way from the id, judged apart
      // and capped. The limit of products per system counts the ones asked
      // for, checked above.
      const { normal, see } = widenProducts(
        products,
        joined ? joined.sameOf : null,
        joined ? joined.members : null,
        joined ? joined.seeOf : null
      );

      // The version form of every widened product that has one: a version
      // that fits none of its forms makes all CVEs of that product a maybe,
      // never a "no"; a version the form completes is judged as the completed
      // text, each product under its own form. The answer names the normal
      // products, as the library does.
      let formOk = true;
      let example = null;
      let where = null;
      // a product declares a version form (it has starts) and the version fits
      // it: the version is a real one the data knows, and the model rule is off
      // for the whole system.
      let declaredFit = false;
      const usedBy = new Map(); // product to the version judged, null: no fit
      const completions = new Set();
      const normalSet = new Set(normal);
      for (const p of normal.concat(see)) {
        const form = known.has(p) ? forms.get(p) : null;
        if (!form) continue;
        const fit = versionFormFit(given, form);
        usedBy.set(p, fit);
        if (form.starts.length > 0 && fit.ok) declaredFit = true;
        if (!normalSet.has(p)) continue;
        if (!fit.ok) {
          if (formOk) {
            formOk = false;
            example = form.example;
            where = form.where;
          }
        } else if (given !== null && fit.used !== given) completions.add(fit.used);
      }
      const completed = completions.size === 1 ? [...completions][0] : null;
      const judgedVersion = completed ?? given;

      // A model number is not a version: a version that reads as a model of the
      // box rather than a version the data knows is judged as unknown, unless it
      // fits a declared version form (declaredFit). Worked out only when the
      // version could be a model at all (isModelNumber with known 0), so no
      // other lookup pays for the pass over the rows; the biggest first number
      // of the rows (knownFirst below) then decides it.
      const modelMaybe = given !== null && isModelNumber(given, 0) && !declaredFit;

      // The products: the ones the snapshot does not know and no joined group
      // knows are named back.
      const unknownProducts = [];
      const seenProduct = new Set();
      for (const p of products) {
        if (seenProduct.has(p)) continue;
        seenProduct.add(p);
        if (!known.has(p) && !(joined && joined.names.has(p))) unknownProducts.push(p);
      }

      // The versions this system judges: the one given and the completions of
      // the version forms. The patched bases are gathered only when one of
      // them is "base p<n>", the judge reads them for such a version alone,
      // and a lookup of a plain version never pays for the pass.
      let needPatched = patchSplit(given) !== null;
      if (!needPatched) {
        for (const fit of usedBy.values()) {
          if (fit && fit.ok && fit.used !== null && patchSplit(fit.used) !== null) {
            needPatched = true;
            break;
          }
        }
      }

      // The rows of every known normal product, grouped by CVE; the exact
      // versions one CVE names for the product of a row are the context of the
      // precise-versions exception, gathered per CVE and per product key (the
      // group id of the name, or the name itself), so the exception reads the
      // exact versions of one product only. The rows of every CVE of these
      // products are kept for the update advice: the walk, the own counts and
      // the next real version read them, the rejected ones included there;
      // the advice keeps the very entries of the judging, so every row carries
      // the key of its product and the advice gathers its exact versions per
      // product as the lookup judges them. A name of a group that has no rows
      // in the set is skipped, not an error.
      const rowsOf = new Map();
      const exacts = new Map(); // CVE to product key to its exact versions
      const allRows = new Map();
      // the biggest first number over the version, start and end texts of every
      // row of the normal products (the model rule's "known"); gathered only
      // when the version could be a model at all, so no other lookup pays
      let knownFirst = null;
      for (const p of normal) {
        if (!known.has(p)) continue;
        const rows = await productRows(index, p, signal);
        judgedRowsTotal += rows.length;
        if (judgedRowsTotal > maxJudgedRows) {
          fail(ERROR_CODES.TOO_MANY_CVES, 'That lookup judges more rows than one answer may.');
        }
        const key = exactSetKey(p, joined ? joined.sameOf : null); // once per product, not per row
        addExacts(exacts, rows, key);
        for (const row of rows) {
          if (modelMaybe) {
            knownFirst = biggerDigits(knownFirst, firstWholeDigits(row.version));
            knownFirst = biggerDigits(knownFirst, firstWholeDigits(row.start));
            knownFirst = biggerDigits(knownFirst, firstWholeDigits(row.end));
          }
          if (!rowsOf.has(row.cve)) rowsOf.set(row.cve, []);
          const entry = { row, exacts: null, product: p, key };
          rowsOf.get(row.cve).push(entry);
          if (!allRows.has(row.cve)) allRows.set(row.cve, []);
          allRows.get(row.cve).push(entry);
        }
      }
      // The model rule answers: the version is a model of the box when its first
      // number is more than twice the biggest first number the records name and
      // at least 20 above it. No rows means no known, and no model.
      const modelVersion = modelMaybe && isModelNumber(given, knownFirst === null ? null : Number(knownFirst));
      for (const [cve, byKey] of exacts) {
        for (const entry of rowsOf.get(cve)) entry.exacts = byKey.get(entry.key) ?? null;
      }

      // The patched bases of every CVE, gathered from its exact rows like the
      // exact versions, for the judge of a "base p<n>" version. The bases stay
      // per CVE, over every product of the system.
      let patchedOf = null;
      if (needPatched) {
        patchedOf = new Map();
        for (const [cve, entries] of allRows) {
          patchedOf.set(cve, patchedBases(entries.map((entry) => entry.row)));
        }
      }

      // The verdict of every CVE the rows name, the rejected ones left out.
      const judgmentOf = new Map();
      for (const [cve, entries] of rowsOf) {
        if (rej && rej.has(cve)) continue;
        const judged = [];
        for (const entry of entries) {
          if (modelVersion) {
            // a model number: every row of the system is a maybe with reason
            // version, as for a version that fits no declared form
            judged.push({ verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null });
          } else {
            const fit = usedBy.get(entry.product);
            if (fit && !fit.ok) {
              judged.push({ verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null });
            } else {
              judged.push(
                judge(entry.row, fit ? fit.used : given, entry.exacts, false, patchedOf === null ? null : patchedOf.get(cve) || null)
              );
            }
          }
        }
        judgmentOf.set(cve, bestOf(judged));
      }

      // The see products: judged apart and capped. A "no" counts nothing,
      // anything else is a maybe with reason version, never an affected; a
      // capped see judgement fills in only a CVE the normal products do not
      // name, where the normal products say something that wins, a "no"
      // included. A CVE that names its repair in the version's own line, at or
      // below the version, counts nothing either (versions.fixedInLine).
      if (see.length > 0) {
        const seeEntries = new Map();
        const seeExacts = new Map(); // CVE to product key to its exact versions
        for (const p of see) {
          if (!known.has(p)) continue;
          const rows = await productRows(index, p, signal);
          judgedRowsTotal += rows.length;
          if (judgedRowsTotal > maxJudgedRows) {
            fail(ERROR_CODES.TOO_MANY_CVES, 'That lookup judges more rows than one answer may.');
          }
          const key = exactSetKey(p, joined ? joined.sameOf : null); // once per product, not per row
          addExacts(seeExacts, rows, key);
          for (const row of rows) {
            if (!seeEntries.has(row.cve)) seeEntries.set(row.cve, []);
            seeEntries.get(row.cve).push({ row, product: p, key });
          }
        }
        // The patched bases of the see rows, gathered like their exact versions.
        let patchedSee = null;
        if (needPatched) {
          patchedSee = new Map();
          for (const [cve, entries] of seeEntries) {
            patchedSee.set(cve, patchedBases(entries.map((entry) => entry.row)));
          }
        }
        const repaired = new Set();
        for (const [cve, entries] of seeEntries) {
          for (const { row } of entries) {
            if (fixedInLine(given, row)) {
              repaired.add(cve);
              break;
            }
          }
        }
        for (const [cve, entries] of seeEntries) {
          if (rej && rej.has(cve)) continue;
          if (judgmentOf.has(cve)) continue; // the normal verdict wins, a "no" included
          if (repaired.has(cve)) continue; // the repair in the version's own line counts nothing
          const byKey = seeExacts.get(cve);
          const judged = [];
          for (const { row, product, key } of entries) {
            if (modelVersion) {
              // a model number: every row judges as a maybe with reason version,
              // and the see cap below stands as it does today
              judged.push({ verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null });
            } else {
              const fit = usedBy.get(product);
              if (fit && !fit.ok) {
                judged.push({ verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null });
              } else {
                const precise = byKey === undefined ? null : (byKey.get(key) ?? null);
                judged.push(
                  judge(row, fit ? fit.used : given, precise, false, patchedSee === null ? null : patchedSee.get(cve) || null)
                );
              }
            }
          }
          const best = bestOf(judged);
          if (best.verdict === 'no') continue; // a see "no" counts nothing
          judgmentOf.set(cve, {
            verdict: 'maybe',
            why: 'version',
            fixed_in: best.fixed_in,
            last_affected: best.last_affected,
          });
        }
      }

      const affectedCves = [];
      const maybeCves = [];
      for (const [cve, best] of judgmentOf) {
        if (best.verdict === 'affected') affectedCves.push(cve);
        else if (best.verdict === 'maybe') maybeCves.push(cve);
      }
      const notAffected = judgmentOf.size - affectedCves.length - maybeCves.length;

      // The update and the near, and the repaired_by they fill. The rows of
      // every CVE of the products are needed (the rejected ones left out),
      // not only of the affected ones: the walk, the own counts and the next
      // real version read them.
      const rowsByCve = new Map();
      for (const cve of affectedCves) {
        const rows = allRows.get(cve);
        if (rows !== undefined) rowsByCve.set(cve, rows);
      }
      const ownRows = new Map();
      for (const [cve, rows] of allRows) {
        if (rej && rej.has(cve)) continue;
        ownRows.set(cve, rows);
      }
      const allTexts = namedVersionTexts(rowsOfMap(allRows));
      const repair = repairFromRows(
        rowsByCve,
        affectedCves.length,
        judgedVersion,
        ownRows,
        allTexts,
        ownScorer
      );
      const update = repair.update;
      const nearAnswer = repair.near;
      const repairedBy = repair.repairedBy;

      // The named CVEs, for the results and the bounds.
      const named = [];
      for (const cve of affectedCves) named.push(cve);
      for (const cve of maybeCves) named.push(cve);
      for (const cve of named) {
        if (!namedSeen.has(cve)) {
          namedSeen.add(cve);
          namedAll.push(cve);
        }
      }
      if (namedSeen.size > maxNamedCves) {
        fail(ERROR_CODES.TOO_MANY_CVES, 'That lookup names more CVEs than one answer may.');
      }

      const affectedList = affectedCves.map((cve) => {
        const j = judgmentOf.get(cve);
        // Exactly one of the two is set: the fix when the CVE has one, else
        // the last affected version the rows name. The texts go through
        // answerVersion, never the compared ones.
        const fixedIn = answerVersion(j.fixed_in);
        return {
          cve,
          fixed_in: fixedIn,
          last_affected: j.fixed_in != null ? null : answerVersion(j.last_affected),
          repaired_by: {
            update: repairedBy.get(cve).update,
            near: repairedBy.get(cve).near,
          },
        };
      });
      const maybeList = maybeCves.map((cve) => {
        const j = judgmentOf.get(cve);
        return { cve, why: j.why, fixed_in: answerVersion(j.fixed_in) };
      });

      answers.push({
        ref: system.ref,
        unknown_products: unknownProducts,
        not_affected: notAffected,
        // a model number is a version the data does not know, like a version
        // that fits no declared form: the example and where stay null unless a
        // declared form gives them
        version_form: !modelVersion && formOk ? 'ok' : 'unknown',
        version_example: answerVersion(example),
        version_where: where,
        version_used: completed,
        update: publicPartOf(update, answerVersion),
        near: publicPartOf(nearAnswer, answerVersion),
        affected: affectedList,
        maybe: maybeList,
      });
    }

    // The lists in rank order when the table is there to rank with; without
    // it they stand in id order, which is deterministic and the same set.
    const orderOf = new Map();
    if (table) {
      // the one ranking rule of scores.js, with the thresholds of this request
      const rows = [];
      const without = [];
      for (const cve of namedAll) {
        const row = table.findById(cve);
        if (row === null) without.push(cve);
        else rows.push(row);
      }
      for (const row of table.rankRows(rows, limits)) orderOf.set(row.cve, orderOf.size);
      for (const cve of without.sort()) orderOf.set(cve, orderOf.size);
    } else {
      [...namedAll].sort().forEach((cve, i) => orderOf.set(cve, i));
    }
    const rankOfList = (list) =>
      list
        .map((entry) => ({ entry, at: orderOf.has(entry.cve) ? orderOf.get(entry.cve) : Number.MAX_SAFE_INTEGER }))
        .sort((a, b) => a.at - b.at)
        .map((x) => x.entry);
    for (const answer of answers) {
      answer.affected = rankOfList(answer.affected);
      answer.maybe = rankOfList(answer.maybe);
    }

    // The results of every named CVE, through scores.js, in rank order.
    let results = [];
    if (table && namedAll.length > 0) {
      const ranked = [...namedAll].sort((a, b) => orderOf.get(a) - orderOf.get(b));
      results = scoreList(table, ranked, { names, kev, weakness, facts, thresholds: limits }).results;
    }

    const meta = metaOf(index, limits);
    // The count of CVEs with no product row needs every product file read;
    // a page that needs it counts them (the description, "without_products").
    meta.without_products = null;
    return { meta, systems: answers, results };
  }

  return { lookup, updateNearFromRows };
}