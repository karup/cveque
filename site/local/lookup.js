// The answer of the lookup, worked out in the browser: the systems and the
// public files of the set to the same answer the contract names
// (docs/api-contract.md). The version rules
// live in versions.js and the priority rules in rules.js; this file reads the
// product files, judges the rows, merges them per CVE, leaves the rejected
// CVEs out, works out the update, the near and the repaired_by of every
// affected CVE, and hands the named CVEs to scores.js for the results.
//
// Requests are only GETs of names from index.json, through the reader of
// files.js: no address ever holds a product, a version or a count (one test
// watches every request). A product file is read once and kept while the page
// is open, up to maxCacheBytes of product file text (the raw JSON text
// length); when the cap passes, the least recently used product file is
// dropped. The default cap is 64 MB.

import { LocalError, ERROR_CODES } from './errors.js';
import {
  compareVersions,
  normalizeVersion,
  judge,
  better,
  bestOf,
  versionFormFit,
  inVersionLine,
} from './versions.js';
import { openAt } from './repairs.js';
import { scoreList } from './scores.js';

// The bounds of one request. The description bounds the work: at most 30,000
// named CVEs and 2,000,000 judged rows. docs/api-contract.md names the request shape:
// at most 100 systems and 10 products per system in one request; the caller
// splits larger drawings. The error codes are the ones errors.js has.
const MAX_SYSTEMS = 100;
const MAX_PRODUCTS = 10;
const MAX_NAMED_CVES = 30000;
const MAX_JUDGED_ROWS = 2000000;

// The memory the kept product files may take, in raw JSON text bytes. The
// largest bucket file today is the linux kernel one at 24 MB; 64 MB keeps
// several of them and bounds the page.
const MAX_CACHE_BYTES = 64 * 1024 * 1024;

// The CVE id shape, the same one scores.js reads out of text.
const CVE_ID_RE = /^CVE-\d{4}-\d{4,19}$/;

function fail(code, message) {
  throw new LocalError(code, message);
}

function aborted() {
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

// The exact versions each CVE names: the version field of the rows without a
// range.
function addExacts(exacts, rows) {
  for (const row of rows) {
    if ((row.start || '').trim() || (row.end || '').trim()) continue;
    const field = typeof row.version === 'string' ? row.version.trim() : '';
    if (field === '' || field === '*' || field === '-') continue;
    if (!exacts.has(row.cve)) exacts.set(row.cve, new Set());
    exacts.get(row.cve).add(field);
  }
}

function checkNotAborted(signal) {
  if (signal && signal.aborted) throw aborted();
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

  // The update and the near of one system: the candidates are the end of every
  // row of the affected CVEs that lies above the system's version, an
  // excluding end is that version and an inclusive end is the version just
  // after it. repairs.js says at which candidates a CVE stays open; the count
  // is exact, not an estimate. The best of a set of candidates is the one with the most
  // repairs, with equal repairs the fewest maybes, then the lowest version;
  // null when no candidate repairs anything.
  //
  // The near is the same answer over the candidates in the version line only,
  // and it is null when the best of the line is the update.
  function planVersions(affectedCves, rowsOf, version, inLine, update) {
    const seen = new Set();
    const candidates = [];
    for (const cve of affectedCves) {
      for (const entry of rowsOf.get(cve)) {
        const endText = typeof entry.row.end === 'string' ? entry.row.end.trim() : '';
        if (endText === '') continue;
        if (version !== null && compareVersions(endText, version) !== 1) continue;
        if (inLine && !inVersionLine(endText, version)) continue;
        const key = endText + (entry.row.end_incl ? '|T' : '|F');
        if (seen.has(key)) continue;
        seen.add(key);
        candidates.push({ text: endText, laterThan: !!entry.row.end_incl, repairs: 0, maybe: 0, repairsOf: null });
      }
    }
    if (candidates.length === 0) return null;
    // The repairs of every candidate: the CVEs that are not open there.
    const open = openAt(candidates, affectedCves.map((cve) => rowsOf.get(cve)));
    let bestRepairs = 0;
    candidates.forEach((cand, at) => {
      cand.repairs = affectedCves.length - open[at];
      if (cand.repairs > bestRepairs) bestRepairs = cand.repairs;
    });
    if (bestRepairs === 0) return null; // no candidate repairs anything
    // The maybes and the repaired set of one candidate, judged again row by
    // row; filled once and kept on the candidate.
    function fill(cand) {
      if (cand.repairsOf !== null) return;
      let maybe = 0;
      const repairsOf = new Map();
      for (const cve of affectedCves) {
        let best = null;
        for (const entry of rowsOf.get(cve)) {
          const j = judge(entry.row, cand.text, entry.exacts, cand.laterThan);
          best = best === null ? j : better(best, j);
        }
        if (best.verdict === 'no') repairsOf.set(cve, true);
        else if (best.verdict === 'maybe') maybe++;
      }
      cand.maybe = maybe;
      cand.repairsOf = repairsOf;
    }
    // The order of the description once the repairs are equal: fewest maybes,
    // then the lowest version, then the text, then the inclusive end last.
    function order(a, b) {
      if (a.maybe !== b.maybe) return a.maybe - b.maybe;
      const byVersion = compareVersions(a.text, b.text);
      if (byVersion !== null && byVersion !== 0) return byVersion;
      if (a.text !== b.text) return a.text < b.text ? -1 : 1;
      if (a.laterThan !== b.laterThan) return a.laterThan ? 1 : -1;
      return 0;
    }
    // The best of the candidates that reach one repair count.
    function bestAmong(set) {
      for (const cand of set) fill(cand);
      return [...set].sort(order)[0];
    }
    function shape(cand) {
      return {
        version: cand.text,
        later_than: cand.laterThan,
        repairs: cand.repairs,
        maybe: cand.maybe,
        of: affectedCves.length,
        repairsOf: cand.repairsOf,
      };
    }
    const best = bestAmong(candidates.filter((c) => c.repairs === bestRepairs));
    if (!inLine) return shape(best);
    // The near: null when the best of the line is the update.
    if (update !== null && best.text === update.version && best.laterThan === update.later_than) {
      return null;
    }
    return shape(best);
  }

  // The update and the near of a set of rows on their own. The rows are the
  // affects rows of the affected CVEs, so every CVE the rows name is affected;
  // this is the very algorithm the lookup runs over the rows it judged, with
  // the affected CVEs named instead of judged out of the rows. It gives the
  // public part of the two answers, without the repaired sets.
  function updateNearFromRows(versionText, rows) {
    const version = normalizeVersion(versionText);
    const rowsOf = new Map();
    const exacts = new Map();
    addExacts(exacts, rows);
    for (const row of rows) {
      if (!rowsOf.has(row.cve)) rowsOf.set(row.cve, []);
      rowsOf.get(row.cve).push({ row, exacts: exacts.get(row.cve) || null, product: null });
    }
    const affectedCves = [...rowsOf.keys()];
    if (affectedCves.length === 0) return { update: null, near: null };
    const upd = planVersions(affectedCves, rowsOf, version, false, null);
    const near = version !== null ? planVersions(affectedCves, rowsOf, version, true, upd) : null;
    const publicPart = (plan) =>
      plan === null
        ? null
        : { version: plan.version, later_than: plan.later_than, repairs: plan.repairs, maybe: plan.maybe, of: plan.of };
    return { update: publicPart(upd), near: publicPart(near) };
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
    let limits = defaults;
    if (thresholds) {
      const cvss = thresholds.cvss_threshold;
      const epss = thresholds.epss_threshold;
      if (
        typeof cvss !== 'number' ||
        !Number.isFinite(cvss) ||
        typeof epss !== 'number' ||
        !Number.isFinite(epss)
      ) {
        fail(ERROR_CODES.VALIDATION, 'The thresholds are wrong.');
      }
      limits = { cvss_threshold: cvss, epss_threshold: epss };
    }

    const answers = [];
    let judgedRowsTotal = 0;
    const namedAll = [];
    const namedSeen = new Set();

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

      // The version form of every product that has one: a version that fits
      // none of its forms makes all CVEs of that product a maybe, never a
      // "no"; a version the form completes is judged as the completed text,
      // each product under its own form.
      let formOk = true;
      let example = null;
      let where = null;
      const usedBy = new Map(); // product to the version judged, null: no fit
      const completions = new Set();
      for (const p of products) {
        const form = known.has(p) ? forms.get(p) : null;
        if (!form) continue;
        const fit = versionFormFit(given, form);
        usedBy.set(p, fit);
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

      // The products: the ones the snapshot does not know are named back.
      const unknownProducts = [];
      const asked = [];
      const seenProduct = new Set();
      for (const p of products) {
        if (seenProduct.has(p)) continue;
        seenProduct.add(p);
        if (!known.has(p)) unknownProducts.push(p);
        else asked.push(p);
      }

      // The rows of every known product, grouped by CVE; the exact versions
      // one CVE names for the products of this system are the context of the
      // precise-versions exception.
      const rowsOf = new Map();
      const exacts = new Map();
      for (const p of asked) {
        const rows = await productRows(index, p, signal);
        judgedRowsTotal += rows.length;
        if (judgedRowsTotal > maxJudgedRows) {
          fail(ERROR_CODES.TOO_MANY_CVES, 'That lookup judges more rows than one answer may.');
        }
        addExacts(exacts, rows);
        for (const row of rows) {
          if (!rowsOf.has(row.cve)) rowsOf.set(row.cve, []);
          rowsOf.get(row.cve).push({ row, exacts: null, product: p });
        }
      }
      for (const [cve, names] of exacts) for (const entry of rowsOf.get(cve)) entry.exacts = names;

      // The verdict of every CVE the rows name, the rejected ones left out.
      const affectedCves = [];
      const maybeCves = [];
      const judgmentOf = new Map();
      for (const [cve, entries] of rowsOf) {
        if (rej && rej.has(cve)) continue;
        const judged = [];
        for (const entry of entries) {
          const fit = usedBy.get(entry.product);
          if (fit && !fit.ok) {
            judged.push({ verdict: 'maybe', why: 'version', fixed_in: null, last_affected: null });
          } else {
            judged.push(judge(entry.row, fit ? fit.used : given, entry.exacts));
          }
        }
        const best = bestOf(judged);
        judgmentOf.set(cve, best);
        if (best.verdict === 'affected') affectedCves.push(cve);
        else if (best.verdict === 'maybe') maybeCves.push(cve);
      }
      const notAffected = judgmentOf.size - affectedCves.length - maybeCves.length;

      // The update and the near, and the repaired_by they fill. The near is
      // worked out after the update, for it is null when the best of the line
      // is the update.
      const update =
        affectedCves.length > 0
          ? planVersions(affectedCves, rowsOf, judgedVersion, false, null)
          : null;
      const nearAnswer =
        judgedVersion !== null && affectedCves.length > 0
          ? planVersions(affectedCves, rowsOf, judgedVersion, true, update)
          : null;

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
        return {
          cve,
          // Exactly one of the two is set: the fix when the CVE has one, else
          // the last affected version the rows name.
          fixed_in: j.fixed_in,
          last_affected: j.fixed_in != null ? null : j.last_affected,
          repaired_by: {
            update: update !== null && update.repairsOf.get(cve) === true,
            near: nearAnswer !== null && nearAnswer.repairsOf.get(cve) === true,
          },
        };
      });
      const maybeList = maybeCves.map((cve) => {
        const j = judgmentOf.get(cve);
        return { cve, why: j.why, fixed_in: j.fixed_in };
      });

      answers.push({
        ref: system.ref,
        unknown_products: unknownProducts,
        not_affected: notAffected,
        version_form: formOk ? 'ok' : 'unknown',
        version_example: example,
        version_where: where,
        version_used: completed,
        update: update
          ? {
              version: update.version,
              later_than: update.later_than,
              repairs: update.repairs,
              maybe: update.maybe,
              of: update.of,
            }
          : null,
        near: nearAnswer
          ? {
              version: nearAnswer.version,
              later_than: nearAnswer.later_than,
              repairs: nearAnswer.repairs,
              maybe: nearAnswer.maybe,
              of: nearAnswer.of,
            }
          : null,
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

    const meta = {
      built_at: index && index.built_at != null ? index.built_at : null,
      epss_date: index && index.epss_date != null ? index.epss_date : null,
      cvss_threshold: limits.cvss_threshold,
      epss_threshold: limits.epss_threshold,
      cvss_version:
        index && index.defaults && typeof index.defaults.cvss_version === 'number'
          ? index.defaults.cvss_version
          : 3,
      // The count of CVEs with no product row needs every product file read;
      // a page that needs it counts them (the description, "without_products").
      without_products: null,
    };
    return { meta, systems: answers, results };
  }

  return { lookup, updateNearFromRows };
}