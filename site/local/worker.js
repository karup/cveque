// The module worker of the local API: it holds the data of the export, does
// all reading, unpacking and calculating, and answers the page over plain
// messages. The page side is site/local.js, which only sends messages.
//
// The worker starts from this file of the site (script-src 'self', no blob,
// no eval) and takes the data address from its own URL (?base=...).
//
// Messages are plain objects: {id: number, fn: a name of FUNCTIONS, args}.
// An answer is {id, ok: true, data}, an error is {id, ok: false, error:
// {status, code, message}}, and a big results list goes in parts:
// {id, ok: true, part: {index, total}, data, rows}. While files load, the
// worker also tells the progress of the load: {progress: {loaded, total,
// files}} at most every 100 ms, and {progress: null} when nothing loads any
// more; these carry no id and never touch the answers of the asks.
//
// Every request the worker makes is a GET of index.json or of a name that
// index.json holds (the reader of files.js), so no address ever holds a CVE,
// a product, a version, a search text or a count.

import { createDataFiles } from './files.js';
import { LocalError, ERROR_CODES, isLocalError, LOAD_FAILED_LINE } from './errors.js';
import {
  parseScores,
  parseWeakness,
  parseNames,
  parseNamesText,
  scoreList,
} from './scores.js';
import { createLookup, parseJoined } from './lookup.js';
import { getDetails } from './details.js';
import { parseProductNames, searchProductNames } from './product-names.js';

/** The fixed list of function names a message may name. */
export const FUNCTIONS = Object.freeze([
  'getHealth',
  'getMeta',
  'getEnvironment',
  'getOverview',
  'getProducts',
  'lookup',
  'score',
  'getDetail',
]);

const PERIODS = Object.freeze(['week', 'month', 'year']);
const STALE_MS = 48 * 60 * 60 * 1000;

// The rows of one part message. A result of 10,000 rows goes in parts of this
// size, so no single message blocks the page for long (the end-to-end check
// measures the longest block).
const DEFAULT_PART_ROWS = 2000;

// The status the contract gives each error code (docs/api-contract.md).
const STATUS_BY_CODE = Object.freeze({
  network: 0,
  not_found: 404,
  validation: 422,
  too_many_cves: 413,
  internal: 500,
});

/** An error with the status, the code and the plain message of the wire. */
export class WorkerError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'WorkerError';
    this.status = status;
    this.code = code;
  }
}

function localFail(code, message) {
  throw new LocalError(code, message);
}

// One file name of the set by its shape; more than one is no honest answer.
function uniqueName(index, pattern) {
  let found = null;
  let many = false;
  for (const name of Object.keys(index.files)) {
    if (!pattern.test(name)) continue;
    if (found !== null) many = true;
    found = name;
  }
  if (many) {
    localFail(ERROR_CODES.INTERNAL, 'The data set holds more than one file of that shape.');
  }
  return found;
}

/**
 * The wire messages of one answer: one message when the results fit, else the
 * answer without its results plus the rows in parts. Plain objects, numbers
 * and names only, so the structured clone stays small.
 */
export function splitAnswer(id, data, partRows = DEFAULT_PART_ROWS) {
  const results =
    data && typeof data === 'object' && Array.isArray(data.results) ? data.results : null;
  if (!results || results.length <= partRows) {
    return [{ id, ok: true, data }];
  }
  const shell = { ...data };
  delete shell.results;
  const total = Math.ceil(results.length / partRows);
  const out = [];
  for (let i = 0; i < total; i += 1) {
    out.push({
      id,
      ok: true,
      part: { index: i, total },
      data: i === 0 ? shell : null,
      rows: results.slice(i * partRows, (i + 1) * partRows),
    });
  }
  return out;
}

/** The error as the wire carries it: status, code and a plain sentence. */
export function toWireError(err) {
  if (err instanceof WorkerError) {
    return { status: err.status, code: err.code, message: err.message };
  }
  if (isLocalError(err)) {
    const code = err.code === ERROR_CODES.NETWORK ? 'network' : err.code;
    const message = err.code === ERROR_CODES.NETWORK ? LOAD_FAILED_LINE : err.message;
    return { status: STATUS_BY_CODE[code] ?? 500, code, message };
  }
  // Never the exception text.
  return { status: 500, code: 'internal', message: 'The request failed.' };
}

/**
 * createWorker(options) builds the worker core. options:
 * - fetch: the fetch to use; the page worker uses the global fetch.
 * - baseUrl: the address the set is served from.
 * - now: the clock for the stale check and for the progress limit; a test
 *   names its own.
 * - cache: an optional Map-like for the bytes of the files. None by default:
 *   the tables are held once read, the lookup keeps its own limited store, and
 *   the rest is in the cache of the browser. A store without a limit grew to
 *   hundreds of megabytes after many lookups.
 * - onProgress: an optional function the worker tells of the loads of the
 *   data: ({loaded, total, files}) at most every PROGRESS_LIMIT_MS while files
 *   load, and null when nothing is being loaded any more, also after an error
 *   or a cancel. The page worker turns it into {progress} messages.
 *
 * The core gives dispatch(fn, args): the answer of one function, or a
 * WorkerError. It never touches the DOM, never posts anything and never makes
 * a request of its own: every file goes through the reader of files.js.
 */
export function createWorker(options = {}) {
  const {
    fetch: fetchImpl = globalThis.fetch,
    baseUrl = null,
    now = () => Date.now(),
    cache = null,
    onProgress = null,
  } = options;

  // --- the progress of the loads ----------------------------------------
  //
  // One load stands from the first file that begins to load until the last
  // one settles. Every file of the load keeps its place in the sums, so a
  // file that finishes early still counts as loaded: the total never goes
  // down while the bar stands and the bar never steps back. A cached file is
  // never asked of the reader, so its bytes never count. An error or a cancel
  // ends the load at once, with a null; a late piece of a straggler read is
  // then dropped, so a failed load never brings the bar back.
  const PROGRESS_LIMIT_MS = 100;
  let episode = null; // {files: Map<name, {count, loaded, total, done}>, peak, last}

  function progressEntry(name) {
    let entry = episode.files.get(name);
    if (!entry) {
      entry = { count: 0, loaded: 0, total: 0, done: false };
      episode.files.set(name, entry);
    }
    return entry;
  }

  function postProgress() {
    let loaded = 0;
    let total = 0;
    let files = 0;
    for (const entry of episode.files.values()) {
      loaded += entry.done ? entry.total : Math.min(entry.loaded, entry.total);
      total += entry.total;
      if (entry.count > 0) files += 1;
    }
    // the total of the load only grows while it stands
    episode.peak = Math.max(episode.peak, total);
    episode.last = now();
    onProgress({ loaded: Math.min(loaded, episode.peak), total: episode.peak, files });
  }

  // At most every PROGRESS_LIMIT_MS; the first post of a load goes out at
  // once, so the page can start its wait for a long load. A post that falls
  // inside the limit is dropped: a later piece, or the settling of a file,
  // posts again.
  function postProgressSoon() {
    if (episode.last === null || now() - episode.last >= PROGRESS_LIMIT_MS) postProgress();
  }

  // A piece of a file the reader is reading: its name, the bytes read so far
  // and the unpacked size the index names.
  function noteProgress(piece) {
    if (!episode || !piece || typeof piece !== 'object') return;
    const { name, loaded, total } = piece;
    if (typeof name !== 'string' || !Number.isSafeInteger(loaded) || loaded < 0) return;
    if (!Number.isSafeInteger(total) || total <= 0) return;
    const entry = progressEntry(name);
    entry.total = total;
    entry.loaded = Math.max(entry.loaded, Math.min(loaded, total));
    postProgressSoon();
  }

  // One read of a file, from its start to its end. The file counts from the
  // start, with the bytes it has; the load ends when the last read settles,
  // with a null at once, also after an error.
  function trackedRead(name, run) {
    if (typeof onProgress !== 'function') return run;
    if (!episode) episode = { files: new Map(), peak: 0, last: null };
    const entry = progressEntry(name);
    entry.count += 1;
    postProgressSoon();
    return run.then(
      (value) => {
        settleRead(name, false);
        return value;
      },
      (err) => {
        settleRead(name, true);
        throw err;
      }
    );
  }

  function settleRead(name, errored) {
    if (!episode) return;
    const entry = episode.files.get(name);
    if (!entry) return;
    entry.count = Math.max(0, entry.count - 1);
    if (errored) {
      episode = null;
      onProgress(null);
      return;
    }
    if (entry.count === 0) entry.done = true;
    let active = 0;
    for (const other of episode.files.values()) {
      if (other.count > 0) active += 1;
    }
    if (active === 0) {
      episode = null;
      onProgress(null);
      return;
    }
    postProgressSoon();
  }

  // The reader is made at the first need, so a wrong address is an answer of
  // the worker and not a crash at start. Its reads are watched, so the sums
  // of the progress know every file from its start to its end.
  let files = null;
  function reader() {
    if (!files) {
      const raw = createDataFiles({ fetch: fetchImpl, baseUrl, cache, onProgress: noteProgress });
      files = {
        loadIndex(signal) {
          return trackedRead('index.json', raw.loadIndex(signal));
        },
        getFile(name, signal) {
          return trackedRead(name, raw.getFile(name, signal));
        },
        getText(name, signal) {
          return trackedRead(name, raw.getText(name, signal));
        },
        getJson(name, signal) {
          return trackedRead(name, raw.getJson(name, signal));
        },
        getIndex() {
          return raw.getIndex();
        },
      };
    }
    return files;
  }

  // The index the tables belong to, and the tables themselves. When the
  // reader holds a newer index than the tables, the set moved on: every table
  // is dropped and loads again from the new index, so tables of two different
  // days never mix. A file whose name did not
  // change comes from the cache of the browser.
  let index = null;
  let tables = null;

  function tableSet() {
    if (!tables) {
      tables = {
        indexLoad: null,
        core: null,
        coreLoad: null,
        environment: null,
        environmentLoad: null,
        productRows: null,
        productsLoad: null,
        overviews: new Map(),
        lookup: null,
      };
    }
    return tables;
  }

  function syncGeneration() {
    const fresh = reader().getIndex();
    if (index !== null && fresh !== null && fresh !== index) {
      index = fresh; // the reader already checked the new index
      tables = null; // every table loads again from it
    }
  }

  // The index of the set: loaded once and held; a failed load is not
  // remembered, the next call tries again. Two calls at the same time load it
  // once.
  async function ensureIndex() {
    syncGeneration();
    if (index) return index;
    const set = tableSet();
    if (!set.indexLoad) {
      set.indexLoad = reader()
        .loadIndex()
        .then(
          (fresh) => {
            index = fresh;
            return fresh;
          },
          (err) => {
            set.indexLoad = null;
            if (err instanceof LocalError && err.code === ERROR_CODES.NOT_FOUND) {
              throw new WorkerError(503, 'no_data', 'No snapshot loaded yet.');
            }
            throw err;
          }
        );
    }
    return set.indexLoad;
  }

  // scores.bin, names.txt, names.bin, weakness.bin and kev.json: the tables
  // the ranking, the lookup and the detail read. They load together at the
  // first need, once, and stay while the set stands. A failed load is not
  // remembered: the next call tries again.
  async function coreTables() {
    const set = tableSet();
    if (set.core) return set.core;
    if (!set.coreLoad) {
      set.coreLoad = (async () => {
        const idx = await ensureIndex();
        const scoresName = uniqueName(idx, /^scores\.[0-9a-f]+\.bin$/);
        if (scoresName === null) {
          localFail(ERROR_CODES.NOT_FOUND, 'The data set holds no CVE table.');
        }
        const namesBinName = uniqueName(idx, /^names\.[0-9a-f]+\.bin$/);
        const namesTxtName = uniqueName(idx, /^names\.[0-9a-f]+\.txt$/);
        if (namesBinName === null || namesTxtName === null) {
          localFail(ERROR_CODES.NOT_FOUND, 'The data set holds no product names.');
        }
        const weaknessName = uniqueName(idx, /^weakness\.[0-9a-f]+\.bin$/);
        const kevName = uniqueName(idx, /^kev\.[0-9a-f]+\.json$/);
        const read = reader();
        const [scoresBytes, namesBinBytes, namesTxt, weaknessBytes, kevJson] =
          await Promise.all([
            read.getFile(scoresName),
            read.getFile(namesBinName),
            read.getText(namesTxtName),
            weaknessName === null ? Promise.resolve(null) : read.getFile(weaknessName),
            kevName === null ? Promise.resolve({}) : read.getJson(kevName),
          ]);
        return {
          scores: parseScores(scoresBytes),
          names: parseNames(namesBinBytes, parseNamesText(namesTxt)),
          weakness: weaknessBytes === null ? null : parseWeakness(weaknessBytes),
          kev: kevJson && typeof kevJson === 'object' && !Array.isArray(kevJson) ? kevJson : {},
        };
      })().then(
        (value) => {
          set.core = value;
          return value;
        },
        (err) => {
          set.coreLoad = null;
          throw err;
        }
      );
    }
    return set.coreLoad;
  }

  // The environment file: the knowledge, the deadline table and the version
  // forms. getEnvironment answers it; the lookup uses it when it is there.
  async function environmentData() {
    const set = tableSet();
    if (set.environment) return set.environment;
    if (!set.environmentLoad) {
      set.environmentLoad = (async () => {
        const idx = await ensureIndex();
        const name = uniqueName(idx, /^environment\.[0-9a-f]+\.json$/);
        if (name === null) {
          localFail(ERROR_CODES.NOT_FOUND, 'The data set holds no environment.');
        }
        return reader().getJson(name);
      })().then(
        (value) => {
          set.environment = value;
          return value;
        },
        (err) => {
          set.environmentLoad = null;
          throw err;
        }
      );
    }
    return set.environmentLoad;
  }

  // products.txt: the product names and their counts, read once.
  async function productNames() {
    const set = tableSet();
    if (set.productRows !== null) return set.productRows;
    if (!set.productsLoad) {
      set.productsLoad = (async () => {
        const idx = await ensureIndex();
        const name = uniqueName(idx, /^products\.[0-9a-f]+\.txt$/);
        if (name === null) {
          localFail(ERROR_CODES.NOT_FOUND, 'The data set holds no product list.');
        }
        return parseProductNames(await reader().getText(name));
      })().then(
        (value) => {
          set.productRows = value;
          return value;
        },
        (err) => {
          set.productsLoad = null;
          throw err;
        }
      );
    }
    return set.productsLoad;
  }

  // The thresholds a request asked for, with the defaults of the set filled
  // in for what it left out.
  function thresholdsOf(input, idx) {
    const base = {
      cvss_threshold: idx.defaults.cvss_threshold,
      epss_threshold: idx.defaults.epss_threshold,
    };
    if (!input || typeof input !== 'object') return base;
    return {
      cvss_threshold:
        input.cvss_threshold !== undefined ? input.cvss_threshold : base.cvss_threshold,
      epss_threshold:
        input.epss_threshold !== undefined ? input.epss_threshold : base.epss_threshold,
    };
  }

  function isStale(builtAt) {
    if (typeof builtAt !== 'string') return false;
    const time = Date.parse(builtAt);
    if (!Number.isFinite(time)) return false;
    return now() - time > STALE_MS;
  }

  // --- the eight functions ------------------------------------------

  async function handleGetHealth() {
    try {
      await ensureIndex();
    } catch (err) {
      // No data address or no files: the same network error the page client
      // throws (site/local.js).
      if (
        (err instanceof WorkerError && err.code === 'no_data') ||
        (err instanceof LocalError &&
          (err.code === ERROR_CODES.NETWORK || err.code === ERROR_CODES.NOT_FOUND))
      ) {
        throw new WorkerError(0, 'network', LOAD_FAILED_LINE);
      }
      throw err;
    }
    return { status: 'ok', refreshing: false };
  }

  async function handleGetMeta() {
    const idx = await ensureIndex();
    const counts = idx.counts || {};
    return {
      built_at: idx.built_at,
      epss_date: idx.epss_date,
      kev_version: idx.kev_version,
      cve_count: typeof counts.cves === 'number' ? counts.cves : null,
      stale: isStale(idx.built_at),
      refreshing: false,
      last_refresh_error: null,
      limits: { max_cves: idx.limits.max_cves },
      defaults: {
        cvss_threshold: idx.defaults.cvss_threshold,
        epss_threshold: idx.defaults.epss_threshold,
        cvss_version: idx.defaults.cvss_version,
      },
      notice: idx.notice,
    };
  }

  async function handleGetEnvironment() {
    await ensureIndex();
    return environmentData();
  }

  async function handleGetOverview(period) {
    if (!PERIODS.includes(period)) {
      throw new WorkerError(422, 'validation', 'period must be week, month or year');
    }
    await ensureIndex();
    const set = tableSet();
    const held = set.overviews.get(period);
    if (held) return held;
    const name = uniqueName(index, new RegExp('^overview-' + period + '\\.[0-9a-f]+\\.json$'));
    if (name === null) {
      throw new WorkerError(503, 'no_data', 'No snapshot for that period.');
    }
    const load = reader()
      .getJson(name)
      .then(
        (value) => {
          set.overviews.set(period, value);
          return value;
        },
        (err) => {
          set.overviews.delete(period);
          throw err;
        }
      );
    set.overviews.set(period, load);
    return load;
  }

  // The product search of the add box: the NVD product names of products.txt,
  // in the order of the library (product-names.js). The joined groups of the
  // environment file are handed to it: the names of one `same` group are one
  // hit, with the group's own count.
  async function handleGetProducts(q, limit) {
    const text = typeof q === 'string' ? q.trim() : '';
    if (text.length < 2 || text.length > 64) {
      throw new WorkerError(422, 'validation', "'q' must be 2 to 64 characters");
    }
    const max = Number.isInteger(limit) && limit >= 1 ? Math.min(limit, 50) : 20;
    let joined = null;
    try {
      joined = parseJoined(await environmentData());
    } catch (err) {
      // A set without the environment file searches without groups; every
      // other error, the wrong joined file included, stands.
      if (!(err instanceof LocalError) || err.code !== ERROR_CODES.NOT_FOUND) throw err;
    }
    return { products: searchProductNames(await productNames(), text, max, joined) };
  }

  async function handleScore(ids, thresholds) {
    const idx = await ensureIndex();
    const core = await coreTables();
    // The facts ride along (task 69): the flags are loaded with the scores, so
    // every list can show the "Public exploit" label without another download.
    return scoreList(core.scores, ids, {
      names: core.names,
      kev: core.kev,
      weakness: core.weakness,
      facts: true,
      thresholds: thresholdsOf(thresholds, idx),
      maxCves: idx.limits.max_cves,
      index: idx,
    });
  }

  async function handleLookup(systems, options) {
    const opts = options && typeof options === 'object' ? options : {};
    const idx = await ensureIndex();
    const core = await coreTables();
    let environment = null;
    try {
      environment = await environmentData();
    } catch (err) {
      // A set without the environment file answers lookups without version
      // forms; every other error stands.
      if (!(err instanceof LocalError) || err.code !== ERROR_CODES.NOT_FOUND) throw err;
    }
    const set = tableSet();
    if (!set.lookup) {
      set.lookup = createLookup({
        files: reader(),
        environment,
        table: core.scores,
        names: core.names,
        kev: core.kev,
        weakness: core.weakness,
      });
    }
    let answer;
    try {
      answer = await set.lookup.lookup(systems, {
        facts: opts.facts === true,
        thresholds: opts.thresholds ? thresholdsOf(opts.thresholds, idx) : null,
      });
    } catch (err) {
      // The lookup over its bounds: the contract names this one too_many_results.
      if (err instanceof LocalError && err.code === ERROR_CODES.TOO_MANY_CVES) {
        throw new WorkerError(422, 'too_many_results', err.message);
      }
      throw err;
    }
    // The count of CVEs a lookup cannot find is the count of the index.
    answer.meta.without_products =
      idx.counts && typeof idx.counts.without_products === 'number'
        ? idx.counts.without_products
        : null;
    return answer;
  }

  async function handleGetDetail(id, thresholds) {
    const idx = await ensureIndex();
    const core = await coreTables();
    // The facts ride along (task 69): the panel reads the "Public exploit"
    // fact from them, always, P1+ too.
    const detail = await getDetails(reader(), idx, core.scores, id, {
      thresholds: thresholds ? thresholdsOf(thresholds, idx) : null,
      facts: true,
      weakness: core.weakness,
    });
    if (detail === null) {
      throw new WorkerError(404, 'not_found', 'That CVE is not in the data.');
    }
    // The files do not hold modified, so the answer leaves it out.
    const { modified, ...rest } = detail;
    return rest;
  }

  const handlers = Object.freeze({
    getHealth: handleGetHealth,
    getMeta: handleGetMeta,
    getEnvironment: handleGetEnvironment,
    getOverview: handleGetOverview,
    getProducts: handleGetProducts,
    lookup: handleLookup,
    score: handleScore,
    getDetail: handleGetDetail,
  });

  /**
   * dispatch(fn, args) answers one function: the answer itself, or a
   * WorkerError (every error of the modules becomes one, with the status, the
   * code and the plain message of the wire). When the set changed while a call
   * ran, the call answers again from the new set, so an answer never mixes two
   * days.
   */
  async function dispatch(fn, args) {
    if (typeof fn !== 'string' || !Object.prototype.hasOwnProperty.call(handlers, fn)) {
      throw new WorkerError(422, 'validation', 'That is not a request of this worker.');
    }
    syncGeneration();
    for (let attempt = 0; ; attempt += 1) {
      let value;
      try {
        value = await handlers[fn](...(Array.isArray(args) ? args : []));
      } catch (err) {
        const wire = toWireError(err);
        throw new WorkerError(wire.status, wire.code, wire.message);
      }
      // The index the tables belong to and the index the reader holds must be
      // the same one; when they differ the set changed during the call.
      if (index !== null && reader().getIndex() !== index) {
        if (attempt >= 2) {
          throw new WorkerError(500, 'internal', 'The data set keeps changing.');
        }
        syncGeneration();
        continue;
      }
      return value;
    }
  }

  return { dispatch };
}

// --- the module worker itself ------------------------------------------
//
// It runs only in a worker scope (never in a test, which imports this file
// from node). The data address comes from its own URL (?base=...), which
// site/local.js puts there.

const isWorkerScope =
  typeof WorkerGlobalScope !== 'undefined' &&
  typeof self !== 'undefined' &&
  typeof self.postMessage === 'function';

if (isWorkerScope) {
  let base = null;
  try {
    base = new URL(self.location.href).searchParams.get('base');
  } catch {
    base = null;
  }
  const core = createWorker({
    baseUrl: base,
    onProgress: (progress) => {
      // The page watches the one load: {progress: {loaded, total, files}} at
      // most every 100 ms, and {progress: null} when nothing loads any more.
      // These messages carry no id, so they never touch the answers of the
      // asks (site/local.js tells them from the answers).
      try {
        self.postMessage({ progress });
      } catch {
        // the page is gone; the progress is not worth a word
      }
    },
  });

  self.onmessage = (event) => {
    const message = event && event.data;
    if (!message || typeof message !== 'object') return;
    const { id, fn, args } = message;
    if (typeof id !== 'number' || typeof fn !== 'string') return;
    core
      .dispatch(fn, args)
      .then(
        (data) => {
          for (const wire of splitAnswer(id, data)) self.postMessage(wire);
        },
        (err) => {
          self.postMessage({ id, ok: false, error: toWireError(err) });
        }
      );
  };
}
