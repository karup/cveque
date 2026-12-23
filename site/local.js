// The local API: the same functions, parameters, answers and errors as the
// old server client, worked out in a module worker from the export files of
// the site. This file only sends messages: no fetch, no parsing of the data,
// no rules. The worker is site/local/worker.js, which starts from a file of
// the site (script-src 'self', no blob, no eval).
//
// getSources and the metrics of lookup are not here: the page does not use
// them any more.

import { ApiError, LOAD_FAILED_LINE } from './local/errors.js';
import { chunk } from './logic.js';

const EMPTY_SUMMARY = Object.freeze({
  submitted: 0,
  'P1+': 0,
  P1: 0,
  P2: 0,
  P3: 0,
  P4: 0,
  Unscored: 0,
});

function abortError() {
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  return err;
}

// The worker of the page: a file of the site, with the data address in its
// URL. makeWorker can be named for a test; it gets {baseUrl} and gives back a
// worker object: postMessage, addEventListener, removeEventListener,
// terminate.
function defaultMakeWorker({ baseUrl }) {
  const url = new URL('./local/worker.js', import.meta.url);
  url.searchParams.set('base', baseUrl);
  return new Worker(url, { type: 'module' });
}

/**
 * createLocalApi({baseUrl, makeWorker}) builds the local client. It answers
 * like createApi: the same functions, the same parameters, the same answers
 * and the same errors (ApiError with status and code).
 */
export function createLocalApi({ baseUrl, makeWorker } = {}) {
  if (typeof baseUrl !== 'string' || baseUrl === '') {
    throw new Error('createLocalApi needs the data address.');
  }
  const make = typeof makeWorker === 'function' ? makeWorker : defaultMakeWorker;
  // The data address may be a path of this page; the worker fetches it, so it
  // is made absolute here. A wrong address is refused by the worker.
  let base = baseUrl;
  const href = globalThis.location && globalThis.location.href;
  try {
    base = new URL(baseUrl, href).href;
  } catch {
    // not an address and not a path of this page: the worker will say so
  }

  let worker = null;
  let nextId = 1;
  const pending = new Map(); // id to the waiting call
  const progressListeners = new Set(); // the onProgress listeners of the page

  function onMessage(event) {
    const message = event && event.data;
    if (!message || typeof message !== 'object') return;
    if (Object.prototype.hasOwnProperty.call(message, 'progress')) {
      // A progress message of the load: no id, no call waits on it, so it
      // goes to the listeners of onProgress and nowhere else. It never
      // disturbs the answers of the asks.
      const value = message.progress;
      for (const listener of [...progressListeners]) listener(value);
      return;
    }
    const call = pending.get(message.id);
    if (!call) return; // an answer that was dropped or already answered
    if (message.ok === false) {
      const error = message.error && typeof message.error === 'object' ? message.error : {};
      const status = typeof error.status === 'number' ? error.status : 0;
      const code = typeof error.code === 'string' ? error.code : 'internal';
      const text = typeof error.message === 'string' ? error.message : 'The request failed.';
      call.finish(new ApiError(status, code, text));
      return;
    }
    if (message.part && typeof message.part === 'object') {
      // A big results list in parts: the answer shell first, the rows after.
      if (message.data !== null && message.data !== undefined && !call.shell) {
        call.shell = message.data;
      }
      const { total, index } = message.part;
      if (
        !Number.isSafeInteger(total) ||
        total < 1 ||
        !Number.isSafeInteger(index) ||
        index < 0 ||
        index >= total
      ) {
        call.finish(new ApiError(500, 'internal', 'The worker sent a wrong part.'));
        return;
      }
      if (!call.parts) call.parts = new Array(total);
      call.parts[index] = Array.isArray(message.rows) ? message.rows : [];
      call.received += 1;
      if (call.received < total) return;
      if (!call.shell) {
        call.finish(new ApiError(500, 'internal', 'The worker sent a part without its answer.'));
        return;
      }
      const results = [];
      for (const part of call.parts) results.push(...part);
      call.shell.results = results;
      call.finish(null, call.shell);
      return;
    }
    call.finish(null, message.data === undefined ? null : message.data);
  }

  function onMessageError() {
    // A message that cannot be cloned breaks the protocol: the worker is gone.
    stopWorker();
  }

  function onWorkerError() {
    stopWorker();
  }

  // A worker that dies gives one ApiError to all waiting calls; the next call
  // starts it again.
  function stopWorker() {
    const gone = worker;
    worker = null;
    if (gone) {
      gone.removeEventListener('message', onMessage);
      gone.removeEventListener('messageerror', onMessageError);
      gone.removeEventListener('error', onWorkerError);
      try {
        gone.terminate();
      } catch {
        // already gone
      }
    }
    const err = new ApiError(
      0,
      'network',
      'The local worker stopped. The next call starts it again.'
    );
    const waiting = [...pending.values()];
    pending.clear();
    for (const call of waiting) call.finish(err);
  }

  function ensureWorker() {
    if (worker) return worker;
    worker = make({ baseUrl: base });
    worker.addEventListener('message', onMessage);
    worker.addEventListener('messageerror', onMessageError);
    worker.addEventListener('error', onWorkerError);
    return worker;
  }

  function send(fn, args, signal) {
    if (signal && signal.aborted) return Promise.reject(abortError());
    return new Promise((resolve, reject) => {
      const id = nextId;
      nextId += 1;
      const call = {
        resolve,
        reject,
        shell: null,
        parts: null,
        received: 0,
        done: false,
        finish(err, value) {
          if (call.done) return;
          call.done = true;
          pending.delete(id);
          if (signal) signal.removeEventListener('abort', onAbort);
          if (err) reject(err);
          else resolve(value);
        },
      };
      const onAbort = () => {
        // The promise rejects at once; the answer of the worker is dropped.
        call.finish(abortError());
      };
      pending.set(id, call);
      if (signal) signal.addEventListener('abort', onAbort, { once: true });
      try {
        ensureWorker().postMessage({ id, fn, args });
      } catch {
        // The worker could not take the message: it is gone, the next call
        // starts it again.
        stopWorker();
        call.finish(new ApiError(0, 'network', LOAD_FAILED_LINE));
      }
    });
  }

  return {
    /**
     * {"status": "ok", "refreshing": false} while the data is there; with no
     * server or no files it throws the network error of today (task 42).
     */
    getHealth(signal) {
      return send('getHealth', [], signal);
    },

    getMeta(signal) {
      return send('getMeta', [], signal);
    },

    /** The environment: the knowledge, the deadline table and the parsers. */
    getEnvironment(signal) {
      return send('getEnvironment', [], signal);
    },

    /**
     * The newest CVEs, ranked, for the first page: period is week, month or
     * year. 503 no_data when the set has no snapshot for that period.
     */
    getOverview(period = 'week', { signal } = {}) {
      return send('getOverview', [period], signal);
    },

    /**
     * The product names of the set matching q, which must be 2 to 64
     * characters. At most limit of them come back, the best match first, as
     * the library orders them.
     */
    getProducts(q, { limit = 20, signal } = {}) {
      return send('getProducts', [q, limit], signal);
    },

    /**
     * Look up the CVEs of some systems. systems is [{ref, products, version}];
     * facts asks for the worked-out facts of every result; thresholds carries
     * the options of /score. At most 100 systems and 10 products per system in
     * one request; the caller splits larger drawings.
     */
    lookup(systems, { facts = true, thresholds, signal } = {}) {
      return send('lookup', [systems, { facts, thresholds: thresholds ?? null }], signal);
    },

    /**
     * Score ids. Above maxPerRequest the ids are sent as several messages and
     * the answers are merged in request order. thresholds carries
     * cvss_threshold and epss_threshold; the CVSS version is the one the files
     * hold per CVE, so it is not asked for.
     */
    async score(ids, thresholds, { maxPerRequest = 10000, signal } = {}) {
      const chunks = chunk(ids, maxPerRequest);
      if (chunks.length === 0) {
        return { meta: null, summary: { ...EMPTY_SUMMARY }, invalid: [], results: [] };
      }
      const parts = await Promise.all(
        chunks.map((part) => send('score', [part, thresholds ?? null], signal))
      );
      const summary = { ...EMPTY_SUMMARY };
      const results = [];
      const invalid = [];
      let meta = null;
      for (const part of parts) {
        meta = part.meta ?? meta;
        invalid.push(...(part.invalid ?? []));
        results.push(...(part.results ?? []));
        for (const key of Object.keys(summary)) {
          summary[key] += (part.summary && part.summary[key]) || 0;
        }
      }
      return { meta, summary, invalid, results };
    },

    /**
     * One CVE with description, published and the full CVSS. The thresholds go
     * with the request so the detail row matches the thresholds on screen.
     * modified is not in the files, so the answer leaves it out.
     */
    getDetail(id, thresholds, signal) {
      return send('getDetail', [id, thresholds ?? null], signal);
    },

    /**
     * onProgress(listener) watches the loads of the data files: the worker
     * tells {progress: {loaded, total, files}} at most every 100 ms while
     * files load, and {progress: null} when nothing is being loaded any more.
     * The listener gets that object, or null. Gives back a function that
     * takes the listener away. The progress messages carry no id and never
     * disturb the answers of the asks; with no progress there is no message,
     * so a worker that tells none leaves everything as it was.
     */
    onProgress(listener) {
      if (typeof listener !== 'function') {
        throw new Error('onProgress needs a listener function.');
      }
      progressListeners.add(listener);
      return () => {
        progressListeners.delete(listener);
      };
    },
  };
}
