// The reader of the export: index.json first, then the files it names. The
// fetch, the base address and an optional cache come in as arguments, so the
// page and the tests each bring their own. Requests are GETs of index.json and
// of names from index.json, nothing else: no address ever holds a CVE id, a
// product, a version or a count (one test watches every request). A file with
// a wrong checksum or a wrong size is never used.

import { ERROR_CODES, fail, checkNotAborted, abortError } from './errors.js';

// A name in index.json is a plain relative file name: letters, digits, dot,
// underscore, slash and dash, starting with a letter or digit. Nothing else:
// no scheme, no host, no "..", no query, no fragment.
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._\/-]*$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

// No single file of the set is larger than this. The biggest today is
// scores.bin at under 7 MB; the cap is a guard against a wrong or hostile
// index, not a format limit.
const MAX_FILE_BYTES = 64 * 1024 * 1024;

// The wait before the one more ask of a file that did not load. It comes in
// as an option of createDataFiles (a number of milliseconds or a function), so
// the tests need no real second; the page waits about 800 ms.
const DEFAULT_RETRY_WAIT = 800;

// 429 and the 5xx answers are the host saying "not now": the next ask may go
// through. A 404 keeps its own way and is never asked again; a file with a
// wrong size or checksum is not asked again either (that is checked after the
// bytes arrive, in fetchChecked).
function retryableStatus(status) {
  return status === 429 || (status >= 500 && status <= 599);
}

function checkName(name) {
  if (typeof name !== 'string' || !NAME_RE.test(name) || name.includes('..')) {
    fail(ERROR_CODES.VALIDATION, 'That file name is not one of the set.');
  }
  return name;
}

/**
 * The shape of index.json: format 2, and every file with its size and its
 * full sha256. The reader reads format 2 only; any other format number is
 * refused with a plain sentence.
 */
function checkIndex(data, maxFileBytes) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    fail(ERROR_CODES.VALIDATION, 'The data index is not readable.');
  }
  if (data.format !== 2) {
    fail(
      ERROR_CODES.VALIDATION,
      'The data set is format ' + String(data.format) + '; the page reads format 2.'
    );
  }
  const files = data.files;
  if (!files || typeof files !== 'object' || Array.isArray(files)) {
    fail(ERROR_CODES.VALIDATION, 'The data index names no files.');
  }
  const checked = {};
  for (const [name, entry] of Object.entries(files)) {
    checkName(name);
    if (!entry || typeof entry !== 'object') {
      fail(ERROR_CODES.VALIDATION, 'The data index holds a file without its size.');
    }
    if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 0 || entry.bytes > maxFileBytes) {
      fail(ERROR_CODES.VALIDATION, 'The data index holds a wrong size.');
    }
    if (typeof entry.sha256 !== 'string' || !SHA256_RE.test(entry.sha256)) {
      fail(ERROR_CODES.VALIDATION, 'The data index holds a wrong checksum.');
    }
    checked[name] = { bytes: entry.bytes, sha256: entry.sha256 };
  }
  const limits = data.limits;
  if (
    !limits ||
    typeof limits !== 'object' ||
    !Number.isSafeInteger(limits.max_cves) ||
    limits.max_cves <= 0
  ) {
    fail(ERROR_CODES.VALIDATION, 'The data index holds a wrong limit.');
  }
  const defaults = data.defaults;
  if (
    !defaults ||
    typeof defaults !== 'object' ||
    typeof defaults.cvss_threshold !== 'number' ||
    !Number.isFinite(defaults.cvss_threshold) ||
    typeof defaults.epss_threshold !== 'number' ||
    !Number.isFinite(defaults.epss_threshold) ||
    typeof defaults.cvss_version !== 'number'
  ) {
    fail(ERROR_CODES.VALIDATION, 'The data index holds wrong defaults.');
  }
  return {
    format: data.format,
    built_at: typeof data.built_at === 'string' ? data.built_at : null,
    epss_date: typeof data.epss_date === 'string' ? data.epss_date : null,
    kev_version: typeof data.kev_version === 'string' ? data.kev_version : null,
    counts: data.counts && typeof data.counts === 'object' ? data.counts : null,
    defaults: {
      cvss_threshold: defaults.cvss_threshold,
      epss_threshold: defaults.epss_threshold,
      cvss_version: defaults.cvss_version,
    },
    limits: { max_cves: limits.max_cves },
    notice: typeof data.notice === 'string' ? data.notice : '',
    files: checked,
  };
}

/**
 * After a 404 the set may have been swapped: the new files stand beside the
 * old ones under new names (the name carries the hash of the content) and the
 * index is replaced last. The new name of a file is the one whose directory,
 * the text before the hash and the extension are the same. Returns null when
 * the new index holds none, and "many" when it holds more than one, which is
 * no honest answer.
 */
function replacementName(name, index) {
  const slash = name.lastIndexOf('/');
  const dir = slash === -1 ? '' : name.slice(0, slash + 1);
  const base = slash === -1 ? name : name.slice(slash + 1);
  const match = base.match(/^(.*?)([0-9a-f]{16})(\.[A-Za-z0-9]+)?$/);
  if (!match) return null;
  const [, stem, , extension = ''] = match;
  let found = null;
  let many = false;
  for (const other of Object.keys(index.files)) {
    if (!other.startsWith(dir)) continue;
    const otherBase = other.slice(dir.length);
    const otherMatch = otherBase.match(/^(.*?)([0-9a-f]{16})(\.[A-Za-z0-9]+)?$/);
    if (!otherMatch) continue;
    if (otherMatch[1] !== stem || (otherMatch[3] || '') !== extension) continue;
    if (found !== null) many = true;
    found = other;
  }
  if (many) return 'many';
  return found;
}

async function sha256Hex(bytes) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) fail(ERROR_CODES.INTERNAL, 'This browser cannot check a file checksum.');
  const digest = await subtle.digest('SHA-256', bytes);
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

// The gzip sidecar: the description keeps them beside every file over 1 KB and
// a server that serves them sends Content-Encoding: gzip, which fetch unpacks
// by itself. These bytes still arrive packed only when something in the middle
// did not; then the gzip magic (1f 8b) says so and DecompressionStream opens
// them. Nothing else is unpacked: the format itself is plain little endian.
//
// The unpacking reads the stream piece by piece and stops at the cap, as
// readCapped does for a plain body: a packed file that unpacks past
// the cap fails at the piece that passes it, so a gzip bomb can never fill the
// page's memory before its size is known.
async function maybeGunzip(bytes, maxFileBytes) {
  if (bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return bytes;
  if (typeof DecompressionStream !== 'function') {
    fail(ERROR_CODES.INTERNAL, 'This browser cannot unpack a packed data file.');
  }
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  const reader = stream.getReader();
  const chunks = [];
  let read = 0;
  for (;;) {
    let piece;
    try {
      const result = await reader.read();
      if (result.done) break;
      piece = result.value;
    } catch {
      // the stream broke: what came so far is all there is, and the size and
      // checksum checks below refuse it unless it is whole
      break;
    }
    read += piece.byteLength;
    if (read > maxFileBytes) {
      try {
        await reader.cancel();
      } catch {
        // the stream is already gone; the error below is the one that matters
      }
      fail(ERROR_CODES.VALIDATION, 'A data file is larger than the page allows.');
    }
    chunks.push(piece);
  }
  const out = new Uint8Array(read);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/**
 * createDataFiles({fetch, baseUrl, cache, onProgress}) builds the reader.
 * - fetch: the fetch to use; in the page the global fetch, in tests a fake.
 * - baseUrl: the address the set is served from, with or without a trailing
 *   slash. Every request goes to baseUrl plus index.json or a name from it.
 * - cache: an optional Map-like (get and set) that remembers verified files;
 *   a plain Map works. Cached bytes were checked once and never change, the
 *   name carries their hash.
 * - maxFileBytes: the largest file the reader takes; the default is the cap
 *   of the set (64 MB), a smaller one is for tests.
 * - retryWait: the wait before the one more ask of a file the server refused
 *   with a 429 or a 5xx answer, or that it could not reach. A number of
 *   milliseconds (the default is about 800) or a function the tests bring, so
 *   no real second passes. An abort during the wait ends at once with the
 *   abort error.
 * - onProgress: an optional function, called for every piece the reader reads
 *   of a file the index names: ({name, loaded, total}), where total is the
 *   unpacked size the index names (files[name].bytes). The reader gets the
 *   unpacked bytes too, when the server packs them; a piece is told against
 *   the unpacked total. index.json is not in the index, so it tells no
 *   pieces, and a cached file is never asked of the server, so it tells none.
 *
 * The reader gives:
 * - loadIndex(signal): reads and checks index.json, keeps it.
 * - getFile(name, signal): the checked bytes of a file the index names.
 * - getJson(name, signal) and getText(name, signal): the same, decoded.
 * A 404 reads index.json again once, takes the new name and tries once more;
 * then it is an error. An abort signal is passed to every fetch and honored.
 * A 429 or a 5xx answer, and a server that cannot be reached, are asked once
 * more after the wait; then the error of today. No file name is asked more
 * than twice in a row.
 */
export function createDataFiles({
  fetch: fetchImpl = globalThis.fetch,
  baseUrl,
  cache = null,
  maxFileBytes = MAX_FILE_BYTES,
  retryWait = DEFAULT_RETRY_WAIT,
  onProgress = null,
} = {}) {
  if (typeof fetchImpl !== 'function') fail(ERROR_CODES.VALIDATION, 'No fetch was given.');
  if (typeof baseUrl !== 'string' || baseUrl === '') {
    fail(ERROR_CODES.VALIDATION, 'No data address was given.');
  }
  if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes <= 0) {
    fail(ERROR_CODES.VALIDATION, 'The file cap is wrong.');
  }
  if (typeof retryWait === 'number') {
    if (!Number.isFinite(retryWait) || retryWait < 0) {
      fail(ERROR_CODES.VALIDATION, 'The retry wait is wrong.');
    }
  } else if (typeof retryWait !== 'function') {
    fail(ERROR_CODES.VALIDATION, 'The retry wait is wrong.');
  }
  if (onProgress !== null && typeof onProgress !== 'function') {
    fail(ERROR_CODES.VALIDATION, 'The progress listener is not a function.');
  }
  let trimmedBase = baseUrl;
  try {
    new URL(trimmedBase);
  } catch {
    fail(ERROR_CODES.VALIDATION, 'The data address is not an address.');
  }
  if (!trimmedBase.endsWith('/')) trimmedBase += '/';

  let index = null;
  // A name that 404d once and was found under a new name: remember the pair,
  // so the next ask goes straight to the new one.
  const renamed = new Map();

  function urlFor(name) {
    return new URL(name, trimmedBase).href;
  }

  // The wait before the one more ask. An abort during the wait ends at once
  // with the abort error, also when the wait itself never ends (the tests
  // bring one that does not).
  function waitBeforeRetry(signal) {
    const base =
      typeof retryWait === 'function'
        ? Promise.resolve(retryWait())
        : new Promise((resolve) => setTimeout(resolve, retryWait));
    if (!signal) return base;
    return new Promise((resolve, reject) => {
      const onAbort = () => reject(abortError());
      if (signal.aborted) {
        reject(abortError());
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
      base.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
    });
  }

  async function readBytes(url, signal, name) {
    checkNotAborted(signal);
    let res = null;
    // No file name is asked more than twice in a row: the first ask and,
    // after the wait, one more. The loop ends at the first answer that is
    // not a refusal to ask again.
    for (let asked = 0; ; asked += 1) {
      try {
        // The index keeps its name when the set changes, so the browser asks for
        // it each time; the old one from its cache would name files that are
        // gone. Every other name carries the hash of its content.
        const ask = { method: 'GET', signal };
        if (name === 'index.json') ask.cache = 'no-cache';
        res = await fetchImpl(url, ask);
      } catch (err) {
        if (err && err.name === 'AbortError') throw err;
        res = null; // the server could not be reached
      }
      checkNotAborted(signal);
      if (asked === 0 && (res === null || retryableStatus(res.status))) {
        await waitBeforeRetry(signal);
        continue;
      }
      if (res === null) fail(ERROR_CODES.NETWORK, 'Could not reach the data server.');
      if (res.status === 404) return null;
      if (!res.ok) fail(ERROR_CODES.NETWORK, 'The data server answered ' + res.status + '.');
      break;
    }
    // Lengths are checked before reading: when the server says the body is
    // already too large, nothing is pulled; and when it says nothing, the body
    // is still read a chunk at a time and stopped the moment it passes the cap,
    // so a wrong or hostile answer can never fill the page's memory.
    const declared = Number(res.headers && res.headers.get ? res.headers.get('content-length') : null);
    if (Number.isFinite(declared) && declared > maxFileBytes) {
      fail(ERROR_CODES.VALIDATION, 'A data file is larger than the page allows.');
    }
    // The size the index names, when the index holds this name: the pieces of
    // the progress are told against it. index.json is not in the index, so it
    // tells no pieces.
    const total = name !== undefined && index && index.files[name] ? index.files[name].bytes : null;
    return readCapped(res, maxFileBytes, signal, name, total);
  }

  // Reads the body chunk by chunk, stopping at maxBytes. A stream that ends
  // short simply ends; the caller's size check against the index is what
  // catches a cut file. Every piece goes to the progress listener, against
  // the unpacked size the index names, when both are known.
  async function readCapped(res, maxBytes, signal, name, total) {
    const tell = onProgress !== null && name !== undefined && total !== null;
    if (!res.body || typeof res.body.getReader !== 'function') {
      const buf = await res.arrayBuffer();
      if (buf.byteLength > maxBytes) {
        fail(ERROR_CODES.VALIDATION, 'A data file is larger than the page allows.');
      }
      const bytes = new Uint8Array(buf);
      if (tell) onProgress({ name, loaded: Math.min(bytes.byteLength, total), total });
      return bytes;
    }
    const reader = res.body.getReader();
    const chunks = [];
    let read = 0;
    for (;;) {
      checkNotAborted(signal);
      const { done, value } = await reader.read();
      if (done) break;
      // an abort that landed while the piece was on its way stops the read
      // before the piece is told, so no progress rides on a dead ask
      checkNotAborted(signal);
      read += value.byteLength;
      if (read > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // the stream is already gone; the error below is the one that matters
        }
        fail(ERROR_CODES.VALIDATION, 'A data file is larger than the page allows.');
      }
      if (tell) onProgress({ name, loaded: Math.min(read, total), total });
      chunks.push(value);
    }
    const out = new Uint8Array(read);
    let at = 0;
    for (const chunk of chunks) {
      out.set(chunk, at);
      at += chunk.byteLength;
    }
    return out;
  }

  async function loadIndex(signal) {
    checkNotAborted(signal);
    const bytes = await readBytes(urlFor('index.json'), signal, 'index.json');
    if (bytes === null) fail(ERROR_CODES.NOT_FOUND, 'The data index is not there.');
    let data;
    try {
      data = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      fail(ERROR_CODES.VALIDATION, 'The data index is not readable.');
    }
    index = checkIndex(data, maxFileBytes);
    return index;
  }

  async function fetchChecked(name, signal) {
    const entry = index.files[name];
    const bytes0 = await readBytes(urlFor(name), signal, name);
    if (bytes0 === null) return null;
    const bytes = await maybeGunzip(bytes0, maxFileBytes);
    if (bytes.byteLength !== entry.bytes) {
      fail(ERROR_CODES.VALIDATION, 'A data file is the wrong size.');
    }
    const hex = await sha256Hex(bytes);
    if (hex !== entry.sha256) {
      fail(ERROR_CODES.VALIDATION, 'A data file does not match its checksum.');
    }
    return bytes;
  }

  async function getFile(name, signal) {
    checkNotAborted(signal);
    checkName(name);
    if (!index) await loadIndex(signal);
    if (cache && typeof cache.get === 'function') {
      const seen = cache.get(name);
      if (seen instanceof Uint8Array) return seen;
    }
    const asked = renamed.get(name) || name;
    const entry = index.files[asked];
    if (!entry) {
      // The index in hand does not name it: the set may have moved on. Read
      // index.json again once and take the new name.
      const fresh = await loadIndex(signal);
      const found = replacementName(name, fresh);
      if (found === null) fail(ERROR_CODES.NOT_FOUND, 'That data file is not in the set.');
      if (found === 'many') {
        fail(ERROR_CODES.INTERNAL, 'The data set holds more than one file of that shape.');
      }
      renamed.set(name, found);
      const bytes = await fetchChecked(found, signal);
      if (bytes === null) fail(ERROR_CODES.NOT_FOUND, 'That data file is not in the set.');
      if (cache && typeof cache.set === 'function') cache.set(name, bytes);
      return bytes;
    }
    let bytes = await fetchChecked(asked, signal);
    if (bytes === null) {
      // A 404: read index.json again once, take the new name, try once more,
      // then an error.
      const fresh = await loadIndex(signal);
      const found = replacementName(asked, fresh);
      if (found === null) fail(ERROR_CODES.NOT_FOUND, 'That data file is not in the set.');
      if (found === 'many') {
        fail(ERROR_CODES.INTERNAL, 'The data set holds more than one file of that shape.');
      }
      renamed.set(name, found);
      bytes = await fetchChecked(found, signal);
      if (bytes === null) fail(ERROR_CODES.NOT_FOUND, 'That data file is not in the set.');
    }
    if (cache && typeof cache.set === 'function') cache.set(name, bytes);
    return bytes;
  }

  async function getText(name, signal) {
    const bytes = await getFile(name, signal);
    return new TextDecoder().decode(bytes);
  }

  async function getJson(name, signal) {
    const text = await getText(name, signal);
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      fail(ERROR_CODES.VALIDATION, 'A data file is not readable.');
    }
    if (!data || typeof data !== 'object') {
      fail(ERROR_CODES.VALIDATION, 'A data file is not readable.');
    }
    return data;
  }

  return {
    loadIndex,
    getFile,
    getText,
    getJson,
    /** The index in hand after the first load, or null. */
    getIndex() {
      return index;
    },
  };
}
