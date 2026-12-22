// Hand-made files for the local tests: a small valid scores.bin built from
// rows the test names, the same for weakness.bin, an index.json, gzip bytes,
// and the broken shapes the reader must refuse. Every builder writes the real
// format (little endian, the offsets table, the deltas), so a test can cut or
// wrong one byte and watch the error.

import path from 'node:path';
import fs from 'node:fs';

const SCORE_WIDTHS = [4, 4, 1, 2, 1, 2, 1]; // year, number, priority, cvss10, version, epss, flags

export async function sha256Hex(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

/**
 * buildScores(rows) gives a valid scores.bin. Each row is
 * {year, number, priority, cvss10, cvssVersion, epss10000, flags}; row 0
 * holds the absolute year and number, every other row the difference from the
 * row before, as the format says. options.write lets a test overwrite one
 * column value after the fact (the broken shapes).
 */
export function buildScores(rows, { mutate } = {}) {
  const count = rows.length;
  const headerSize = 12 + 8 * SCORE_WIDTHS.length;
  const perRow = SCORE_WIDTHS.reduce((a, b) => a + b, 0);
  const total = headerSize + count * perRow;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, 1, true);
  view.setUint32(4, count, true);
  view.setUint32(8, headerSize, true);
  // The columns stand one after another from the header on.
  let at = headerSize;
  const offsets = [];
  for (const width of SCORE_WIDTHS) {
    offsets.push([at, count * width]);
    at += count * width;
  }
  for (let i = 0; i < SCORE_WIDTHS.length; i++) {
    view.setUint32(12 + i * 8, offsets[i][0], true);
    view.setUint32(12 + i * 8 + 4, offsets[i][1], true);
  }
  let year = 0;
  let number = 0;
  for (let i = 0; i < count; i++) {
    const row = rows[i];
    const yearDelta = i === 0 ? row.year : row.year - year;
    const numberDelta = i === 0 ? row.number : row.number - number;
    year = row.year;
    number = row.number;
    const values = [yearDelta, numberDelta, row.priority, row.cvss10, row.cvssVersion, row.epss10000, row.flags];
    for (let c = 0; c < SCORE_WIDTHS.length; c++) {
      const offset = offsets[c][0] + i * SCORE_WIDTHS[c];
      const width = SCORE_WIDTHS[c];
      if (width === 4) view.setInt32(offset, values[c], true);
      else if (width === 2) view.setUint16(offset, values[c], true);
      else view.setUint8(offset, values[c]);
    }
  }
  if (mutate) mutate(out, view, offsets);
  return out;
}

/** buildWeakness(numbers) gives a valid weakness.bin: one uint32 column. */
export function buildWeakness(numbers, { mutate } = {}) {
  const count = numbers.length;
  const headerSize = 20;
  const out = new Uint8Array(headerSize + count * 4);
  const view = new DataView(out.buffer);
  view.setUint32(0, 1, true);
  view.setUint32(4, count, true);
  view.setUint32(8, headerSize, true);
  view.setUint32(12, headerSize, true);
  view.setUint32(16, count * 4, true);
  for (let i = 0; i < count; i++) view.setUint32(headerSize + i * 4, numbers[i], true);
  if (mutate) mutate(out, view);
  return out;
}

/** buildIndex(files) gives an index.json of the shape the description shows. */
export function buildIndex(files, extra = {}) {
  const index = {
    format: 1,
    built_at: '2026-12-22T09:31:45Z',
    epss_date: '2026-12-21',
    kev_version: '2026.12.18',
    counts: { cves: Object.keys(files).length, epss: 0, kev: 0, products: 0 },
    defaults: { cvss_threshold: 6.0, epss_threshold: 0.2, cvss_version: 3 },
    limits: { max_cves: 10000 },
    notice: 'test notice',
    files,
    ...extra,
  };
  return new TextEncoder().encode(JSON.stringify(index));
}

/** gzip(bytes) packs bytes the way the sidecars are packed. */
export async function gzip(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/**
 * memoryServer(contents) gives {fetch, seen, put, remove}: a fetch stand-in
 * over a Map of name to bytes. It serves index.json when the Map holds it
 * under that name and every other name the Map holds; anything else is a 404.
 * seen records every request as {url, method, signal?}.
 */
export function memoryServer(contents) {
  const files = new Map(contents);
  const seen = [];
  async function fetchImpl(url, init = {}) {
    seen.push({ url: String(url), method: init.method || 'GET' });
    if (init.signal && init.signal.aborted) {
      const err = new Error('The operation was aborted.');
      err.name = 'AbortError';
      throw err;
    }
    let pathname = null;
    try {
      pathname = decodeURIComponent(new URL(String(url)).pathname).replace(/^\/+/, '');
    } catch {
      pathname = null;
    }
    if (pathname === null || !files.has(pathname)) {
      return new Response(null, { status: 404 });
    }
    const bytes = files.get(pathname);
    return new Response(bytes, {
      headers: { 'content-type': 'application/octet-stream' },
    });
  }
  return {
    fetch: fetchImpl,
    seen,
    put(name, bytes) {
      files.set(name, bytes);
    },
    remove(name) {
      files.delete(name);
    },
    has(name) {
      return files.has(name);
    },
  };
}

/**
 * diskFetch(root) gives a fetch stand-in that reads the real export folder.
 * It never touches the network: every ask is a read of a file inside root,
 * and a name outside root or missing is a 404. seen records every request.
 */
export function diskFetch(root, { seen = [] } = {}) {
  return async function fetchImpl(url, init = {}) {
    seen.push({ url: String(url), method: init.method || 'GET' });
    let pathname;
    try {
      pathname = decodeURIComponent(new URL(String(url)).pathname).replace(/^\/+/, '');
    } catch {
      return new Response(null, { status: 404 });
    }
    const file = path.resolve(root, pathname);
    const inside = file === path.resolve(root) || file.startsWith(path.resolve(root) + path.sep);
    if (!inside) return new Response(null, { status: 404 });
    try {
      const buf = fs.readFileSync(file);
      return new Response(buf, { headers: { 'content-type': 'application/octet-stream' } });
    } catch {
      return new Response(null, { status: 404 });
    }
  };
}
