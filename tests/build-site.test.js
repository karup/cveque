// The folder of the public site: what goes in, and what is refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { assemble, problemsOf, verify, withCounter } from '../tools/build-site.mjs';

function withSet(files, run) {
  const root = mkdtempSync(path.join(os.tmpdir(), 'build-site-'));
  try {
    const data = path.join(root, 'data');
    for (const [name, text] of Object.entries(files)) {
      const file = path.join(data, name);
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, text);
    }
    return run(data, path.join(root, 'out'));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
const indexOf = (...names) => JSON.stringify({ files: Object.fromEntries(names.map((n) => [n, {}])) });

test('the packed bytes go up under the plain name, the index stays plain', () => {
  const index = indexOf('p/00.json', 'small.txt', 'cases.json');
  withSet(
    {
      'index.json': index,
      'index.json.gz': 'packed index',
      'p/00.json': 'plain',
      'p/00.json.gz': 'packed',
      'small.txt': 'small',
      'cases.json': 'cases',
      'p/old.json': 'of yesterday',
    },
    (data, out) => {
      assert.equal(assemble(data, out).files, 3);
      const read = (name) => readFileSync(path.join(out, name), 'utf8');
      assert.equal(read('data/index.json'), index);
      assert.equal(read('data/p/00.json'), 'packed');
      assert.equal(read('data/small.txt'), 'small');
      assert.ok(existsSync(path.join(out, 'index.html')));
      for (const name of ['cases.json', 'p/old.json', 'p/00.json.gz', 'index.json.gz']) {
        assert.equal(existsSync(path.join(out, 'data', name)), false, name);
      }
    }
  );
});

test('a name outside the set, a missing file and a folder in use are refused', () => {
  withSet({ 'index.json': indexOf('../evil.json'), 'x.json': 'x' }, (data, out) => {
    assert.throws(() => assemble(data, out), /outside the set/);
  });
  withSet({ 'index.json': indexOf('gone.json') }, (data, out) => {
    assert.throws(() => assemble(data, out));
  });
  withSet({ 'index.json': indexOf() }, (data) => {
    assert.throws(() => assemble(data, data), /already there/);
  });
});

test('half a source, a source without data and an empty first page are refused', () => {
  const index = {
    built_at: '2026-12-26T15:30:00Z',
    epss_date: '2026-12-26',
    counts: { cves: 453550, epss: 434025, kev: 1869 },
  };
  const sources = { sources: [{ id: 'nvd', status: 'ok' }, { id: 'osv', status: 'stale' }], not_loaded: 0 };
  const week = { total: 10, first: [] };
  assert.deepEqual(problemsOf(index, sources, week), []);
  const first = (i, s, w) => problemsOf(i, s, w).join(' ');
  assert.match(first({ ...index, counts: { ...index.counts, kev: 3 } }, sources, week), /Only 3 kev/);
  assert.match(first({ ...index, counts: undefined }, sources, week), /undefined cves/);
  assert.match(first({ ...index, epss_date: '2026-12-01' }, sources, week), /EPSS scores are of 2026-12-01/);
  assert.match(first({ ...index, epss_date: null }, sources, week), /EPSS/);
  const down = { sources: [{ id: 'osv', status: 'no_data' }], not_loaded: 0 };
  assert.match(first(index, down, week), /osv has no data/);
  assert.match(first(index, { ...sources, not_loaded: 1 }, week), /did not load/);
  assert.match(first(index, null, week), /names no sources/);
  assert.match(first(index, sources, { total: 0, first: [] }), /no CVEs/);
});

test('a folder whose index the page cannot read is refused', async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'build-site-'));
  try {
    mkdirSync(path.join(root, 'data'));
    writeFileSync(path.join(root, 'data', 'index.json'), JSON.stringify({ format: 99, files: {} }));
    await assert.rejects(verify(root), /format 99/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('only a build that names a counter has one, in the head and in the policy', () => {
  const plain = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  assert.ok(!plain.includes('goatcounter'), 'the page of the repo counts nothing');
  withSet({ 'index.json': indexOf() }, (data, out) => {
    assemble(data, out);
    assert.equal(readFileSync(path.join(out, 'index.html'), 'utf8'), plain);
  });
  withSet({ 'index.json': indexOf() }, (data, out) => {
    assemble(data, out, 'some-site');
    const built = readFileSync(path.join(out, 'index.html'), 'utf8');
    assert.ok(built.includes(`img-src 'self' https://some-site.goatcounter.com/count;`));
    assert.ok(built.includes('<meta name="visit-counter" content="https://some-site.goatcounter.com/count">'));
    // nothing else of the policy opens
    assert.ok(built.includes(`script-src 'self';`));
    assert.equal(built.split('goatcounter').length, 3);
  });
  for (const bad of ['a.b', 'A', 'x"y', 'https://x', '-a', 'a b']) assert.throws(() => withCounter(plain, bad), /not the name/);
  assert.throws(() => withCounter('<head></head>', 'some-site'), /no place/);
});
