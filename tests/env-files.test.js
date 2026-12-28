import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  MAX_CONNECTIONS,
  MAX_FILE_LENGTH,
  MAX_NAME,
  MAX_SYSTEMS,
  environmentFileName,
  fromFile,
  readCompose,
  toFile,
} from '../site/env/files.js';
import { makeKnowledge } from '../site/env/knowledge.js';
import {
  addSystem,
  addRepoSystem,
  connect,
  emptyDrawing,
  emptyRepo,
  setProducts,
  setRepoCheck,
  setTags,
  MAX_REPO_SYSTEMS,
  MAX_REPO_CVES,
} from '../site/env/graph.js';
import {
  buildSample,
  loadEnvironment,
} from './fixtures/sample-environment.js';

const knowledge = makeKnowledge(loadEnvironment());

// A file row, with the fields a saved drawing has.
function row(id, uses = []) {
  return { id, kind: 'server', name: id, version: null, uses };
}

function file(systems, extra = {}) {
  return JSON.stringify({
    format: 'cve-prioritizer-environment',
    version: 1,
    ...extra,
    systems,
  });
}

test('readCompose reads services, images, versions, deps and ports', () => {
  const text = [
    'services:',
    '  web:',
    '    image: nginx:1.25-alpine',
    '    ports:',
    '      - "80:80"',
    '    depends_on:',
    '      - db',
    '      - cache',
    '  db:',
    '    image: bitnami/postgresql:16',
    '  cache:',
    '    image: localhost:5000/redis:7',
  ].join('\n');
  const { drawing, notes } = readCompose(text, knowledge);
  assert.deepEqual(notes, []);
  const net = drawing.systems.find((s) => s.kind === 'internet');
  const web = drawing.systems.find((s) => s.kind === 'nginx');
  const db = drawing.systems.find((s) => s.kind === 'postgres');
  const cache = drawing.systems.find((s) => s.kind === 'redis');
  assert.ok(net && web && db && cache);
  assert.equal(web.name, 'nginx'); // the product name, not the service name
  assert.equal(web.version, '1.25'); // the version comes from the tag, a version only
  assert.equal(db.version, '16');
  assert.equal(cache.version, '7'); // the registry port is no tag
  assert.ok(net.uses.includes(web.id)); // the port faces the internet
  assert.ok(!net.uses.includes(db.id)); // no ports, no connection
  assert.ok(web.uses.includes(db.id)); // depends_on, as a list
  assert.ok(web.uses.includes(cache.id));
  // The alpine in the tag goes underneath the service.
  const alpine = drawing.systems.find((s) => s.kind === 'alpine');
  assert.ok(alpine);
  assert.ok(web.uses.includes(alpine.id));
});

test('readCompose names the product and puts the distribution underneath', () => {
  const text = 'services:\n  proxy:\n    image: haproxy:3-alpine\n';
  const { drawing } = readCompose(text, knowledge);
  const proxy = drawing.systems.find((s) => s.kind === 'haproxy');
  assert.ok(proxy, 'the service is the HAProxy, not the Alpine');
  assert.equal(proxy.name, 'HAProxy');
  assert.equal(proxy.version, '3');
  const alpine = drawing.systems.find((s) => s.kind === 'alpine');
  assert.ok(alpine);
  assert.ok(proxy.uses.includes(alpine.id)); // Alpine below, not as the service
});

test('readCompose keeps an unknown image as an unknown kind', () => {
  const text = 'services:\n  app:\n    image: ealen/echo-server\n';
  const { drawing } = readCompose(text, knowledge);
  const app = drawing.systems.find((s) => s.kind === 'box');
  assert.ok(app);
  assert.equal(app.name, 'app'); // named after the service
  assert.equal(app.version, null);
});

test('readCompose takes a digest as no version', () => {
  const text = 'services:\n  db:\n    image: postgres@sha256:abc123\n';
  const { drawing } = readCompose(text, knowledge);
  const db = drawing.systems.find((s) => s.kind === 'postgres');
  assert.ok(db);
  assert.equal(db.version, null);
});

test('the version from a tag is a version', () => {
  const cases = [
    ['nginx:1.25-alpine', 'nginx', '1.25'],
    ['haproxy:3-alpine', 'haproxy', '3'],
    ['nginx:v2.3.1', 'nginx', '2.3.1'],
    ['postgres:8.0.36-debian', 'postgres', '8.0.36'],
    ['openssl:1.1.1k', 'openssl', '1.1.1k'],
    ['nginx:latest', 'nginx', null],
    ['nginx:alpine', 'nginx', null],
    ['nginx:stable', 'nginx', null],
    ['bitnami/postgresql:16', 'postgres', '16'],
  ];
  for (const [image, kind, version] of cases) {
    const { drawing } = readCompose(`services:\n  web:\n    image: ${image}\n`, knowledge);
    const system = drawing.systems.find((s) => s.kind === kind);
    assert.ok(system, image);
    assert.equal(system.version, version, image);
  }
});

test('a distribution takes its version when the tag has one', () => {
  const { drawing } = readCompose('services:\n  web:\n    image: nginx:1.25-alpine3.19\n', knowledge);
  const web = drawing.systems.find((s) => s.kind === 'nginx');
  const alpine = drawing.systems.find((s) => s.kind === 'alpine');
  assert.equal(web.version, '1.25');
  assert.ok(alpine);
  assert.equal(alpine.version, '3.19'); // Alpine 3.19 goes below
});

test('a distribution goes below only when the data knows that word', () => {
  const known = readCompose('services:\n  web:\n    image: python:3.12-bookworm\n', knowledge);
  const debian = known.drawing.systems.find((s) => s.kind === 'debian');
  assert.ok(debian, 'bookworm is a Debian image the data knows');
  assert.equal(debian.version, null); // the tag gives Debian no version
  const unknown = readCompose('services:\n  web:\n    image: python:3.12-focal\n', knowledge);
  assert.ok(!unknown.drawing.systems.some((s) => s.kind === 'debian'));
});

test('readCompose reads depends_on as a map too', () => {
  const text = [
    'services:',
    '  web:',
    '    image: nginx',
    '    depends_on:',
    '      db:',
    '        condition: service_started',
    '      cache:',
    '        condition: service_started',
    '  db:',
    '    image: postgres',
    '  cache:',
    '    image: redis',
  ].join('\n');
  const { drawing } = readCompose(text, knowledge);
  const web = drawing.systems.find((s) => s.kind === 'nginx');
  const db = drawing.systems.find((s) => s.kind === 'postgres');
  const cache = drawing.systems.find((s) => s.kind === 'redis');
  assert.ok(web.uses.includes(db.id));
  assert.ok(web.uses.includes(cache.id));
});

test('readCompose handles Windows line ends and comments', () => {
  const lf = 'services:\n  web:\n    image: nginx\n';
  const crlf =
    'services:\r\n  # a whole-line comment\r\n  web: # an inline one\r\n    image: nginx # behind it\r\n';
  const a = readCompose(lf, knowledge);
  const b = readCompose(crlf, knowledge);
  assert.deepEqual(
    b.drawing.systems.map((s) => [s.kind, s.name, s.version]),
    a.drawing.systems.map((s) => [s.kind, s.name, s.version])
  );
});

test('an image is the program its own name says, not one its name mentions', () => {
  const kindOf = (image) => readCompose(`services:\n  it:\n    image: ${image}\n`, knowledge).drawing.systems.find((s) => s.kind !== 'internet').kind;
  for (const image of ['nginx:1.25', 'nginxinc/nginx-unprivileged:1.25', 'localhost:5000/nginx:1.25', 'nginx@sha256:' + 'a'.repeat(64)]) {
    assert.equal(kindOf(image), 'nginx', image);
  }
  // other programs, with version numbers of their own: judged as the product
  // in their name they would look clean, or get advice that fits nothing
  for (const image of ['nginx/nginx-prometheus-exporter:1.1', 'jc21/nginx-proxy-manager:2.11', 'nginx.example.com/shop:2.0', 'acme/my-nginx:9.9', 'postgres-exporter:0.15']) {
    assert.equal(kindOf(image), 'box', image);
  }
});

test('readCompose says when a file holds no services', () => {
  const { drawing, notes } = readCompose('version: "3"\n', knowledge);
  assert.deepEqual(drawing.systems, []);
  assert.deepEqual(notes, ['No services found in that file']);
});

test('readCompose uses the limits of fromFile', () => {
  // Over 1 MiB of text: a short error, as fromFile gives.
  const big = 'x'.repeat(MAX_FILE_LENGTH + 1);
  assert.throws(() => readCompose(big, knowledge), /too large/);
  // Over 200 services: a short error.
  const many =
    'services:\n' +
    Array.from({ length: MAX_SYSTEMS + 1 }, (_, i) => `  s${i}:\n    image: nginx`).join('\n');
  assert.throws(() => readCompose(many, knowledge), /too many systems/);
  // A long service name is cut to 80, not refused.
  const longName =
    'services:\n  ' + 'n'.repeat(100) + ':\n    image: ealen/echo-server\n';
  const { drawing } = readCompose(longName, knowledge);
  const box = drawing.systems.find((s) => s.kind === 'box');
  assert.ok(box);
  assert.equal(box.name.length, MAX_NAME);
  // Over 2,000 connections: a note, and the rest are left out. A DAG, so
  // every dependency is a real connection: 64 services, each depending on
  // all the ones after it, is 2,016 connections.
  const names = Array.from({ length: 64 }, (_, i) => 's' + i);
  const lines = ['services:'];
  for (let i = 0; i < names.length; i += 1) {
    lines.push(`  ${names[i]}:`, '    image: redis', '    depends_on:');
    for (let j = i + 1; j < names.length; j += 1) lines.push(`      - ${names[j]}`);
  }
  const { drawing: wired, notes } = readCompose(lines.join('\n'), knowledge);
  assert.ok(notes.some((n) => n.includes('too many connections')));
  const used = wired.systems.reduce((sum, s) => sum + s.uses.length, 0);
  assert.ok(used <= MAX_CONNECTIONS, `the drawing holds ${used} connections`);
});

test('readCompose ignores a dependency the file does not hold', () => {
  const text = 'services:\n  web:\n    image: nginx\n    depends_on:\n      - ghost\n';
  const { drawing, notes } = readCompose(text, knowledge);
  const web = drawing.systems.find((s) => s.kind === 'nginx');
  assert.ok(web);
  assert.deepEqual(web.uses, []);
  assert.deepEqual(notes, []);
});

test('toFile writes the shape of a saved environment', () => {
  const { drawing } = buildSample();
  const saved = JSON.parse(toFile(drawing));
  assert.equal(saved.format, 'cveque-environment');
  assert.equal(saved.version, 1);
  // and what it writes is what it reads, old format name included
  const back = fromFile(toFile(drawing));
  assert.equal(back.drawing.systems.length, 15);
  const oldName = JSON.parse(toFile(drawing));
  oldName.format = 'cve-prioritizer-environment';
  assert.equal(fromFile(JSON.stringify(oldName)).drawing.systems.length, 15);
  assert.equal(saved.systems.length, 15);
  assert.deepEqual(Object.keys(saved.systems[0]), [
    'id',
    'kind',
    'name',
    'version',
    'products',
    'tags',
    'uses',
  ]);
});

test('fromFile(toFile(d)) gives d back', () => {
  const { drawing } = buildSample();
  const { drawing: back, notes } = fromFile(toFile(drawing));
  assert.deepEqual(back, drawing);
  assert.deepEqual(notes, []);
});

test('products ride along in a saved file, within the limits', () => {
  const { drawing, ids } = buildSample();
  const named = setProducts(drawing, ids.nginx, ['f5:nginx', 'f5:nginx_open_source']);
  assert.deepEqual(named.systems.find((s) => s.id === ids.nginx).products, [
    'f5:nginx',
    'f5:nginx_open_source',
  ]);
  const { drawing: back } = fromFile(toFile(named));
  assert.deepEqual(back.systems.find((s) => s.id === ids.nginx).products, [
    'f5:nginx',
    'f5:nginx_open_source',
  ]);
  // back to null takes the cpe list of the kind from the knowledge
  const cleared = setProducts(named, ids.nginx, null);
  assert.equal(cleared.systems.find((s) => s.id === ids.nginx).products, null);

  // the limits: at most 10 names, each up to 128 characters
  const ten = file([
    { ...row('t1'), products: Array.from({ length: 10 }, (_, i) => 'p' + i) },
  ]);
  assert.doesNotThrow(() => fromFile(ten));
  const longName = file([{ ...row('t1'), products: ['x'.repeat(128)] }]);
  assert.doesNotThrow(() => fromFile(longName));
  const tooMany = file([{ ...row('t1'), products: Array.from({ length: 11 }, (_, i) => 'p' + i) }]);
  assert.throws(() => fromFile(tooMany), /products of t1 are not valid/);
  const tooLong = file([{ ...row('t1'), products: ['x'.repeat(129)] }]);
  assert.throws(() => fromFile(tooLong), /products of t1 are not valid/);
  const notAList = file([{ ...row('t1'), products: 'f5:nginx' }]);
  assert.throws(() => fromFile(notAList), /products of t1 are not valid/);
});

test('the reader’s own tags ride along in a saved file, within the limits', () => {
  const { drawing, ids } = buildSample();
  const tagged = setTags(drawing, ids.nginx, ['production', 'team blue']);
  assert.deepEqual(tagged.systems.find((s) => s.id === ids.nginx).tags, [
    'production',
    'team blue',
  ]);
  const { drawing: back } = fromFile(toFile(tagged));
  assert.deepEqual(back.systems.find((s) => s.id === ids.nginx).tags, [
    'production',
    'team blue',
  ]);
  // a system without tags saves as null and reads back as null
  assert.equal(fromFile(toFile(drawing)).drawing.systems.find((s) => s.id === ids.nginx).tags, null);

  // the limits: at most 8 tags, each up to 24 characters, none empty
  const eight = file([{ ...row('t1'), tags: Array.from({ length: 8 }, (_, i) => 't' + i) }]);
  assert.doesNotThrow(() => fromFile(eight));
  const atLimit = file([{ ...row('t1'), tags: ['x'.repeat(24)] }]);
  assert.doesNotThrow(() => fromFile(atLimit));
  const tooMany = file([{ ...row('t1'), tags: Array.from({ length: 9 }, (_, i) => 't' + i) }]);
  assert.throws(() => fromFile(tooMany), /tags of t1 are not valid/);
  const tooLong = file([{ ...row('t1'), tags: ['x'.repeat(25)] }]);
  assert.throws(() => fromFile(tooLong), /tags of t1 are not valid/);
  const empty = file([{ ...row('t1'), tags: ['  '] }]);
  assert.throws(() => fromFile(empty), /tags of t1 are not valid/);
  const notAList = file([{ ...row('t1'), tags: 'production' }]);
  assert.throws(() => fromFile(notAList), /tags of t1 are not valid/);
});

test('fromFile refuses files over the limits', () => {
  assert.throws(() => fromFile('x'.repeat(MAX_FILE_LENGTH + 1)), /too large/);
  const tooMany = [];
  for (let i = 1; i <= MAX_SYSTEMS + 1; i++) tooMany.push(row('t' + i));
  assert.throws(() => fromFile(file(tooMany)), /too many systems/);
  // 2000 connections is the limit: one over it, and the file is refused.
  const wired = [row('t1', Array.from({ length: MAX_CONNECTIONS + 1 }, (_, i) => 'ghost' + i))];
  assert.throws(() => fromFile(file(wired)), /too many connections/);
  const longName = file([row('t1'), { ...row('t2'), name: 'n'.repeat(MAX_NAME + 1) }]);
  assert.throws(() => fromFile(longName), /too long/);
  // The limits themselves are fine.
  const atLimit = [];
  for (let i = 1; i <= MAX_SYSTEMS; i++) atLimit.push(row('t' + i));
  assert.doesNotThrow(() => fromFile(file(atLimit)));
  const nameAtLimit = file([{ ...row('t1'), name: 'n'.repeat(MAX_NAME) }]);
  assert.doesNotThrow(() => fromFile(nameAtLimit));
});

test('fromFile ignores unknown fields and keeps unknown kinds', () => {
  const text = file(
    [
      { id: 't1', kind: 'mystery', name: 'Thing', version: '1', uses: [], extra: { a: 1 } },
      { id: 't2', kind: 'nginx', name: 'Web', version: null, uses: ['t1'], other: 'x' },
    ],
    { note: 'from some other tool' }
  );
  const { drawing, notes } = fromFile(text);
  assert.deepEqual(notes, []);
  assert.equal(drawing.systems[0].kind, 'mystery'); // unknown kinds kept
  assert.deepEqual(Object.keys(drawing.systems[0]), [
    'id',
    'kind',
    'name',
    'version',
    'products',
    'tags',
    'uses',
  ]);
  assert.equal(drawing.systems[0].products, null); // an old file without it is fine
  assert.equal(drawing.systems[0].tags, null); // an old file without tags is fine
  assert.deepEqual(drawing.systems[1].uses, ['t1']);
  assert.equal(drawing.systems[0].version, '1');
});

test('fromFile removes loops and dangling connections and says so', () => {
  const text = file([
    row('t1', ['t2', 'ghost']),
    row('t2', ['t3']),
    row('t3', ['t1']), // would make a loop
    row('t4', ['t4']), // itself
  ]);
  const { drawing, notes } = fromFile(text);
  assert.deepEqual(drawing.systems[0].uses, ['t2']); // the ghost is gone
  assert.deepEqual(drawing.systems[1].uses, ['t3']);
  assert.deepEqual(drawing.systems[2].uses, []); // the loop is gone
  assert.deepEqual(drawing.systems[3].uses, []); // itself is gone
  assert.equal(notes.length, 3);
  assert.ok(notes.some((n) => n.includes('ghost')));
  assert.ok(notes.some((n) => n.includes('loop')));
  assert.ok(notes.some((n) => n.includes('itself')));
});

test('fromFile refuses __proto__ as an id and keeps the prototype clean', () => {
  const evil =
    '{"format":"cve-prioritizer-environment","version":1,' +
    '"__proto__":{"polluted":true},' +
    '"systems":[{"id":"__proto__","kind":"nginx","name":"x","version":null,"uses":[]}]}';
  assert.throws(() => fromFile(evil), /no valid id/);
  assert.equal({}.polluted, undefined);
  // A __proto__ key inside a row is an unknown field: ignored.
  const quiet =
    '{"format":"cve-prioritizer-environment","version":1,' +
    '"systems":[{"id":"t1","kind":"nginx","name":"x","version":null,"uses":[],' +
    '"__proto__":{"polluted":true}}]}';
  const { drawing } = fromFile(quiet);
  assert.equal(drawing.systems.length, 1);
  assert.equal({}.polluted, undefined);
});

test('fromFile refuses twice the same id', () => {
  const text = file([row('t1'), row('t1')]);
  assert.throws(() => fromFile(text), /share an id/);
});

test('fromFile limits id, kind and version to 64 characters', () => {
  const tooLongId = file([{ id: 'x'.repeat(65), kind: 'nginx', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(tooLongId), /too long/);
  const tooLongKind = file([{ id: 't1', kind: 'k'.repeat(65), name: 'x', uses: [] }]);
  assert.throws(() => fromFile(tooLongKind), /too long/);
  const tooLongVersion = file([
    { id: 't1', kind: 'nginx', name: 'x', version: 'v'.repeat(65), uses: [] },
  ]);
  assert.throws(() => fromFile(tooLongVersion), /too long/);
  // Exactly 64 is fine.
  const atLimit = file([
    { id: 'x'.repeat(64), kind: 'k'.repeat(64), name: 'x', version: 'v'.repeat(64), uses: [] },
  ]);
  assert.doesNotThrow(() => fromFile(atLimit));
});

test('fromFile keeps at most 20 notes, then says how many more', () => {
  const rows = [row('t1', Array.from({ length: 25 }, (_, i) => 'ghost' + i))];
  const { notes } = fromFile(file(rows));
  assert.equal(notes.length, 21); // 20 notes and one line about the rest
  assert.equal(notes[20], 'and 5 more');
  const few = fromFile(file([row('t1', ['ghost'])]));
  assert.equal(few.notes.length, 1); // under the cap: untouched
});

test('fromFile gives short sentences, never a stack', () => {
  const bad = [
    'not json at all',
    '{}',
    '[]',
    JSON.stringify({ format: 'some-other-format', version: 1, systems: [] }),
    JSON.stringify({ format: 'cve-prioritizer-environment', version: 2, systems: [] }),
    JSON.stringify({ format: 'cve-prioritizer-environment', version: 1, systems: {} }),
    file([null]),
    file([{ id: 't1', kind: 'nginx', name: 'x', uses: 'no' }]),
  ];
  for (const text of bad) {
    let error = null;
    try {
      fromFile(text);
    } catch (e) {
      error = e;
    }
    assert.ok(error, `no error for: ${text.slice(0, 40)}`);
    assert.ok(error instanceof Error);
    assert.ok(error.message.length <= 80, error.message);
    assert.ok(!error.message.includes('\n'), error.message);
    assert.ok(!/\bat\s+\w/.test(error.message), error.message); // no stack in the sentence
  }
});
test('readCompose keeps a release candidate and takes no date for a version', () => {
  const versionOf = (tag) =>
    readCompose(`services:\n  a:\n    image: nginx:${tag}\n`, knowledge).drawing.systems[1].version;
  assert.equal(versionOf('7.2-rc1'), '7.2-rc1');
  assert.equal(versionOf('3.0.0-beta.2-alpine'), '3.0.0-beta.2');
  assert.equal(versionOf('2024-05-01'), null);
  assert.equal(versionOf('20240501'), null);
  assert.equal(versionOf('1.25-alpine'), '1.25');
});

test('readCompose keeps two versions of a distribution apart', () => {
  const text = 'services:\n  a:\n    image: nginx:1.25-alpine3.19\n  b:\n    image: redis:7-alpine3.20\n  c:\n    image: python:3.12-alpine3.19\n';
  const { drawing } = readCompose(text, knowledge);
  const alpine = drawing.systems.filter((s) => s.kind === 'alpine');
  assert.deepEqual(alpine.map((s) => s.version), ['3.19', '3.20']);
});

test('the saved environment name carries the local day', () => {
  // the same local-evening date as the view name test: the UTC date can be
  // the next day, and the name carries the reader's own day
  const evening = new Date(2026, 11, 22, 23, 30);
  assert.equal(environmentFileName(evening), 'cveque-environment-2026-12-22.json');
  assert.equal(environmentFileName(new Date(2026, 0, 5, 8, 0)), 'cveque-environment-2026-01-05.json');
});

// --- the findings of the independent security review ---------------------

test('a compose line of a million spaces or hash marks is read in one walk', () => {
  // The old regex tried a match at every position of the line, so a line of
  // a million spaces was a million squared steps and froze the page. The
  // walk is one pass: both shapes cost a million steps, not a million
  // squared, and the file stays under the limit of readCompose.
  const big = MAX_FILE_LENGTH - 64;
  let began = performance.now();
  const spaces = readCompose('services:\n' + ' '.repeat(big), knowledge);
  let ms = performance.now() - began;
  assert.deepEqual(spaces.drawing.systems, [], 'a line of spaces holds no service');
  assert.ok(ms < 200, 'a line of a million spaces took ' + Math.round(ms) + 'ms');
  began = performance.now();
  const hashes = readCompose('#'.repeat(big), knowledge);
  ms = performance.now() - began;
  assert.deepEqual(hashes.drawing.systems, [], 'a line of hash marks holds no service');
  assert.ok(ms < 200, 'a line of a million hash marks took ' + Math.round(ms) + 'ms');
});

test('a # inside quotes is part of the value, a # after them is a comment', () => {
  // the walk respects quotes: a # inside "…" is not a comment
  const quoted = readCompose('services:\n  web:\n    image: "nginx # not a comment"\n', knowledge);
  const web = quoted.drawing.systems.find((s) => s.kind === 'nginx');
  assert.ok(web, 'the image is the nginx, the # and all');
  assert.equal(web.version, null);
  // a comment after a quoted value is cut, as before
  const after = readCompose('services:\n  web:\n    image: "nginx" # behind it\n', knowledge);
  const web2 = after.drawing.systems.find((s) => s.kind === 'nginx');
  assert.ok(web2);
  assert.equal(web2.version, null);
  // a # with no whitespace before it is no comment, as the old regex had it
  const tight = readCompose('services:\n  web:\n    image: nginx#tag\n', knowledge);
  const web3 = tight.drawing.systems.find((s) => s.kind === 'nginx');
  assert.ok(web3);
});

test('a saved drawing takes only safe ids and kinds', () => {
  // a built-in member name is plain text now: it passes the character set
  const builtins = file([
    { id: 'constructor', kind: 'toString', name: 'x', version: null, uses: [] },
    { id: 't2', kind: '__proto__', name: 'y', version: null, uses: [] },
  ]);
  const { drawing } = fromFile(builtins);
  assert.equal(drawing.systems[0].id, 'constructor');
  assert.equal(drawing.systems[0].kind, 'toString');
  assert.equal(drawing.systems[1].kind, '__proto__');
  // names outside [A-Za-z0-9_.:-] are refused
  const spaceId = file([{ id: 'a b', kind: 'nginx', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(spaceId), /no valid id/);
  const slashId = file([{ id: 'a/b', kind: 'nginx', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(slashId), /no valid id/);
  const spaceKind = file([{ id: 't1', kind: 'con structor', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(spaceKind), /no valid kind/);
  const bangKind = file([{ id: 't1', kind: 'nginx!', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(bangKind), /no valid kind/);
  // the character set takes 1 to 64 characters
  const atLimit = file([
    { id: 'x'.repeat(64), kind: 'k'.repeat(64), name: 'x', version: 'v'.repeat(64), uses: [] },
  ]);
  assert.doesNotThrow(() => fromFile(atLimit));
  const emptyId = file([{ id: '', kind: 'nginx', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(emptyId), /no valid id/);
  // __proto__ stays refused as an id, as it always was
  const proto = file([{ id: '__proto__', kind: 'nginx', name: 'x', uses: [] }]);
  assert.throws(() => fromFile(proto), /no valid id/);
});

test('a drawing with an unknown kind opens with a note', () => {
  const text = file([
    { id: 't1', kind: 'mystery', name: 'Thing', version: null, uses: [] },
    { id: 't2', kind: 'nginx', name: 'Web', version: null, uses: [] },
    { id: 't3', kind: 'internet', name: 'Internet', version: null, uses: [] },
  ]);
  // without the knowledge there is no note, as before
  const plain = fromFile(text);
  assert.deepEqual(plain.notes, []);
  assert.equal(plain.drawing.systems[0].kind, 'mystery');
  // with it, the unknown kind gets a note; the known kind and the reserved
  // kinds ("internet", "box") say nothing
  const told = fromFile(text, knowledge);
  assert.ok(told.notes.some((n) => n.includes('mystery')), told.notes.join('|'));
  assert.ok(!told.notes.some((n) => n.includes('Web')), 'a known kind says nothing');
  assert.ok(!told.notes.some((n) => n.includes('Internet')), 'the internet is reserved');
  // the built-in member names are unknown kinds too: a note, and the drawing
  // still opens
  const builtins = fromFile(
    file([{ id: 't1', kind: 'constructor', name: 'C', version: null, uses: [] }]),
    knowledge
  );
  assert.equal(builtins.drawing.systems[0].kind, 'constructor');
  assert.ok(builtins.notes.some((n) => n.includes('constructor')));
});

// --- the repo systems in files ---------------------------------------------

// A row with a repo, the shape a saved file holds.
function repoRow(id, repo) {
  return { ...row(id), repo };
}

// One checked repo, every field filled.
function checkedRepo(over = {}) {
  return {
    owner: 'pallets',
    name: 'flask',
    ref: null,
    checked: '2026-12-26T10:00:00.000Z',
    status: 'ok',
    notes: [],
    limitUntil: null,
    packages: 2,
    noVersion: 0,
    without: 0,
    harmful: [],
    step: null,
    cves: [['CVE-2021-44228', 'left-pad', '1.0.0', '2.0.0']],
    more: 0,
    ...over,
  };
}

test('a repo rides along in a saved file, and round-trips', () => {
  let d = addSystem(emptyDrawing(), 'internet', { name: 'Internet' });
  const added = addRepoSystem(d, { owner: 'pallets', name: 'flask', ref: null });
  const id = added.systems[added.systems.length - 1].id;
  d = connect(added, d.systems[0].id, id).drawing;
  const full = {
    ...emptyRepo('pallets', 'flask', null),
    checked: '2026-12-26T10:00:00.000Z',
    status: 'ok',
    notes: ['2 packages could not be checked'],
    packages: 5,
    noVersion: 1,
    without: 2,
    harmful: [{ name: 'virus', version: '1.2.3' }],
    step: { name: 'left-pad', version: '1.0.0', to: '2.0.0', clears: 3 },
    cves: [
      ['CVE-2021-44228', 'left-pad', '1.0.0', '2.0.0'],
      ['CVE-2024-54036', '', null, null], // a flaw of the project itself
    ],
  };
  d = setRepoCheck(d, id, full);
  const { drawing: back, notes } = fromFile(toFile(d));
  assert.deepEqual(back, d);
  assert.deepEqual(notes, []);
  // the repo stands after uses, in its own order
  const saved = JSON.parse(toFile(d));
  assert.deepEqual(Object.keys(saved.systems[1]), [
    'id',
    'kind',
    'name',
    'version',
    'products',
    'tags',
    'uses',
    'repo',
  ]);
  assert.deepEqual(Object.keys(saved.systems[1].repo), [
    'owner',
    'name',
    'ref',
    'checked',
    'status',
    'notes',
    'limitUntil',
    'packages',
    'noVersion',
    'without',
    'harmful',
    'step',
    'cves',
    'more',
  ]);
  // and a plain row reads back as a row without a repo key
  assert.equal('repo' in fromFile(toFile(d)).drawing.systems[0], false);
});

// --- task 114: the sure of a harmful package, the source of GitHub's list ----

test('the sure of a harmful package and the source of GitHub’s list ride along', () => {
  let d = addSystem(emptyDrawing(), 'internet', { name: 'Internet' });
  const added = addRepoSystem(d, { owner: 'pallets', name: 'flask', ref: null });
  const id = added.systems[added.systems.length - 1].id;
  d = setRepoCheck(added, id, {
    ...emptyRepo('pallets', 'flask', null),
    checked: '2026-12-26T10:00:00.000Z',
    status: 'ok',
    notes: [],
    packages: 2,
    noVersion: 0,
    without: 0,
    harmful: [
      { name: 'virus', version: '1.2.3', sure: true },
      { name: 'eslint-v7', version: '7.32.0', sure: false },
    ],
    step: null,
    cves: [],
    more: 0,
    source: 'github',
  });
  // the file writes only what is new: the sure as `false`, the source as the
  // text 'github'; a sure true stands as it always did, without a word
  const saved = JSON.parse(toFile(d));
  assert.deepEqual(saved.systems[1].repo.harmful, [
    { name: 'virus', version: '1.2.3' },
    { name: 'eslint-v7', version: '7.32.0', sure: false },
  ]);
  assert.equal(saved.systems[1].repo.source, 'github');
  // and it all comes back: the false stays, the first reads as sure (no word),
  // and the source stands
  const { drawing: back, notes } = fromFile(toFile(d));
  assert.deepEqual(notes, []);
  const repo = back.systems.find((s) => s.id === id).repo;
  assert.deepEqual(repo.harmful, [
    { name: 'virus', version: '1.2.3' },
    { name: 'eslint-v7', version: '7.32.0', sure: false },
  ]);
  assert.notEqual(repo.harmful[0].sure, false, 'a file without the sure reads as sure');
  assert.equal(repo.source, 'github');
});

test('an old file without the sure and the source reads as it always did', () => {
  // the shape a file held before task 114: no sure, no source
  const old = fromFile(file([repoRow('t1', checkedRepo({ harmful: [{ name: 'virus', version: '1.2.3' }] }))]));
  assert.deepEqual(old.notes, []);
  const repo = old.drawing.systems[0].repo;
  assert.deepEqual(repo.harmful, [{ name: 'virus', version: '1.2.3' }]);
  assert.notEqual(repo.harmful[0].sure, false, 'it reads as sure');
  assert.equal('source' in repo, false);
  // the source stands only as the text 'github'; anything else is dropped
  const mark = fromFile(file([repoRow('t1', checkedRepo({ source: 'github' }))]));
  assert.deepEqual(mark.notes, []);
  assert.equal(mark.drawing.systems[0].repo.source, 'github');
  const oddSource = fromFile(file([repoRow('t1', checkedRepo({ source: 'yes' }))]));
  assert.deepEqual(oddSource.notes, []);
  assert.equal('source' in oddSource.drawing.systems[0].repo, false);
  // a wrong sure is refused as the other fields are: the check stays not
  // checked yet, with a note
  const oddSure = fromFile(
    file([repoRow('t1', checkedRepo({ harmful: [{ name: 'v', version: '1', sure: 'false' }] }))])
  );
  assert.deepEqual(oddSure.drawing.systems[0].repo, emptyRepo('pallets', 'flask', null));
  assert.equal(oddSure.notes.length, 1);
  assert.ok(oddSure.notes[0].includes('not valid'), oddSure.notes[0]);
});

test('a drawing without repos writes as it always did, beside the example file', () => {
  const text = readFileSync(new URL('../site/env-page/example.json', import.meta.url), 'utf8');
  const { drawing } = fromFile(text);
  const saved = JSON.parse(toFile(drawing));
  const example = JSON.parse(text);
  assert.equal(saved.systems.length, example.systems.length);
  for (let i = 0; i < example.systems.length; i += 1) {
    const want = example.systems[i];
    const got = saved.systems[i];
    // no repo key, and the keys of a row as they have always been
    assert.equal('repo' in got, false);
    assert.deepEqual(Object.keys(got), ['id', 'kind', 'name', 'version', 'products', 'tags', 'uses']);
    assert.equal(got.id, want.id);
    assert.equal(got.kind, want.kind);
    assert.equal(got.name, want.name);
    assert.equal(got.version, want.version);
    assert.equal(got.products, want.products);
    assert.deepEqual(got.uses, want.uses);
    assert.equal(got.tags, null); // the example holds no tags
  }
});

test('an odd repo check leaves a note and the repo stays not checked yet', () => {
  const odd = [
    { status: 'finished' }, // a status checkRepos does not give
    { checked: 'yesterday' }, // not an ISO time
    { checked: 7 },
    { cves: [['CVE-21-44228', 'left-pad', '1.0.0', '2.0.0']] }, // a wrong CVE id
    { cves: [['cve-2021-44228', 'left-pad', '1.0.0', '2.0.0']] }, // lower case
    { cves: [['CVE-2021-44228', 'left-pad', '1.0.0']] }, // a row of three
    { packages: -1 }, // counts whole numbers from 0
    { packages: 1.5 },
    { without: null, more: 'x' },
    { notes: ['x'.repeat(201)] }, // texts at most 200 characters
    { notes: 'not a list' },
    { cves: [['CVE-2021-44228', 'p'.repeat(201), '1.0.0', null]] },
    { harmful: [{ name: 'v', version: 7 }] },
    { harmful: Array.from({ length: 101 }, () => ({ name: 'v', version: null })) },
    { step: { name: 'a', version: '1', to: '2', clears: -2 } },
    { limitUntil: 'soon' },
  ];
  for (const over of odd) {
    const { drawing, notes } = fromFile(file([repoRow('t1', checkedRepo(over))]));
    assert.deepEqual(
      drawing.systems[0].repo,
      emptyRepo('pallets', 'flask', null),
      JSON.stringify(over).slice(0, 60)
    );
    assert.equal(notes.length, 1, JSON.stringify(over).slice(0, 60));
    assert.ok(notes[0].includes('not valid'), notes[0]);
  }
  // the drawing still opens with the system in it
  const { drawing } = fromFile(file([repoRow('t1', checkedRepo({ status: 'finished' }))]));
  assert.equal(drawing.systems.length, 1);
  assert.equal(drawing.systems[0].kind, 'server');
});

test('fromFile refuses a repo with no valid address', () => {
  const bad = [
    { owner: 'pallet s' }, // a space
    { name: '..' },
    { name: 'flask.git' }, // the reader cuts the .git, so it gives another repo back
    { ref: 'v 1' }, // a space in the ref
    { ref: 'x'.repeat(201) }, // over 200
    { owner: '12', name: '2024' }, // digits on both sides are no repo
    { owner: 7 },
    { ref: 7 },
    { owner: '' },
  ];
  for (const over of bad) {
    assert.throws(
      () => fromFile(file([repoRow('t1', checkedRepo(over))])),
      /address/,
      JSON.stringify(over).slice(0, 60)
    );
  }
  // the repo itself must be an object
  assert.throws(() => fromFile(file([repoRow('t1', 'pallets/flask')])), /not valid/);
  assert.throws(() => fromFile(file([repoRow('t1', [])])), /not valid/);
  // a ref of text stands, and gives exactly that repo back
  const withRef = fromFile(file([repoRow('t1', checkedRepo({ ref: 'v1.2' }))]));
  assert.equal(withRef.drawing.systems[0].repo.ref, 'v1.2');
  assert.deepEqual(withRef.notes, []);
});

test('fromFile limits the repo systems', () => {
  const rows = [];
  for (let i = 0; i < MAX_REPO_SYSTEMS; i += 1) {
    rows.push(repoRow('t' + (i + 1), checkedRepo({ owner: 'o' + i })));
  }
  assert.doesNotThrow(() => fromFile(file(rows)));
  rows.push(repoRow('t' + (MAX_REPO_SYSTEMS + 1), checkedRepo({ owner: 'one-too-many' })));
  assert.throws(() => fromFile(file(rows)), /too many repos/);
  // two systems with the same repo, owner and name aside case
  const twice = file([
    repoRow('t1', checkedRepo()),
    repoRow('t2', checkedRepo({ owner: 'Pallets' })),
  ]);
  assert.throws(() => fromFile(twice), /share a repo/);
});

test('a package name with HTML stays text', () => {
  const repo = checkedRepo({
    cves: [['CVE-2021-44228', '<img src=x onerror=alert(1)>', '1.0.0', null]],
  });
  const { drawing, notes } = fromFile(file([repoRow('t1', repo)]));
  assert.deepEqual(notes, []);
  assert.deepEqual(drawing.systems[0].repo.cves, [
    ['CVE-2021-44228', '<img src=x onerror=alert(1)>', '1.0.0', null],
  ]);
});

test('names such as constructor stay plain text', () => {
  const repo = checkedRepo({
    owner: 'constructor',
    name: 'constructor',
    harmful: [{ name: 'constructor', version: 'constructor' }],
    cves: [['CVE-2021-44228', 'constructor', 'constructor', 'constructor']],
  });
  const { drawing, notes } = fromFile(file([repoRow('t1', repo)]));
  assert.deepEqual(notes, []);
  const system = drawing.systems[0];
  assert.equal(system.repo.owner, 'constructor');
  assert.equal(system.repo.name, 'constructor');
  assert.equal(system.repo.harmful[0].name, 'constructor');
  assert.equal(system.repo.cves[0][1], 'constructor');
  assert.equal({}.polluted, undefined);
  // a __proto__ key inside the repo is an unknown field: ignored
  const evil =
    '{"format":"cve-prioritizer-environment","version":1,"systems":[{"id":"t1",' +
    '"kind":"webapp","name":"x","version":null,"uses":[],' +
    '"repo":{"owner":"o","name":"n","ref":null,"status":"ok","checked":"2026-12-26T10:00:00Z","__proto__":{"polluted":true}}}]}';
  const read = fromFile(evil);
  assert.equal(read.drawing.systems[0].repo.owner, 'o');
  assert.equal(read.drawing.systems[0].repo.status, 'ok');
  assert.equal({}.polluted, undefined);
});

test('more than 5,000 CVE rows: the rest is counted in more', () => {
  const rows = [];
  for (let i = 0; i < MAX_REPO_CVES + 1; i += 1) {
    rows.push(['CVE-2024-' + String(i).padStart(4, '0'), 'p', '1.0.0', null]);
  }
  const { drawing, notes } = fromFile(file([repoRow('t1', checkedRepo({ cves: rows }))]));
  const repo = drawing.systems[0].repo;
  assert.equal(repo.cves.length, MAX_REPO_CVES);
  assert.equal(repo.more, 1);
  assert.ok(notes.some((n) => n.includes('more CVE rows')), notes.join('|'));
});

test('a file over the old 1 MiB limit still opens, up to 4 MiB', () => {
  // the limit moved: a file of over 1 MiB with an unknown field opens, and
  // over 4 MiB is still refused
  const padding = 'x'.repeat(1024 * 1024 + 1000);
  const text = file([{ ...row('t1'), extra: padding }]);
  assert.ok(text.length > 1024 * 1024);
  const { drawing } = fromFile(text);
  assert.equal(drawing.systems.length, 1);
  assert.throws(() => fromFile('x'.repeat(MAX_FILE_LENGTH + 1)), /too large/);
});

test('a repo with half a check stays "not checked yet", so it never looks clean', () => {
  const halves = [
    { checked: null }, // a status without a time
    { status: null }, // a time without a status
    { status: null, checked: null, cves: [['CVE-2021-44228', 'log4j', '2.14.0', null]] },
    { status: null, checked: null, cves: [], without: 2 },
  ];
  for (const half of halves) {
    const { drawing, notes } = fromFile(file([repoRow('t1', checkedRepo(half))]));
    assert.equal(notes.length, 1, JSON.stringify(half));
    assert.equal(drawing.systems[0].repo.status, null);
    assert.equal(drawing.systems[0].repo.checked, null);
    assert.deepEqual(drawing.systems[0].repo.cves, []);
  }
});
