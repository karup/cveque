import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { computeLayout } from '../site/env-page/layout.js';
import { fromFile } from '../site/env/files.js';
import { addSystem, connect, emptyDrawing } from '../site/env/graph.js';

// The example company, as the page loads it.
const example = fromFile(
  readFileSync(new URL('../site/env-page/example.json', import.meta.url), 'utf8')
).drawing;

// No two tiles closer than half of each plus the gap: the tiles (and the ring
// and name around them) do not overlap. Sizes per tile when the layout gives
// them (urgency and reach size each tile on its own).
function noOverlap(positions, size, label, sizes) {
  const entries = [...positions.entries()];
  const side = (id) => (sizes && sizes.get(id)) || size;
  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      const [ia, a] = entries[i];
      const [ib, b] = entries[j];
      const min = (side(ia) + side(ib)) / 2 + 18 - 0.5;
      const d = Math.hypot(a.x - b.x, a.y - b.y);
      assert.ok(d >= min, label + ': tiles ' + ia + ' and ' + ib + ' at ' + d.toFixed(1));
    }
  }
}

function inBounds(positions, size, width, height, label) {
  const mx = size / 2 + 6;
  const mtop = size / 2 + 6;
  const mbot = size / 2 + 22;
  for (const p of positions.values()) {
    assert.ok(p.x >= mx - 0.5 && p.y >= mtop - 0.5 && p.x <= width - mx + 0.5 && p.y <= height - mbot + 0.5, label + ': out of bounds');
  }
}

// A random drawing with a fixed seed, so the test is the same every run.
function randomDrawing(count, seed) {
  let s = seed;
  const rnd = () => {
    s = (s * 1103515245 + 12345) & 0x7fffffff;
    return s / 0x7fffffff;
  };
  let drawing = addSystem(emptyDrawing(), 'internet');
  const kinds = ['nginx', 'tomcat', 'wordpress', 'postgres', 'waf', 'firewall', 'signin', 'linux', 'backup'];
  for (let i = 0; i < count; i++) {
    const added = addSystem(drawing, kinds[Math.floor(rnd() * kinds.length)]);
    drawing = added;
    const id = drawing.systems[drawing.systems.length - 1].id;
    // hang it on a system that already exists, so it is reachable
    if (drawing.systems.length > 1) {
      const host = drawing.systems[Math.floor(rnd() * (drawing.systems.length - 1))];
      const linked = connect(drawing, host.id, id);
      if (linked.drawing) drawing = linked.drawing;
    }
  }
  return drawing;
}

test('the example has no overlapping tiles in any mode', () => {
  for (const mode of ['layers', 'reach', 'urgency']) {
    const { positions, size, sizes } = computeLayout(example, { mode, width: 1440, height: 900 });
    noOverlap(positions, size, mode, sizes);
    inBounds(positions, size, 1440, 900, mode);
  }
});

test('forty random drawings have no overlapping tiles', () => {
  for (let seed = 1; seed <= 40; seed++) {
    const drawing = randomDrawing(40, seed * 7919);
    for (const mode of ['layers', 'reach', 'urgency']) {
      const { positions, size, sizes } = computeLayout(drawing, { mode, width: 1440, height: 900 });
      assert.equal(positions.size, drawing.systems.length, 'seed ' + seed + ' ' + mode);
      noOverlap(positions, size, 'seed ' + seed + ' ' + mode, sizes);
    }
  }
});

test('forty systems fit at 1440 x 900 without scrolling', () => {
  const drawing = randomDrawing(40, 424242);
  const { positions, size } = computeLayout(drawing, { mode: 'layers', width: 1440, height: 900 });
  inBounds(positions, size, 1440, 900, 'layers');
  assert.ok(size >= 26, 'the tiles got smaller but stay readable: ' + size);
});

test('one system sits in the middle', () => {
  const drawing = addSystem(emptyDrawing(), 'internet');
  const { positions, size } = computeLayout(drawing, { mode: 'reach', width: 1440, height: 900 });
  assert.equal(positions.size, 1);
  const [p] = [...positions.values()];
  assert.ok(Math.abs(p.x - 720) < 1 && Math.abs(p.y - 450) < 1);
  assert.ok(size > 0);
});

test('only guards keep their rings apart', () => {
  let drawing = addSystem(emptyDrawing(), 'internet');
  const id = drawing.systems[0].id;
  for (const kind of ['waf', 'firewall', 'signin']) {
    const added = addSystem(drawing, kind);
    drawing = added;
    drawing = connect(drawing, id, drawing.systems[drawing.systems.length - 1].id).drawing;
  }
  const { positions, size, sizes } = computeLayout(drawing, { mode: 'reach', width: 1024, height: 768 });
  noOverlap(positions, size, 'guards', sizes);
  inBounds(positions, size, 1024, 768, 'guards');
});

test('the same drawing always gives the same picture', () => {
  const drawing = randomDrawing(12, 99);
  for (const mode of ['layers', 'reach', 'urgency']) {
    const a = computeLayout(drawing, { mode, width: 1200, height: 800 });
    const b = computeLayout(drawing, { mode, width: 1200, height: 800 });
    assert.deepEqual([...a.positions.entries()], [...b.positions.entries()], mode);
  }
});

test('a connection that would make a loop is refused with a reason', () => {
  let drawing = addSystem(emptyDrawing(), 'internet');
  const net = drawing.systems[0].id;
  const a = addSystem(drawing, 'nginx');
  drawing = a;
  const aId = drawing.systems[1].id;
  const b = addSystem(drawing, 'tomcat');
  drawing = b;
  const bId = drawing.systems[2].id;
  drawing = connect(drawing, net, aId).drawing;
  drawing = connect(drawing, aId, bId).drawing;
  // b already reaches back through a, so connecting b to a would loop
  const refused = connect(drawing, bId, aId);
  assert.equal(refused.drawing, null);
  assert.match(refused.reason, /loop/i);
});
