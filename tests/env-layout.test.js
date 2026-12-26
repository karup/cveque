import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { computeLayout, narrowHeight } from '../site/env-page/layout.js';
import { tileLabel } from '../site/env-page/tiles.js';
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
  for (const mode of ['layers', 'urgency']) {
    const { positions, size, sizes } = computeLayout(example, { mode, width: 1440, height: 900 });
    noOverlap(positions, size, mode, sizes);
    inBounds(positions, size, 1440, 900, mode);
  }
});

test('forty random drawings have no overlapping tiles', () => {
  for (let seed = 1; seed <= 40; seed++) {
    const drawing = randomDrawing(40, seed * 7919);
    for (const mode of ['layers', 'urgency']) {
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
  const { positions, size } = computeLayout(drawing, { mode: 'urgency', width: 1440, height: 900 });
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
  const { positions, size, sizes } = computeLayout(drawing, { mode: 'layers', width: 1024, height: 768 });
  noOverlap(positions, size, 'guards', sizes);
  inBounds(positions, size, 1024, 768, 'guards');
});

test('the same drawing always gives the same picture', () => {
  const drawing = randomDrawing(12, 99);
  for (const mode of ['layers', 'urgency']) {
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

// The drawings the phone picture is checked with: the example, and random
// drawings of one, six, thirteen and forty systems (each with its internet).
function phoneDrawings() {
  return [
    [example, 'the example'],
    [randomDrawing(1, 11), 'one system'],
    [randomDrawing(6, 22), 'six systems'],
    [randomDrawing(13, 33), 'thirteen systems'],
    [randomDrawing(40, 44), 'forty systems'],
  ];
}

test('the phone picture fits 360 and 390: every tile inside, no two lying on another', () => {
  for (const width of [360, 390]) {
    for (const [drawing, name] of phoneDrawings()) {
      const height = narrowHeight(drawing, width);
      const { positions, size } = computeLayout(drawing, { mode: 'layers', width, height, narrow: true });
      assert.equal(positions.size, drawing.systems.length, name + ' at ' + width);
      inBounds(positions, size, width, height, name + ' at ' + width);
      // No two tiles closer than a tile and its name need: the name hangs
      // under the tile, cut at fourteen characters, and stands for about
      // 6.5 px per character at 12 px plus its padding. Side by side, the two
      // names must not touch; line by line, a tile must stand clear of the
      // name under the tile above it (19 px below the tile, one line of text).
      const labels = new Map(drawing.systems.map((s) => [s.id, s.name]));
      const need = (id) => Math.max(size, tileLabel(labels.get(id)).length * 6.5 + 8);
      const entries = [...positions.entries()];
      for (let i = 0; i < entries.length; i++) {
        for (let j = i + 1; j < entries.length; j++) {
          const [ia, a] = entries[i];
          const [ib, b] = entries[j];
          const dx = Math.abs(a.x - b.x);
          const dy = Math.abs(a.y - b.y);
          if (dy < size) {
            assert.ok(
              dx >= (need(ia) + need(ib)) / 2 - 0.5,
              name + ' at ' + width + ': the names of ' + ia + ' and ' + ib + ' stand at ' + dx.toFixed(1)
            );
          } else {
            assert.ok(
              dy >= size + 35 - 0.5,
              name + ' at ' + width + ': a tile lies on the name of ' + ia + ' or ' + ib
            );
          }
        }
      }
    }
  }
});

test('on the phone every tile keeps room for its name and its findings at both sides', () => {
  for (const width of [288, 328, 358, 440, 668]) {
    for (const [drawing, name] of phoneDrawings()) {
      const height = narrowHeight(drawing, width);
      const { positions } = computeLayout(drawing, { mode: 'layers', width, height, narrow: true });
      for (const [id, p] of positions) {
        assert.ok(p.x >= 49.9 && p.x <= width - 49.9, name + ' at ' + width + ': ' + id + ' stands at ' + p.x.toFixed(1));
      }
    }
  }
});

test('on a wide window a lone tile keeps clear of the floor label', () => {
  let drawing = emptyDrawing();
  for (let i = 0; i < 9; i++) drawing = addSystem(drawing, 'web-server', { name: 'S' + i });
  const ids = drawing.systems.map((s) => s.id);
  drawing = addSystem(drawing, 'database', { name: 'Base' });
  const base = drawing.systems[drawing.systems.length - 1];
  const first = computeLayout(drawing, { mode: 'layers', width: 900, height: 700 });
  const leftmost = ids.reduce((a, b) => (first.positions.get(a).x <= first.positions.get(b).x ? a : b));
  const linked = connect(drawing, leftmost, base.id).drawing;
  const { positions, size } = computeLayout(linked, { mode: 'layers', width: 900, height: 700 });
  assert.ok(positions.get(base.id).x - size / 2 >= 96 - 0.01, 'left edge ' + (positions.get(base.id).x - size / 2));
});

test('the height the phone picture needs is the height it lays out in', () => {
  for (const width of [360, 390]) {
    for (const [drawing, name] of phoneDrawings()) {
      const height = narrowHeight(drawing, width);
      const { positions, size } = computeLayout(drawing, { mode: 'layers', width, height, narrow: true });
      inBounds(positions, size, width, height, name + ' at ' + width);
      // The lines the tiles stand in, one per distinct y. The picture is
      // exactly its lines times the row of 104, plus 14 at each edge and 26
      // for the name under the last line.
      const lines = new Set([...positions.values()].map((p) => Math.round(p.y))).size;
      const row = (height - 2 * 14 - 26) / lines;
      assert.ok(Math.abs(row - 104) < 0.5, name + ' at ' + width + ': the row comes to ' + row.toFixed(2));
    }
  }
});

test('the phone picture is the same every time', () => {
  for (const width of [360, 390]) {
    const drawing = randomDrawing(13, 77);
    const opts = { mode: 'layers', width, height: narrowHeight(drawing, width), narrow: true };
    const a = computeLayout(drawing, opts);
    const b = computeLayout(drawing, opts);
    assert.deepEqual([...a.positions.entries()], [...b.positions.entries()], 'at ' + width);
    assert.equal(a.size, b.size, 'at ' + width);
  }
});

// The golden positions of the wide layout, taken from the code before the
// phone option came. The wide layout gives exactly the positions of today,
// with the option left out or spelled out as false.
const GOLDEN = {
  exampleLayers: {
    size: 57.2,
    positions: [
      ['t1', 720, 104.928],
      ['t2', 495, 266.128],
      ['t3', 720, 266.128],
      ['t4', 945, 266.128],
      ['t5', 607.5, 427.328],
      ['t14', 832.5, 427.328],
      ['t6', 326.25, 588.528],
      ['t7', 551.25, 588.528],
      ['t8', 776.25, 588.528],
      ['t15', 1001.25, 588.528],
      ['t10', 124.6, 749.728],
      ['t9', 349.6, 749.728],
      ['t11', 574.6, 749.728],
      ['t13', 799.6, 749.728],
      ['t12', 1024.6, 749.728],
    ],
  },
  exampleUrgency: {
    size: 52,
    positions: [
      ['t1', 774.338, 372.325],
      ['t10', 572.089, 619.382],
      ['t11', 739.769, 229.459],
      ['t12', 844.93, 597.63],
      ['t13', 503.275, 263.86],
      ['t14', 894.415, 457.103],
      ['t15', 726.042, 511.195],
      ['t2', 632.419, 334.057],
      ['t3', 990.089, 568.691],
      ['t4', 442.112, 550.699],
      ['t5', 889.74, 280.906],
      ['t6', 712.756, 662.025],
      ['t7', 454.197, 404.163],
      ['t8', 1037.996, 425.636],
      ['t9', 584.13, 472.887],
    ],
  },
  random12: {
    size: 57.2,
    positions: [
      ['t1', 600, 96.128],
      ['t2', 375, 237.328],
      ['t3', 600, 237.328],
      ['t6', 825, 237.328],
      ['t4', 206.25, 378.528],
      ['t5', 431.25, 378.528],
      ['t7', 656.25, 378.528],
      ['t9', 881.25, 378.528],
      ['t13', 281.25, 519.728],
      ['t10', 506.25, 519.728],
      ['t8', 731.25, 519.728],
      ['t11', 506.25, 660.928],
      ['t12', 731.25, 660.928],
    ],
  },
  random12u: {
    size: 52,
    positions: [
      ['t1', 731.343, 385.018],
      ['t10', 449.176, 552.35],
      ['t11', 612.431, 301.754],
      ['t12', 728.467, 553.468],
      ['t13', 474.992, 391.471],
      ['t2', 845.507, 297.676],
      ['t3', 604.803, 453.206],
      ['t4', 486.996, 231.555],
      ['t5', 846.644, 470.854],
      ['t6', 344.943, 452.703],
      ['t7', 722.857, 209.506],
      ['t8', 587.097, 595.854],
      ['t9', 360.482, 304.583],
    ],
  },
};

test('the wide layout gives exactly the positions of today', () => {
  const twelve = randomDrawing(12, 99);
  const cases = [
    ['the example, layers', example, 'layers', 1440, 900, GOLDEN.exampleLayers],
    ['the example, urgency', example, 'urgency', 1440, 900, GOLDEN.exampleUrgency],
    ['twelve random, layers', twelve, 'layers', 1200, 800, GOLDEN.random12],
    ['twelve random, urgency', twelve, 'urgency', 1200, 800, GOLDEN.random12u],
  ];
  for (const [name, drawing, mode, width, height, gold] of cases) {
    for (const opts of [{ mode, width, height }, { mode, width, height, narrow: false }]) {
      const { positions, size } = computeLayout(drawing, opts);
      assert.equal(size, gold.size, name);
      const got = [...positions.entries()].map(([id, p]) => [
        id,
        Math.round(p.x * 1000) / 1000,
        Math.round(p.y * 1000) / 1000,
      ]);
      assert.deepEqual(got, gold.positions, name);
    }
  }
});
