// The arrangement of the drawing, with no DOM: positions from the drawing
// alone, so the same drawing always gives the same picture. Two modes:
// "Layers" (the internet at the top, then by depth, spread out with a floor
// behind each row) and "Urgency" (the most urgent in the middle, packed without overlap). No two
// tiles or names overlap; up to forty systems fit without scrolling by getting
// smaller. The formulas follow the prototype's layout, rewritten readable.

import { depths, INTERNET } from '../env/graph.js';

const PAD = 34; // the margin around the picture, in px
const LABEL = 96; // room at the left edge for the floor label ("Layer 4")
const TILE = 52; // a tile is 52 px before the scale
const MIN_SIZE = 26;

// The phone picture ("narrow"): the same layers, but fewer tiles per line,
// a row of its own height, and no floor label at the left edge. A name is cut
// at fourteen characters, so a line owes each tile NARROW_NAME px for its
// name beside it; the tiles stay at least NARROW_TILE px, big enough for a
// finger. The height the picture needs comes from narrowHeight, so the row
// height of the layout comes out exact.
const NARROW_PAD = 14;
const NARROW_ROW = 104;
const NARROW_NAME = 100;
const NARROW_TILE = 44;
const NARROW_MAX_PER_LINE = 4;
// A tile's middle keeps this far from the edge: half of the longest name, which
// is also more than the ring of findings needs.
const NARROW_SIDE = 50;

function ordered(drawing) {
  const real = drawing.systems.filter((s) => s.kind !== INTERNET);
  const net = drawing.systems.filter((s) => s.kind === INTERNET);
  real.sort((a, b) => a.id.localeCompare(b.id));
  return [...net, ...real];
}

// The rows for "layers": one per depth, the internet on top.
function rows(drawing) {
  const depth = depths(drawing);
  const byRow = new Map();
  for (const s of ordered(drawing)) {
    const d = depth.get(s.id) ?? 0;
    if (!byRow.has(d)) byRow.set(d, []);
    byRow.get(d).push(s.id);
  }
  return [...byRow.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
}

const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

// How many tiles stand side by side on one line of the phone: as many as
// their names owe, at most four, never fewer than two. Pure, so the height
// and the layout count the same lines.
function narrowPerLine(width) {
  const room = Math.floor((width - 2 * NARROW_PAD) / NARROW_NAME);
  return Math.max(2, Math.min(NARROW_MAX_PER_LINE, room));
}

// The lines of the rows on the phone: the rows in chunks of narrowPerLine.
function narrowRowLines(drawing, width) {
  const per = narrowPerLine(width);
  return rows(drawing).map((g) => {
    const out = [];
    for (let i = 0; i < g.length; i += per) out.push(g.slice(i, i + per));
    return out.length ? out : [[]];
  });
}

/**
 * The height the phone picture needs: its lines times the row, plus the
 * margins and the room for the name under the last line. Pure, so map.js
 * gives the picture its height before it lays it out.
 */
export function narrowHeight(drawing, width) {
  const lines = narrowRowLines(drawing, width).reduce((n, ls) => n + ls.length, 0);
  return Math.max(1, lines) * NARROW_ROW + 2 * NARROW_PAD + 26;
}

// Layers: the row height and the tile scale from the box, the tiles spread out
// with a fixed distance, not a heap, a floor behind each row, and each row
// ordered by the mean x of the systems that use it (from the rows above,
// already placed), ties by id. A row with one system stands at that mean x,
// clamped to the box, not always in the middle. A row of more than twelve
// tiles goes on in further lines of twelve (on the phone, in lines of
// narrowPerLine), so no name lies over another.
function placeLayers(drawing, groups, width, height, narrow) {
  const pad = narrow ? NARROW_PAD : PAD;
  const bw = width - 2 * pad;
  const bh = height - 2 * pad - 26; // room for the name under the last row
  // the lines of the rows: twelve tiles per line, the last line of a row as
  // many as it holds; on the phone, as many as their names owe, at most four
  const perLine = narrow ? narrowPerLine(width) : 12;
  const rowLines = groups.map((g) => {
    const out = [];
    for (let i = 0; i < g.length; i += perLine) out.push(g.slice(i, i + perLine));
    return out.length ? out : [[]];
  });
  const total = rowLines.reduce((n, lines) => n + lines.length, 0);
  const rh = bh / Math.max(1, total);
  const scale = clamp(rh / 114, 0.52, 1.1);
  const size = Math.max(narrow ? NARROW_TILE : MIN_SIZE, TILE * scale);
  const users = new Map();
  for (const s of drawing.systems) {
    for (const u of s.uses) {
      if (!users.has(u)) users.set(u, []);
      users.get(u).push(s.id);
    }
  }
  const positions = new Map();
  const placed = new Map();
  const floors = [];
  let lineAt = 0;
  rowLines.forEach((lines, r) => {
    lines.forEach((row, j) => {
      const y = pad + rh * (lineAt + j + 0.44);
      const want = new Map();
      for (const id of row) {
        const up = (users.get(id) || []).filter((u) => placed.has(u));
        if (up.length) want.set(id, up.reduce((sum, u) => sum + placed.get(u).x, 0) / up.length);
      }
      const orderedRow = [...row].sort((a, b) => {
        const wa = want.has(a) ? want.get(a) : Infinity;
        const wb = want.has(b) ? want.get(b) : Infinity;
        if (wa !== wb) return wa - wb;
        return a.localeCompare(b);
      });
      // the distance between two tiles of the row: on the phone the whole
      // width in equal columns, so no name lies over another
      const gap = narrow
        ? bw / Math.max(1, orderedRow.length)
        : Math.min(bw > 900 ? 225 : 170, (bw - 2 * PAD) / Math.max(1, orderedRow.length));
      const spread = ((orderedRow.length - 1) / 2) * gap;
      let center = width / 2;
      if (want.size) {
        const mean = [...want.values()].reduce((s, v) => s + v, 0) / want.size;
        center = mean;
      }
      // the whole row, spread included, stays inside the box, clear of the
      // floor label at the left edge (none on the phone: its labels are out)
      const lo = narrow ? NARROW_SIDE : LABEL + size / 2;
      const hi = width - (narrow ? NARROW_SIDE : pad + size / 2);
      center = clamp(center, lo + spread, hi - spread);
      if (orderedRow.length === 1) {
        const id = orderedRow[0];
        const x = want.has(id) ? clamp(want.get(id), lo, hi) : center;
        positions.set(id, { x, y });
        placed.set(id, { x, y });
      } else {
        orderedRow.forEach((id, i) => {
          const x = center + (i - (orderedRow.length - 1) / 2) * gap;
          positions.set(id, { x, y });
          placed.set(id, { x, y });
        });
      }
    });
    floors.push({
      y: pad + rh * (lineAt + 0.44),
      h: rh * lines.length,
      // the floor labels lie on the tiles of a phone; they are left out there
      label: narrow ? '' : r === 0 ? 'Outside' : 'Layer ' + r,
    });
    lineAt += lines.length;
  });
  return { positions, size, floors, scale };
}

// Urgency: the largest (most P1+ and P1) in the middle, packed without
// overlap, on a spiral then relaxed, no randomness.
function placeUrgency(drawing, weights, width, height) {
  const all = ordered(drawing);
  const weight = weights || new Map();
  const hi = Math.max(1, ...all.map((s) => weight.get(s.id) || 0));
  const fit = Math.sqrt((width * height) / Math.max(6, all.length)) / 128;
  const ranked = [...all].sort((a, b) => (weight.get(b.id) || 0) - (weight.get(a.id) || 0) || a.id.localeCompare(b.id));
  const sizes = new Map();
  const rad = new Map();
  const pos = new Map();
  ranked.forEach((s, i) => {
    // with many systems the biggest tile would eat the room the names need,
    // so the scale is capped and the order still shows in the size
    const cap = all.length > 24 ? 1.15 : 1.7;
    const scale = clamp((0.36 + (1.15 * (weight.get(s.id) || 0)) / hi) * fit, 0.4, cap);
    sizes.set(s.id, TILE * scale);
    rad.set(s.id, 26 * scale + 27);
    const a = i * 2.4;
    const r = 24 * Math.sqrt(i);
    pos.set(s.id, { x: width / 2 + Math.cos(a) * r * 1.8, y: height / 2 + Math.sin(a) * r });
  });
  for (let k = 0; k < 260; k++) {
    for (const s of all) {
      const p = pos.get(s.id);
      p.x += (width / 2 - p.x) * 0.012;
      p.y += (height / 2 - p.y) * 0.03;
    }
    for (let i = 0; i < all.length; i++) {
      for (let j = i + 1; j < all.length; j++) {
        const a = all[i].id;
        const b = all[j].id;
        const pa = pos.get(a);
        const pb = pos.get(b);
        const dx = pb.x - pa.x || 0.1;
        const dy = pb.y - pa.y || 0.1;
        const d = Math.hypot(dx, dy);
        const o = rad.get(a) + rad.get(b) + 5 - d;
        if (o > 0) {
          const w = o / d / 2;
          pa.x -= dx * w;
          pa.y -= dy * w;
          pb.x += dx * w;
          pb.y += dy * w;
        }
      }
    }
    for (const s of all) {
      const p = pos.get(s.id);
      const r = rad.get(s.id);
      p.x = clamp(p.x, r, width - r);
      p.y = clamp(p.y, r, height - r);
    }
  }
  relax(pos, sizes, TILE, width, height, 300, { extra: 50, bottom: 10 });
  return { positions: pos, size: TILE, sizes, floors: [], scale: 1 };
}

/**
 * The angles around a tile for suggestions, best first: 24 directions, a
 * point 100 by 84 away, skipping those outside the box, scored by the
 * smallest distance to the other tiles, their names and the suggestions
 * already placed, and at most 70 near straight up or down. Pure, so it can be
 * tested without a DOM. The caller walks the list and takes the first angle
 * whose label fits.
 */
export function freeAngle(tile, others, box, placed = []) {
  const scored = [];
  for (let k = 0; k < 24; k++) {
    const a = (k * Math.PI) / 12;
    const x = tile.x + Math.cos(a) * 100;
    const y = tile.y + Math.sin(a) * 84;
    if (x < box.l + 50 || x > box.r - 50 || y < box.t || y > box.b) continue;
    let d = Math.abs(Math.cos(a)) < 0.3 ? 70 : 200;
    for (const o of others) d = Math.min(d, Math.hypot(o.x - x, o.y - y));
    for (const nm of placed) d = Math.min(d, Math.hypot(nm.x - x, nm.y - y));
    scored.push({ a, d });
  }
  scored.sort((p, q) => q.d - p.d || p.a - q.a);
  return scored.map((s) => s.a);
}

// Push overlapping tiles apart a little and clamp them to the box, so no two
// tiles or names touch. Deterministic: no randomness. The room is the space a
// name hanging under a tile needs. The box ends above the dock already, so the
// bottom reserve is small.
function relax(positions, sizes, base, width, height, iters, opts = {}) {
  const extra = opts.extra || 13;
  const bottom = opts.bottom || 34;
  const rad = (id) => ((sizes && sizes.get(id)) || base) / 2 + extra;
  for (let k = 0; k < iters; k++) {
    const ids = [...positions.keys()];
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const a = ids[i];
        const b = ids[j];
        const pa = positions.get(a);
        const pb = positions.get(b);
        const dx = pb.x - pa.x || 0.1;
        const dy = pb.y - pa.y || 0.1;
        const d = Math.hypot(dx, dy);
        const o = rad(a) + rad(b) + 4 - d;
        if (o > 0) {
          const w = o / d / 2;
          pa.x -= dx * w;
          pa.y -= dy * w;
          pb.x += dx * w;
          pb.y += dy * w;
        }
      }
    }
    for (const id of ids) {
      const p = positions.get(id);
      const r = rad(id);
      p.x = clamp(p.x, r + 10, width - r - 20);
      p.y = clamp(p.y, r + 6, height - r - bottom);
    }
  }
}

function inside(res, width, height) {
  const mx = res.size / 2 + 6;
  const mtop = res.size / 2 + 6;
  const mbot = res.size / 2 + 22; // the name hangs below the tile
  for (const p of res.positions.values()) {
    if (p.x < mx || p.x > width - mx) return false;
    if (p.y < mtop || p.y > height - mbot) return false;
  }
  return true;
}

/**
 * The layout of a drawing. Gives {positions, size, floors, mode}: positions
 * maps a system id to its centre {x, y}, size is the tile side, floors the
 * trapezoids behind the rows (layers). Deterministic. "narrow" is the phone:
 * layers only, fewer tiles per line, a row of its own, no floor labels, and
 * tiles never below the size a finger needs; the height then comes from
 * narrowHeight, so the picture needs no scrolling.
 */
export function computeLayout(drawing, { mode = 'layers', width, height, rank, weights, narrow = false } = {}) {
  const systems = ordered(drawing);
  if (!systems.length) return { positions: new Map(), size: TILE, floors: [], mode };
  if (mode === 'layers') {
    const res = placeLayers(drawing, rows(drawing), width, height, narrow);
    if (inside(res, width, height)) return { ...res, mode };
    // too tall or wide: shrink the tiles until it fits, but never below the
    // size a finger needs on a phone
    const floor = narrow ? NARROW_TILE : MIN_SIZE;
    for (let s = res.size; s > floor; s -= 2) {
      const smaller = { ...res, size: s };
      if (inside(smaller, width, height)) return { ...smaller, mode };
    }
    return { ...res, size: floor, mode };
  }
  return { ...placeUrgency(drawing, weights, width, height), mode };
}
