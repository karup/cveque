// The levels picture: three floors (Outside, How they get in, What they hit),
// a tile for every way and place that holds a CVE, a line from the outside to
// the way and from the way to the place, the signs of the CVEs around the
// tiles, and a spotlight that walks the ranks. The tiles are real buttons that
// filter; the outside tiles are pictures that only drag. The canvas draws the
// floors, lines and signs; the colours are read once and again when the theme
// changes. The spring comes from the environment's scene (springStep), shared
// as a pure function; the drag stays here because the environment's drag.js is
// bound to its own tiles, bin and hints and would not fit this picture.

import { springStep } from '../env-page/scene.js';
import { outsideOf } from './levels-model.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

// The line icons of the concept, for the ways, the places and the outside.
// The page's own line icons are keyed by the environment's kinds and do not
// hold the same picture for a way or a place, so these stand here.
const ICON = {
  internet: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18',
  inside: 'M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM4.5 20c.6-4 3.6-6 7.5-6s6.9 2 7.5 6',
  firewall: 'M3 5h18v14H3ZM3 9.7h18M3 14.3h18M9 5v4.7M15 5v4.7M6 9.7v4.6M12 9.7v4.6M18 9.7v4.6M9 14.3V19M15 14.3V19',
  webapp: 'M3 5h18v14H3ZM3 9.5h18M6 7.3h.1M8.8 7.3h.1',
  mail: 'M3 6h18v12H3ZM3 6.5l9 7 9-7',
  calls: 'M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4h-4A16 16 0 0 1 5 8Z',
  laptop: 'M5 5h14v10H5ZM2.5 19h19',
  ldap: 'M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM17 7a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5ZM3 20c.3-3.3 2.3-5 5-5s4.7 1.7 5 5M14.5 20c.2-2.6 1.3-4 2.5-4s2.3 1.4 2.5 4',
  ai: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM12 3v5M12 16v5M3 12h5M16 12h5',
  shop: 'M4 7h16l-1.5 12H5.5ZM8 7V5a4 4 0 0 1 8 0v2',
  server: 'M4 4h16v6.5H4ZM4 13.5h16V20H4ZM7.5 7.3h.1M7.5 16.8h.1',
  backup: 'M4 12a8 8 0 1 1 2.5 5.8M1.8 9.5 4 12l2.7-2M12 8v4.5l3 1.8',
  library: 'M4 4h4.2v16H4ZM8.2 4h4.2v16H8.2ZM13.8 5.5l3.6-1 3.8 14.5-3.6 1Z',
  direct: 'M4 12h11M11 7.5l4.5 4.5-4.5 4.5M14 4h5v16h-5',
  account: 'M8 9a4 4 0 1 0 0 6 4 4 0 0 0 0-6ZM11 12h9M17 12v3.5M20 12v2.5',
  click: 'M6 4l12 7-5 1.5L10.5 18Z',
  open: 'M6 3h8l4 4v14H6ZM14 3v4h4M9 12h6M9 16h6',
  near: 'M5 10c4-4 10-4 14 0M8 13.5c2.3-2.3 5.7-2.3 8 0M12 17.5h.1',
  in: 'M4 5h16v14H4ZM7.5 9.5l3 2.5-3 2.5M12.5 15h4',
};

const WAY_ICON = { direct: 'direct', account: 'account', click: 'click', open: 'open', near: 'near', in: 'in', none: 'library' };
const WALK_MS = 4800;
const SIGNS_MAX = 8;
const TRAVEL_MAX = 40;
const MIN_SLOT = 92; // the room one tile and its name need in a row
const NAME_H = 32; // two lines of a name

function iconNode(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('d', ICON[name] || ICON.server);
  svg.append(path);
  return svg;
}

// The tiles per row: one row when all fit, else rows that take turns with one
// tile less, the fewest rows first and then the narrowest that still hold all.
export function bricks(n, most) {
  if (n <= most) return n ? [n] : [];
  const fill = (cap) => {
    const rows = [];
    for (let left = n, r = 0; left > 0; r++) {
      const c = Math.min(left, r % 2 ? cap - 1 : cap);
      rows.push(c);
      left -= c;
    }
    return rows;
  };
  const rows = fill(most).length;
  let cap = most;
  while (cap > 2 && fill(cap - 1).length === rows) cap--;
  return fill(cap);
}

/**
 * createLevels({pic, onSpot, onFilter, onTidy, reducedMotion}) builds the
 * picture inside `pic` (a positioned box).
 * onSpot(item) fires when the walked CVE changes; onFilter(filter) when a tile
 * is pressed; onTidy() when a drag has moved a tile. The returned object carries
 * render(levels, filter), setFilter, setHold, setPaused, tidy, setVisible, sizeTo.
 */
export function createLevels({ pic, onSpot, onFilter, onTidy, reducedMotion }) {
  let g = null;
  let W = 0;
  let H = 0;
  let R = 27; // tile radius
  let levels = { ways: [], places: [], links: [], items: [] };
  let filter = null;
  let lit = null; // with a filter: the lines and tiles its CVEs use
  let paused = reducedMotion ? reducedMotion() : false;
  let held = null; // a cve shown and held by hover or focus
  let cur = -1; // the walked item index
  let since = 0;
  let raf = 0;
  let last = 0;
  let grab = null;
  let visible = false;
  let colors = null;
  const nodes = new Map(); // key -> {key,b,x,y,vx,vy,hx,hy,moved,off}
  const nodeLayer = document.createElement('div');
  nodeLayer.className = 'lv-nodes';
  pic.append(nodeLayer);
  const canvas = document.createElement('canvas');
  canvas.className = 'lv-c';
  canvas.setAttribute('aria-hidden', 'true');
  pic.prepend(canvas);

  function palette() {
    if (colors) return colors;
    const css = getComputedStyle(document.documentElement);
    const read = (n) => css.getPropertyValue(n).trim();
    colors = {
      edge: read('--edge'),
      ink2: read('--ink-2'),
      panel: read('--panel'),
      page: read('--page'),
      plane: read('--plane'),
      p1x: read('--p1x'),
      p1: read('--p1'),
      ink: read('--ink'),
    };
    return colors;
  }

  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    colors = null;
    draw(performance.now());
  });

  // --- the tiles ---------------------------------------------------------
  function tile(key, label, icon, n, kind, onPress) {
    let o = nodes.get(key);
    if (!o) {
      o = { key, x: 0, y: 0, vx: 0, vy: 0, hx: 0, hy: 0, moved: null };
      nodes.set(key, o);
      const b = document.createElement(kind === 'src' ? 'div' : 'button');
      b.type = 'button';
      b.className = 'lv-tile' + (kind === 'src' ? ' src' : '');
      b.dataset.node = key;
      b.append(iconNode(icon));
      const name = document.createElement('span');
      name.className = 'lv-name';
      name.textContent = label;
      b.append(name);
      if (n) {
        const badge = document.createElement('i');
        badge.className = 'lv-badge';
        badge.textContent = String(n);
        b.append(badge);
      }
      if (kind !== 'src') {
        b.setAttribute('aria-pressed', 'false');
        b.addEventListener('click', () => {
          if (b.dataset.dragged) {
            delete b.dataset.dragged;
            return;
          }
          onPress();
        });
      }
      wireDrag(b, o);
      o.b = b;
      nodeLayer.append(b);
    } else if (n) {
      // a tile that keeps its key: the badge takes the new number, and is made
      // if the tile stood without one
      let badge = o.b.querySelector('.lv-badge');
      if (!badge) {
        badge = document.createElement('i');
        badge.className = 'lv-badge';
        o.b.append(badge);
      }
      badge.textContent = String(n);
    }
    return o;
  }

  // --- the drag, mouse and touch ----------------------------------------
  function wireDrag(b, o) {
    let start = null;
    b.addEventListener('pointerdown', (e) => {
      if (e.button) return;
      b.setPointerCapture(e.pointerId);
      start = [e.clientX, e.clientY];
      // a touch that dragged sends no click, so the mark never waits for a next press
      delete b.dataset.dragged;
      const r = pic.getBoundingClientRect();
      o.off = [o.x - (e.clientX - r.left), o.y - (e.clientY - r.top)];
    });
    b.addEventListener('pointermove', (e) => {
      if (!start) return;
      if (!grab && Math.hypot(e.clientX - start[0], e.clientY - start[1]) < 5) return;
      if (!grab) {
        grab = o;
        b.classList.add('drag');
      }
      const r = pic.getBoundingClientRect();
      o.tx = e.clientX - r.left + o.off[0];
      o.ty = e.clientY - r.top + o.off[1];
      kick();
    });
    const end = () => {
      if (!start) return;
      start = null;
      b.classList.remove('drag');
      if (grab === o) {
        grab = null;
        o.hx = Math.min(W - R, Math.max(R, o.tx));
        o.hy = Math.min(H - R - NAME_H, Math.max(R, o.ty));
        o.moved = [o.hx / Math.max(W, 1), o.hy / Math.max(H, 1)];
        b.dataset.dragged = '1';
        if (onTidy) onTidy();
        kick();
      }
    };
    b.addEventListener('pointerup', end);
    b.addEventListener('pointercancel', end);
  }

  // --- the layout: floors, rows of tiles, homes --------------------------
  function layout(first) {
    W = pic.clientWidth;
    if (!W) return;
    const slim = W < 620;
    R = slim ? 24 : 27;
    // one row while the tiles fit side by side; else rows like bricks, each
    // tile over the gap of the row below, so a line comes down between names
    const most = W < 480 ? 4 : Math.max(2, Math.min(9, Math.floor(W / MIN_SLOT)));
    const wayRows = bricks(levels.ways.length, most);
    const placeRows = bricks(levels.places.length, most);
    const slotOf = (rows, n) => (rows.length > 1 ? W / rows[0] : W / Math.max(1, n));
    pic.classList.toggle('slim', slim);
    // a name is never wider than the room of its tile, so two never touch
    const room = Math.min(slotOf(wayRows, levels.ways.length), slotOf(placeRows, levels.places.length));
    pic.style.setProperty('--name-w', Math.floor(Math.min(92, room - 8)) + 'px');
    // a narrow name breaks into a third line: the rows make room for the highest
    const nameH = Math.max(NAME_H, ...[...nodes.values()].map((o) => o.b.querySelector('.lv-name').offsetHeight));
    const pitch = R * 2 + nameH + (slim ? 16 : 18);
    const pad = slim ? 13 : 11;
    const high = (rows) => (rows - 1) * pitch + R * 2 + nameH + pad * 2 + 6;
    const top = 22;
    const need = top * 3 + high(1) + high(wayRows.length || 1) + high(placeRows.length || 1);
    // the picture has its height before the data is there (styles.css); room
    // left over goes between the floors, and only a full picture grows
    pic.style.height = '';
    H = pic.clientHeight;
    if (need > H) {
      pic.style.height = need + 'px';
      H = need;
    }
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, Math.round(W * dpr));
    canvas.height = Math.max(1, Math.round(H * dpr));
    g = canvas.getContext('2d');
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    const gap = Math.min(44, (H - need) / 2);
    floors = [];
    let y = 0;
    for (const [label, rows] of [
      ['Outside', 1],
      ['How they get in', wayRows.length || 1],
      ['What they hit', placeRows.length || 1],
    ]) {
      y += top;
      floors.push({ a: y, b: y + high(rows), first: y + pad + 6 + R, label });
      y += high(rows) + gap;
    }

    const set = (key, x, y) => {
      const o = nodes.get(key);
      if (!o) return;
      if (o.moved) {
        x = o.moved[0] * W;
        y = o.moved[1] * H;
      }
      o.hx = x;
      o.hy = y;
      if (first) {
        o.x = x;
        o.y = y;
      }
    };
    const rowPlace = (list, rows, y0, pre) => {
      const slot = slotOf(rows, list.length);
      let at0 = 0;
      rows.forEach((n, r) => {
        // a short last row moves half a slot when it would stand right under the row above
        const by = r && (rows[r - 1] - n) % 2 === 0 ? 0.5 : 0;
        for (let c = 0; c < n; c++) set(pre + list[at0 + c].id, W / 2 + (c - (n - 1) / 2 + by) * slot, y0 + r * pitch);
        at0 += n;
      });
    };
    // outside row
    const outs = [];
    if (levels.items.some((it) => it.way !== 'in')) outs.push({ id: 'net', name: 'Internet', icon: 'internet' });
    if (levels.items.some((it) => it.way === 'in')) outs.push({ id: 'ins', name: 'Someone inside', icon: 'inside' });
    // the buttons of the picture stand at its top right, so the outside keeps left of them
    const outX = outs.length > 1 ? [0.27, slim ? 0.73 : 0.62] : [slim ? 0.5 : 0.42];
    outs.forEach((entry, i) => set(entry.id, W * outX[i], floors[0].first));
    rowPlace(levels.ways, wayRows, floors[1].first, 'w');
    rowPlace(levels.places, placeRows, floors[2].first, 'p');
    for (const o of nodes.values()) o.foot = R + 8 + (o.b ? o.b.querySelector('.lv-name').offsetHeight : 0);
    kick();
    if (paused) draw(performance.now());
  }

  let floors = [];

  // --- the lines and the signs -------------------------------------------
  const P = (key) => {
    const o = nodes.get(key);
    return o ? [o.x, o.y] : [0, 0];
  };
  const seg = (a, b) => {
    // a line leaves under the name of its tile, never through it
    const p = P(a);
    const q = P(b);
    p[1] += (nodes.get(a) || {}).foot || 0;
    const dy = q[1] - p[1];
    return [p, [p[0], p[1] + dy * 0.55], [q[0], p[1] + dy * 0.45], q];
  };
  const at = (p, s) => {
    const u = 1 - s;
    const m = (i) => u * u * u * p[0][i] + 3 * u * u * s * p[1][i] + 3 * u * s * s * p[2][i] + s * s * s * p[3][i];
    return [m(0), m(1)];
  };
  const pathOf = (it) => [seg(outsideOf(it), 'w' + it.way), seg('w' + it.way, 'p' + it.place)];
  const match = (it) =>
    !filter || (filter.kind === 'way' ? it.way === filter.value : it.place === filter.value);

  // A sign: the red diamond of P1+, the orange circle of P1, as everywhere.
  function gem(x, y, r, a, c, round) {
    const col = palette();
    g.globalAlpha = a;
    g.fillStyle = c || col.p1x;
    g.beginPath();
    if (round) g.arc(x, y, r, 0, 2 * Math.PI);
    else {
      g.moveTo(x, y - r);
      g.lineTo(x + r, y);
      g.lineTo(x, y + r);
      g.lineTo(x - r, y);
    }
    g.fill();
  }

  function draw(now) {
    if (!g || !W || !H) return;
    const col = palette();
    g.clearRect(0, 0, W, H);
    g.lineCap = 'round';
    // the floors, the name above each plane at the left
    for (const f of floors) {
      const i = Math.min(46, W * 0.07);
      const { a, b } = f;
      g.fillStyle = col.plane;
      g.beginPath();
      g.moveTo(i + 8, a);
      g.lineTo(W - i - 8, a);
      g.quadraticCurveTo(W - i, a, W - i + 3, a + 8);
      g.lineTo(W - 1, b - 8);
      g.quadraticCurveTo(W, b, W - 9, b);
      g.lineTo(9, b);
      g.quadraticCurveTo(0, b, 1, b - 8);
      g.lineTo(i - 3, a + 8);
      g.quadraticCurveTo(i, a, i + 8, a);
      g.fill();
    }
    // the lines, width by their number
    const perCve = Math.min(0.5, 7 / Math.max(1, ...levels.links.map((l) => l.n)));
    for (const l of levels.links) {
      const p = seg(l.a, l.b);
      const on = !lit || lit.has(l.a + '>' + l.b);
      g.strokeStyle = col.edge;
      g.globalAlpha = on ? 0.32 : 0.1;
      g.lineWidth = 2 + l.n * perCve;
      g.beginPath();
      g.moveTo(p[0][0], p[0][1]);
      g.bezierCurveTo(p[1][0], p[1][1], p[2][0], p[2][1], p[3][0], p[3][1]);
      g.stroke();
    }
    g.globalAlpha = 1;
    const T = now / 1000;
    // the travelling gems, the highest ranks first, at most TRAVEL_MAX
    const travellers = levels.items.filter(match).slice(0, TRAVEL_MAX);
    if (!paused) {
      for (const it of travellers) {
        if (it.i === cur) continue;
        const ph = ((T * 0.13 + it.i * 0.381) % 1) * 2;
        const q = at(pathOf(it)[ph < 1 ? 0 : 1], ph % 1);
        const p1 = it.row.priority === 'P1';
        gem(q[0], q[1], 3.4, 0.55 * Math.min(1, ph * 5, (2 - ph) * 5), p1 ? col.p1 : col.p1x, p1);
      }
    }
    // the spotlight: its path drawn, its head a gem
    const it = levels.items[cur];
    if (it) {
      const [a, b] = pathOf(it);
      const k = paused ? 2 : Math.min(2, (now - since) / 750);
      g.strokeStyle = col.p1x;
      g.lineWidth = 3;
      const part = (p, s) => {
        if (s <= 0) return;
        g.globalAlpha = 0.9;
        g.beginPath();
        for (let i = 0; i <= 28; i++) {
          const q = at(p, (s * i) / 28);
          if (i) g.lineTo(q[0], q[1]);
          else g.moveTo(q[0], q[1]);
        }
        g.stroke();
      };
      part(a, Math.min(1, k));
      part(b, Math.max(0, k - 1));
      if (k < 2) {
        const q = at(k < 1 ? a : b, k % 1);
        const p1 = it.row.priority === 'P1';
        gem(q[0], q[1], 7, 1, p1 ? col.p1 : col.p1x, p1);
      }
    }
    // the signs circling each tile, at most SIGNS_MAX, highest ranks first
    for (const pl of levels.places) {
      const o = nodes.get('p' + pl.id);
      if (!o) continue;
      const own = levels.items.filter((x) => x.place === pl.id).slice(0, SIGNS_MAX);
      own.forEach((x, i) => {
        const an = (paused ? 0 : T * 0.22) - Math.PI / 2 + (i * 2 * Math.PI) / Math.max(own.length, 6);
        const r = R * 1.42 + 4;
        const p1 = x.row.priority === 'P1';
        // behind the name a sign fades, so no word has a sign in it
        const seen = Math.max(0, Math.min(1, (0.8 - Math.sin(an)) / 0.3));
        if (seen) gem(o.x + Math.cos(an) * r, o.y + Math.sin(an) * r, x.i === cur ? 7 : 4.4, seen * (match(x) ? 1 : 0.2), p1 ? col.p1 : col.p1x, p1);
      });
    }
    // the names of the floors last, on a halo of the page, above their plane
    g.globalAlpha = 1;
    g.font = '600 12.5px "Hanken Grotesk", system-ui, sans-serif';
    g.lineJoin = 'round';
    g.lineWidth = 6;
    g.strokeStyle = col.page;
    g.fillStyle = col.ink2;
    for (const f of floors) {
      g.strokeText(f.label, 2, f.a - 8);
      g.fillText(f.label, 2, f.a - 8);
    }
    g.globalAlpha = 1;
  }

  // The lines and tiles the CVEs of the filter use.
  function light() {
    lit = null;
    if (!filter) return;
    lit = new Set();
    for (const it of levels.items) {
      if (!match(it)) continue;
      const out = outsideOf(it);
      const way = 'w' + it.way;
      const place = 'p' + it.place;
      lit.add(out).add(way).add(place).add(out + '>' + way).add(way + '>' + place);
    }
  }

  // Past the edge of the picture a tile follows less and less.
  const soft = (v, lo, hi) => (v < lo ? lo - Math.sqrt(lo - v) * 2 : v > hi ? hi + Math.sqrt(v - hi) * 2 : v);

  // --- the spring step ----------------------------------------------------
  function step(dt) {
    let busy = !!grab;
    const k = dt / 16.7;
    const all = [...nodes.values()];
    for (const o of all) {
      let gx = o.hx;
      let gy = o.hy;
      if (o === grab) {
        gx = soft(o.tx, R, W - R);
        gy = soft(o.ty, R, H - R - NAME_H);
      } else if (grab) {
        // the tiles it is linked to are pulled a little, like a rubber band
        for (const l of levels.links) {
          if ((l.a === o.key && l.b === grab.key) || (l.b === o.key && l.a === grab.key)) {
            gx += (grab.x - grab.hx) * 0.22;
            gy += (grab.y - grab.hy) * 0.22;
            break;
          }
        }
      }
      if (o !== grab) {
        for (const q of all) {
          if (q === o) continue;
          const dx = o.x - q.x;
          const dy = o.y - q.y;
          const e = Math.hypot(dx, dy) || 1;
          const min = R * 2 + 14;
          if (e < min) {
            const f = (min - e) * (q === grab ? 0.9 : 0.4);
            gx += (dx / e) * f;
            gy += (dy / e) * f;
          }
        }
      }
      const still = reducedMotion && reducedMotion();
      if (o === grab) {
        o.x += (gx - o.x) * 0.4 * k;
        o.y += (gy - o.y) * 0.4 * k;
        o.vx = o.vy = 0;
      } else if (still) {
        o.x = gx;
        o.y = gy;
        o.vx = o.vy = 0;
      } else {
        const sx = springStep(o.x, o.vx, gx, k);
        const sy = springStep(o.y, o.vy, gy, k);
        o.x = sx.x;
        o.vx = sx.v;
        o.y = sy.x;
        o.vy = sy.v;
      }
      if (Math.abs(o.vx) + Math.abs(o.vy) > 0.03 || Math.hypot(gx - o.x, gy - o.y) > 0.4) busy = true;
      if (o.b) o.b.style.transform = 'translate(' + o.x.toFixed(1) + 'px,' + o.y.toFixed(1) + 'px)';
    }
    return busy;
  }

  // --- the loop, gated on visibility, pause and rest ----------------------
  function canShow() {
    return visible && !document.hidden;
  }
  function tick(now) {
    raf = 0;
    if (document.hidden) return;
    const dt = Math.min(36, now - last || 16.7);
    last = now;
    const busy = step(dt);
    if (!paused && !held && !grab && now - since > WALK_MS) advance();
    draw(now);
    if (grab || busy || (!paused && canShow())) raf = requestAnimationFrame(tick);
  }
  function kick() {
    if (!raf && canShow()) {
      last = performance.now();
      raf = requestAnimationFrame(tick);
    }
  }

  function advance() {
    const m = levels.items.filter(match);
    if (!m.length) return;
    const at2 = m.findIndex((t) => t.i === cur);
    show(m[(at2 + 1) % m.length].i);
  }

  function show(i) {
    cur = i;
    since = performance.now();
    const it = levels.items[i];
    for (const [key, o] of nodes) {
      if (!o.b) continue;
      o.b.classList.toggle('on', key === 'p' + it.place || key === 'w' + it.way);
    }
    if (onSpot) onSpot(it);
    if (paused) draw(since);
  }

  // --- the public face ----------------------------------------------------
  // The tiles that keep their key (a way or place that still holds a CVE) are
  // kept with the place a drag left them, so a change of period does not send
  // them home; the ones that no longer hold a CVE are removed.
  function render(next, keep) {
    const was = levels.items[cur] ? levels.items[cur].row.cve : null;
    filter = keep || null;
    levels = next || { ways: [], places: [], links: [], items: [] };
    const want = new Map();
    if (levels.items.some((it) => it.way !== 'in')) want.set('net', ['Internet', 'internet', 0, 'src']);
    if (levels.items.some((it) => it.way === 'in')) want.set('ins', ['Someone inside', 'inside', 0, 'src']);
    for (const w of levels.ways) want.set('w' + w.id, [w.name, WAY_ICON[w.id] || 'library', w.n, 'way']);
    for (const p of levels.places) want.set('p' + p.id, [p.name, p.icon, p.n, 'place']);
    for (const [key, o] of [...nodes]) {
      if (!want.has(key)) {
        o.b.remove();
        nodes.delete(key);
      }
    }
    for (const [key, [label, icon, n, kind]] of want) {
      if (kind === 'src') tile(key, label, icon, n, kind, null);
      else if (kind === 'way') tile(key, label, icon, n, kind, () => pickFilter('way', key.slice(1)));
      else tile(key, label, icon, n, kind, () => pickFilter('place', key.slice(1)));
    }
    layout(true);
    light();
    mark();
    const m = levels.items.filter(match);
    if (m.length) show((m.find((it) => it.row.cve === was) || m[0]).i);
    else {
      cur = -1;
      if (onSpot) onSpot(null);
    }
  }

  function pickFilter(kind, value) {
    filter = filter && filter.kind === kind && filter.value === value ? null : { kind, value };
    applyFilter();
  }

  // The pressed tile, and the tiles its CVEs do not touch turned pale.
  function mark() {
    for (const [key, o] of nodes) {
      if (o.b.tagName === 'BUTTON') {
        const on = !!filter && key === (filter.kind === 'way' ? 'w' : 'p') + filter.value;
        o.b.setAttribute('aria-pressed', String(on));
      }
      o.b.classList.toggle('pale', !!lit && !lit.has(key));
    }
  }

  function applyFilter() {
    light();
    mark();
    const m = levels.items.filter(match);
    if (m.length && !m.some((t) => t.i === cur)) show(m[0].i);
    else if (paused) draw(performance.now());
    if (onFilter) onFilter(filter);
  }

  function setFilter(next) {
    filter = next || null;
    applyFilter();
  }

  function setHold(cve) {
    if (!cve && !held) return;
    held = cve || null;
    if (held) {
      const it = levels.items.find((t) => t.row.cve === held);
      if (it) show(it.i);
    } else {
      since = performance.now() - WALK_MS + 1200;
    }
    kick();
  }

  function setPaused(v) {
    paused = v;
    if (!v) since = performance.now();
    kick();
    if (paused) draw(performance.now());
  }

  function tidy() {
    for (const o of nodes.values()) o.moved = null;
    layout(false);
  }

  function setVisible(v) {
    visible = v;
    if (v) {
      layout(false);
      kick();
    } else if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  }

  function sizeTo() {
    layout(false);
  }

  return { render, setFilter, setHold, setPaused, tidy, setVisible, sizeTo, isPaused: () => paused };
}