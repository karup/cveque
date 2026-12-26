// The canvas behind the tiles: a line for every connection with a slow flow
// from the internet, drawn differently before and after a guard that closes the
// way, and the findings around each tile. The findings are prepared in render
// (not per frame) and the colours are read once per render, again when the
// colour scheme changes. The loop stops when nothing moves, when the page is
// hidden, when the picture is scrolled out of sight and when another view is
// open.

const MAX_DOTS = 24; // above this the rest becomes one thin ring
const MAX_SIGNS = 18;

const DOT_VAR = { 'P1+': '--p1x', P1: '--p1', P2: '--p2', P3: '--p3', P4: '--p4' };

/**
 * The four points of one line from a to b, as a bezier. Layers run down from
 * the upper into the lower; reach and urgency bow to the side. Pure, so it can
 * be tested without a DOM.
 */
export function curve(a, b, mode) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  if (mode === 'layers') {
    return [
      { x: a.x, y: a.y },
      { x: a.x, y: a.y + 0.55 * dy },
      { x: b.x, y: a.y + 0.45 * dy },
      { x: b.x, y: b.y },
    ];
  }
  const cx = (a.x + b.x) / 2 + 0.12 * dy;
  const cy = (a.y + b.y) / 2 - 0.12 * dx;
  return [
    { x: a.x, y: a.y },
    { x: cx, y: cy },
    { x: cx, y: cy },
    { x: b.x, y: b.y },
  ];
}

// A point on the bezier at s, for the travelling dots.
function pointAt(pts, s) {
  const u = 1 - s;
  const x =
    u * u * u * pts[0].x + 3 * u * u * s * pts[1].x + 3 * u * s * s * pts[2].x + s * s * s * pts[3].x;
  const y =
    u * u * u * pts[0].y + 3 * u * u * s * pts[1].y + 3 * u * s * s * pts[2].y + s * s * s * pts[3].y;
  return { x, y };
}

/**
 * One step of the spring a tile glides with: v gains the way to the goal and
 * keeps a little of its run, then x moves with v. dt is in frames of 16.7 ms,
 * at most 2.2. Pure, so it can be tested without a DOM.
 */
export function springStep(x, v, goal, dt) {
  const d = Math.min(Math.max(dt, 0), 2.2);
  const nv = (v + (goal - x) * 0.035 * d) * Math.pow(0.82, d);
  return { x: x + nv * d, v: nv };
}

// Mix two #rrggbb colours, t from 0 (a) to 1 (b), for the colour glide.
function mixHex(a, b, t) {
  const pa = parseInt(a.slice(1), 16);
  const pb = parseInt(b.slice(1), 16);
  const ch = (shift) => {
    const ca = (pa >> shift) & 255;
    const cb = (pb >> shift) & 255;
    return Math.round(ca + (cb - ca) * t);
  };
  return 'rgb(' + ch(16) + ', ' + ch(8) + ', ' + ch(0) + ')';
}

function palette() {
  const css = getComputedStyle(document.documentElement);
  const read = (n) => css.getPropertyValue(n).trim();
  const out = {
    p4: read('--p4'),
    line: read('--line'),
    edge: read('--edge'),
    ink2: read('--ink-2'),
    page: read('--panel'),
    floor: read('--floor'),
    p1x: read('--p1x'),
  };
  for (const [k, name] of Object.entries(DOT_VAR)) out[k] = read(name);
  return out;
}

// A stable number from a string, so a line's travelling points keep their place.
function hash(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0;
  return (h % 1000) / 1000;
}

// The systems that carry a P1+ or a P1, so their lines run hot.
function urgentSet(state) {
  const set = new Set();
  for (const row of state.findings) {
    if (row.priority === 'P1+' || row.priority === 'P1') set.add(row.system);
  }
  return set;
}

export function createScene(ctx) {
  let canvas = null;
  let g = null;
  let raf = 0;
  let offset = 0;
  let running = false;
  let inSight = true; // false while the picture is scrolled out of the window
  let lastLayout = null;
  let lastState = null;
  let selected = null;
  let colors = null;
  let dotData = null; // per tile: the finding rows {cve, priority}, in order
  let prevDots = null; // the rows of the render before, to see what changed
  let changes = null; // cve -> {from, at}, the priorities that changed
  let spawn = null; // system id -> time, a new system's signs start at its middle
  let glidePos = null; // system id -> {x, y}, where the tiles stand now

  function mount(el) {
    canvas = document.createElement('canvas');
    canvas.setAttribute('aria-hidden', 'true');
    canvas.className = 'map-canvas';
    el.prepend(canvas);
    g = canvas.getContext('2d');
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) stopLoop();
      else if (lastState) kick();
    });
    // on a phone the picture scrolls away with the page: no frame is drawn for
    // a picture nobody sees
    new IntersectionObserver((entries) => {
      const now = entries[entries.length - 1].isIntersecting;
      if (now === inSight) return;
      inSight = now;
      if (lastState) kick();
    }).observe(el);
    // the colours again when the colour scheme changes
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      colors = null;
      if (lastState) kick();
    });
  }

  function sizeTo(width, height) {
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, Math.round(width * dpr));
    canvas.height = Math.max(1, Math.round(height * dpr));
    canvas.style.width = width + 'px';
    canvas.style.height = height + 'px';
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  // Prepare the findings per tile once, not in every frame, and note what a
  // new render changed: priorities that moved (the colour glides, a circle
  // pulses) and systems that arrived (their signs fly out of the tile).
  function prepare(state) {
    prevDots = dotData;
    dotData = new Map();
    for (const row of state.findings) {
      if (!dotData.has(row.system)) dotData.set(row.system, []);
      dotData.get(row.system).push({ cve: row.cve, priority: row.priority });
    }
    // what could be about a system without a product stands around it hollow,
    // most urgent first; such a system has no finding of its own
    for (const [id, rows] of state.could || []) {
      if (!dotData.has(id)) dotData.set(id, rows.map((r) => ({ cve: r.cve, priority: r.priority, maybe: true })));
    }
    changes = new Map();
    if (prevDots) {
      const old = new Map();
      for (const rows of prevDots.values()) for (const r of rows) old.set(r.cve, r.priority);
      const now = performance.now();
      for (const rows of dotData.values()) {
        for (const r of rows) {
          const was = old.get(r.cve);
          if (was && was !== r.priority) changes.set(r.cve, { from: was, at: now });
        }
      }
    }
  }

  function isExposed(state, id) {
    const reach = state.reach;
    if (reach && reach.has(id)) return reach.get(id).exposed;
    return true;
  }

  function paint(flow) {
    if (!g || !lastLayout || !lastState || !colors) return;
    const { size } = lastLayout;
    // while the tiles glide, the canvas draws where they stand now
    let positions = lastLayout.positions;
    if (glidePos) {
      positions = new Map();
      for (const [id, p] of lastLayout.positions) {
        const o = glidePos.get(id);
        positions.set(id, o ? { x: p.x + o.x, y: p.y + o.y } : p);
      }
    }
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    g.clearRect(0, 0, width, height);
    // the floors, before the lines, one per row (layers)
    if (lastLayout.floors && lastLayout.floors.length) {
      const left = 0;
      const right = width;
      const i = 46;
      g.fillStyle = colors.floor;
      g.strokeStyle = colors.floor;
      for (const fl of lastLayout.floors) {
        const y0 = fl.y + 0.1 * fl.h;
        const y1 = fl.y + 0.5 * fl.h;
        const r = 10;
        g.beginPath();
        g.moveTo(left + i + r, y0);
        g.lineTo(right - i - r, y0);
        g.quadraticCurveTo(right - i, y0, right - i + r * 0.4, y0 + r);
        g.lineTo(right, y1 - r);
        g.quadraticCurveTo(right, y1, right - r, y1);
        g.lineTo(left + r, y1);
        g.quadraticCurveTo(left, y1, left, y1 - r);
        g.lineTo(left + i - r * 0.4, y0 + r);
        g.quadraticCurveTo(left + i, y0, left + i + r, y0);
        g.closePath();
        g.fill();
        // the floor label stands at the left edge; a phone draws none, so an
        // empty label leaves the floor plain
        if (fl.label) {
          g.fillStyle = colors.ink2;
          g.font = '12.5px system-ui';
          g.fillText(fl.label, left + 22, y1 - 8);
          g.fillStyle = colors.floor;
        }
      }
    }
    // the lines, as bezier curves. In urgency the picture is the tiles and
    // their signs: the lines appear only around the selected system, so the
    // crowd does not drown in them.
    const mode = lastLayout.mode;
    const urgency = mode === 'urgency';
    const time = (performance.now() / 1000) % 1000;
    const rot = flow ? time * 0.16 : 0; // the findings turn slowly around a tile
    const urgentTarget = urgentSet(lastState);
    for (const s of lastState.drawing.systems) {
      for (const used of s.uses) {
        if (urgency && (!selected || (s.id !== selected && used !== selected))) continue;
        const a = positions.get(s.id);
        const b = positions.get(used);
        if (!a || !b) continue;
        const open = isExposed(lastState, s.id) && isExposed(lastState, used);
        const hot = open && (urgentTarget.has(used));
        const dim = selected && s.id !== selected && used !== selected;
        const pts = curve(a, b, mode);
        g.globalAlpha = dim ? 0.22 : 1;
        if (open) {
          if (hot) {
            g.strokeStyle = colors.p1x;
            g.globalAlpha = dim ? 0.22 : 0.55;
            g.lineWidth = 2;
          } else {
            g.strokeStyle = colors.edge;
            g.lineWidth = 1.4;
          }
          g.setLineDash([]);
        } else {
          g.strokeStyle = colors.edge;
          g.globalAlpha = dim ? 0.22 : 0.6;
          g.lineWidth = 1.4;
          g.setLineDash([4, 5]);
        }
        g.beginPath();
        g.moveTo(pts[0].x, pts[0].y);
        g.bezierCurveTo(pts[1].x, pts[1].y, pts[2].x, pts[2].y, pts[3].x, pts[3].y);
        g.stroke();
        // two points travel along an open line with a P1+ or P1
        if (hot && flow) {
          const off = hash(s.id + used);
          for (let j = 0; j < 2; j++) {
            const t = (time * 0.32 + off + j / 2) % 1;
            const p = pointAt(pts, t);
            g.globalAlpha = Math.sin(Math.PI * t) * (dim ? 0.22 : 1);
            g.fillStyle = colors.p1x;
            g.beginPath();
            g.arc(p.x, p.y, 3.2, 0, 2 * Math.PI);
            g.fill();
          }
        }
      }
    }
    g.setLineDash([]);
    g.globalAlpha = 1;
    // the findings around each tile; the ring follows the size of its own
    // tile, because reach and urgency size every tile on its own
    const now = performance.now();
    for (const [id, p] of positions) {
      const side = (lastLayout.sizes && lastLayout.sizes.get(id)) || size;
      const ringR = side / 2 + 13;
      const rows = dotData.get(id) || [];
      const prios = rows.map((r) => r.priority);
      // a new system: its signs start at the middle of the tile and fly out
      const born = spawn && spawn.get(id);
      let fly = 1;
      if (born != null) {
        fly = flow ? Math.min(1, (now - born) / 350) : 1;
        fly = fly * (2 - fly); // eased, so it leaves softly
      }
      const rr = ringR * fly;
      if (prios.length <= MAX_DOTS) {
        rows.forEach((row, i) => {
          const pr = row.priority;
          const a = (2 * Math.PI * i) / Math.max(rows.length, 1) - Math.PI / 2 + rot;
          const x = p.x + rr * Math.cos(a);
          const y = p.y + rr * Math.sin(a);
          drawSign(row, pr, x, y, flow, now);
        });
      } else {
        // signs for P1+ and P1, then one thin ring cut by the rest
        const signs = rows.filter((r) => r.priority === 'P1+' || r.priority === 'P1');
        signs.slice(0, MAX_SIGNS).forEach((row, i) => {
          // the shown ones share the whole circle; the rest is the number
          const a = (2 * Math.PI * i) / Math.max(Math.min(signs.length, MAX_SIGNS), 1) - Math.PI / 2 + rot;
          const x = p.x + rr * Math.cos(a);
          const y = p.y + rr * Math.sin(a);
          drawSign(row, row.priority, x, y, flow, now);
        });
        const rest = prios.filter((pr) => pr !== 'P1+' && pr !== 'P1');
        if (rest.length) {
          const share = { P2: 0, P3: 0, P4: 0 };
          for (const pr of rest) share[pr] += 1;
          let start = -Math.PI / 2;
          g.lineWidth = 3;
          for (const pr of ['P2', 'P3', 'P4']) {
            const frac = share[pr] / rest.length;
            if (!frac) continue;
            g.strokeStyle = colors[pr];
            g.beginPath();
            g.arc(p.x, p.y, side / 2 + 8, start, start + frac * 2 * Math.PI);
            g.stroke();
            start += frac * 2 * Math.PI;
          }
        }
        if (signs.length > MAX_SIGNS) {
          g.fillStyle = colors.ink2;
          g.font = '11px system-ui';
          // outside the ring, clear of the "?" at the corner of the tile
          g.textAlign = 'left';
          g.fillText('+' + (signs.length - MAX_SIGNS), p.x + ringR + 9, p.y + 4);
        }
      }
    }
  }

  // One finding around a tile: the colour glides in 300 ms when its priority
  // changed, and one circle grows to 15 px and fades as it does.
  function drawSign(row, pr, x, y, flow, now) {
    const ch = changes && changes.get(row.cve);
    let t = 1;
    if (ch) {
      t = flow ? Math.min(1, (now - ch.at) / 300) : 1;
      g.fillStyle = mixHex(colors[ch.from] || colors.p4, colors[pr] || colors.p4, t);
    } else {
      g.fillStyle = colors[pr] || colors.p4;
    }
    if (row.maybe) {
      g.strokeStyle = colors[pr] || colors.p4;
      g.lineWidth = 1.5;
    }
    g.beginPath();
    if (pr === 'P1+') {
      g.moveTo(x, y - 5);
      g.lineTo(x + 5, y);
      g.lineTo(x, y + 5);
      g.lineTo(x - 5, y);
      g.closePath();
    } else {
      g.arc(x, y, 4, 0, 2 * Math.PI);
    }
    if (row.maybe) g.stroke();
    else g.fill();
    if (ch && t < 1) {
      g.globalAlpha = 0.55 * (1 - t);
      g.strokeStyle = colors[pr] || colors.p4;
      g.lineWidth = 2;
      g.beginPath();
      g.arc(x, y, 4 + 11 * t, 0, 2 * Math.PI);
      g.stroke();
      g.globalAlpha = 1;
    }
  }

  function loop() {
    if (!running) return;
    // pause or reduced motion started while the loop runs: one frame, then
    // nothing
    if (!canFlow()) {
      stopLoop();
      paint(false);
      return;
    }
    offset = (offset + 0.4) % 18;
    paint(true);
    raf = requestAnimationFrame(loop);
  }

  function stopLoop() {
    running = false;
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  function canFlow() {
    if (document.hidden || !inSight) return false;
    if (ctx.reducedMotion && ctx.reducedMotion()) return false;
    if (ctx.motionPaused && ctx.motionPaused()) return false;
    return true;
  }

  function kick() {
    stopLoop();
    paint(false);
    if (canFlow() && ctx.viewOpen && ctx.viewOpen()) {
      running = true;
      raf = requestAnimationFrame(loop);
    }
  }

  function render(state, layout, sel) {
    // the systems of the render before: the ones that are new now get their
    // signs flying out of the tile. The first picture stands in place.
    const before = lastState ? new Set(lastState.drawing.systems.map((s) => s.id)) : null;
    spawn = new Map();
    if (before && before.size) {
      const now = performance.now();
      for (const s of state.drawing.systems) {
        if (!before.has(s.id)) spawn.set(s.id, now);
      }
    }
    lastState = state;
    lastLayout = layout;
    selected = sel || null;
    colors = palette();
    prepare(state);
    kick();
  }

  // Where the tiles stand while they glide to their new places; the canvas
  // draws the same shifted positions. null when nothing glides.
  function setGlide(map) {
    glidePos = map && map.size ? map : null;
    if (!running) paint(false);
  }

  // Only the marks change: repaint without starting the picture anew.
  function setSelection(sel) {
    selected = sel || null;
    if (running) return; // the loop repaints with the new selection
    paint(false);
  }

  function stop() {
    stopLoop();
  }

  return { mount, sizeTo, render, setSelection, setGlide, stop, kick };
}
