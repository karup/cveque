// The picture of the first page: every CVE a dot, severity by likelihood.
// The dots come from the answer (dots for the others, first for the ranked
// top), the colours from the page's own variables, and the picture is drawn
// on demand: hover, period change, scheme change. No loop runs here.

// A stable number from an index, so a crowd of dots keeps its shape.
function rnd(i) {
  const v = Math.sin(i * 127.1) * 43758.5453;
  return v - Math.floor(v);
}

// A stable number from a string, so a ranked dot keeps its scatter.
function seedOf(str) {
  let h = 0;
  const s = String(str);
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return h;
}

// The scatter of one ranked dot: up to 4 px each way from a fixed seed, so
// the dots lie in a cloud like the design and not in stripes where many
// share a severity or a likelihood.
function scatter(t) {
  const sd = seedOf(t.cve || '');
  return { dx: (rnd(sd) - 0.5) * 8, dy: (rnd(sd + 977) - 0.5) * 8 };
}

const DOT_VAR = { 0: '--p1x', 1: '--p1', 2: '--p2', 3: '--p3', 4: '--p4' };

export function createPlot(canvas, labels) {
  let g = null;
  let width = 0;
  let height = 0;
  let data = null;
  let hot = null; // the cve of the marked row, or null
  let colors = null;

  function mount() {
    if (g) return;
    g = canvas.getContext('2d');
    window
      .matchMedia('(prefers-color-scheme: dark)')
      .addEventListener('change', () => {
        colors = null;
        paint();
      });
  }

  function palette() {
    if (colors) return colors;
    const css = getComputedStyle(document.documentElement);
    const read = (n) => css.getPropertyValue(n).trim();
    const out = { edge: read('--edge'), page: read('--panel'), ink: read('--ink'), ink2: read('--ink-2') };
    for (const [k, name] of Object.entries(DOT_VAR)) out[k] = read(name);
    colors = out;
    return out;
  }

  function sizeTo(w, h) {
    mount();
    width = w;
    height = h;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, Math.round(w * dpr));
    canvas.height = Math.max(1, Math.round(h * dpr));
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    paint();
  }

  // the axes, the way the mock says them
  const X = (e) => 6 + Math.cbrt(e) * (width - 22);
  const Xq = (q) => 6 + (q / 220) * (width - 22);
  const Y = (s10) => 34 + (1 - s10 / 100) * (height - 100);

  function setData(d) {
    data = d;
    paint();
  }

  function setHot(cve) {
    hot = cve || null;
    paint();
  }

  // the row under a point, for the canvas answering the pointer: the nearest
  // ranked top within a finger's width, or null
  function hit(x, y) {
    if (!data) return null;
    let best = null;
    let bestD = 14;
    for (const t of data.first || []) {
      if (t.cvss == null || t.epss == null) continue;
      const s = scatter(t);
      const dx = X(t.epss) + s.dx - x;
      const dy = Y(t.cvss * 10) + s.dy - y;
      const d = Math.hypot(dx, dy);
      if (d < bestD) {
        bestD = d;
        best = t.cve;
      }
    }
    return best;
  }

  function diamond(x, y, q, color) {
    g.save();
    g.translate(x, y);
    g.rotate(Math.PI / 4);
    g.fillStyle = color;
    g.strokeStyle = colors.page;
    g.lineWidth = 2;
    g.beginPath();
    g.roundRect(-q, -q, q * 2, q * 2, 1.5);
    g.stroke();
    g.fill();
    g.restore();
  }

  function circle(x, y, q, color) {
    g.fillStyle = color;
    g.strokeStyle = colors.page;
    g.lineWidth = 2;
    g.beginPath();
    g.arc(x, y, q + 0.5, 0, 7);
    g.stroke();
    g.fill();
  }

  function put(x, y, text, cls) {
    const span = document.createElement('span');
    if (cls) span.className = cls;
    span.textContent = text;
    span.style.left = x + 'px';
    span.style.top = y + 'px';
    labels.append(span);
    return span;
  }

  function paint() {
    if (!g || !width || !height) return;
    const c = palette();
    g.clearRect(0, 0, width, height);
    // the two dashed guides, at 0.2 EPSS and at severity 6
    g.strokeStyle = c.edge;
    g.globalAlpha = 0.55;
    g.setLineDash([3, 5]);
    g.beginPath();
    g.moveTo(X(0.2), 24);
    g.lineTo(X(0.2), height - 58);
    g.moveTo(0, Y(60));
    g.lineTo(width, Y(60));
    g.stroke();
    g.setLineDash([]);
    g.globalAlpha = 1;
    if (!data) {
      labels.replaceChildren();
      put(0, 0, 'More severe ↑', 'zone');
      put(0, height - 52, 'Attacks unlikely', 'zone');
      const right = put(0, height - 52, 'Attacks likely →', 'zone');
      right.style.left = 'auto';
      right.style.right = '0px';
      return;
    }
    // the others: a crowd of small dots per group, more of them darker
    for (const [idx, s10, q, n] of data.dots || []) {
      g.fillStyle = c[idx] || c['4'];
      const k = Math.min(n, 14);
      g.globalAlpha = n > 14 ? Math.min(0.75, 0.3 + Math.log10(n) / 6) : 0.36;
      for (let j = 0; j < k; j++) {
        g.beginPath();
        g.arc(Xq(q) + (rnd(idx + j * 0.37) - 0.5) * 9, Y(s10) + (rnd(idx + 0.5 + j * 0.71) - 0.5) * 13, 1.9, 0, 7);
        g.fill();
      }
    }
    g.globalAlpha = 1;
    // the ranked top, the most urgent last so it sits on top; red is a
    // diamond, orange a circle, so the shape carries the priority too
    const q = (data.first || []).length > 200 ? 4 : 5;
    for (const t of [...(data.first || [])].reverse()) {
      if (t.cvss == null || t.epss == null) continue;
      const s = scatter(t);
      const x = X(t.epss) + s.dx;
      const y = Y(t.cvss * 10) + s.dy;
      if (t.priority === 'P1+') diamond(x, y, q, c['0']);
      else circle(x, y, q, c['1']);
    }
    // the axes and the marked row
    labels.replaceChildren();
    put(0, 0, 'More severe ↑', 'zone');
    put(0, height - 52, 'Attacks unlikely', 'zone');
    const right = put(0, height - 52, 'Attacks likely →', 'zone');
    right.style.left = 'auto';
    right.style.right = '0px';
    const hotRow = hot ? (data.first || []).find((t) => t.cve === hot) : null;
    if (hotRow && hotRow.cvss != null && hotRow.epss != null) {
      const s = scatter(hotRow);
      const x = X(hotRow.epss) + s.dx;
      const y = Y(hotRow.cvss * 10) + s.dy;
      diamond(x, y, 9, c[hotRow.priority === 'P1+' ? '0' : '1']);
      const label = put(
        Math.min(width - 60, Math.max(60, x)),
        y,
        hotRow.name || hotRow.cve,
        'at'
      );
    }
  }

  return { mount, sizeTo, setData, setHot, hit, paint };
}