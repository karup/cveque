// The quadrant sublabels sit on the tinted quadrant washes, so their contrast
// is measured against panel + 7% of the quadrant colour, not against plain
// panel. This keeps both themes above the 4.5:1 bar from the tokens in
// site/styles.css.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const css = readFileSync(fileURLToPath(new URL('../site/styles.css', import.meta.url)), 'utf8');

/** The token values of one :root block, e.g. the light or the dark one. */
function tokensOf(blockName) {
  const start = css.indexOf(blockName);
  assert.ok(start >= 0, 'block not found: ' + blockName);
  const end = css.indexOf('}', start);
  const block = css.slice(start, end);
  const tokens = {};
  for (const match of block.matchAll(/--([\w-]+)\s*:\s*([^;]+);/g)) {
    tokens[match[1]] = match[2].trim();
  }
  return tokens;
}

const hexToRgb = (h) => {
  h = h.trim();
  if (h.length === 4) h = '#' + h[1] + h[1] + h[2] + h[2] + h[3] + h[3];
  assert.match(h, /^#[0-9a-f]{6}$/i);
  return [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
};

const luminance = (rgb) => {
  const f = (v) => {
    v /= 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]);
};

const contrast = (a, b) => {
  const [l1, l2] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
};

// the canvas paints panel, then the quadrant wash at 7% alpha on top
const over = (fg, bg, alpha) => fg.map((v, i) => Math.round(v * alpha + bg[i] * (1 - alpha)));

test('quadrant sublabels keep 4.5:1 on the tinted washes in both themes', () => {
  const themes = {
    light: tokensOf(':root{'),
    dark: tokensOf('@media (prefers-color-scheme:dark){'),
  };
  for (const [name, tokens] of Object.entries(themes)) {
    const panel = hexToRgb(tokens.panel);
    const ink2 = hexToRgb(tokens['ink-2']);
    for (const q of ['p1', 'p2', 'p3', 'p4']) {
      const tinted = over(hexToRgb(tokens[q]), panel, 0.07);
      const ratio = contrast(ink2, tinted);
      assert.ok(
        ratio >= 4.5,
        name + ' ' + q + ': sublabel contrast ' + ratio.toFixed(2) + ':1 is under 4.5:1'
      );
    }
  }
});

// Task 48, point 9: the priorities that carry meaning on their own, and the
// edge of the controls, keep 3:1 on the page and on white in the light theme;
// the triage line, small and bold, keeps 4.5:1 in the dark theme.
test('the light p1, p4 and edge keep 3:1 on the page and on white', () => {
  const tokens = tokensOf(':root{');
  const page = hexToRgb(tokens.page);
  const white = [255, 255, 255];
  for (const name of ['p1', 'p4', 'edge']) {
    const rgb = hexToRgb(tokens[name]);
    assert.ok(contrast(rgb, page) >= 3, name + ' on page: ' + contrast(rgb, page).toFixed(2) + ':1');
    assert.ok(contrast(rgb, white) >= 3, name + ' on white: ' + contrast(rgb, white).toFixed(2) + ':1');
  }
});

test('the dark triage line keeps 4.5:1 on the page and on the panel', () => {
  const tokens = tokensOf('@media (prefers-color-scheme:dark){');
  const page = hexToRgb(tokens.page);
  const panel = hexToRgb(tokens.panel);
  const triage = hexToRgb(tokens.triage);
  assert.ok(contrast(triage, page) >= 4.5, 'on page: ' + contrast(triage, page).toFixed(2) + ':1');
  assert.ok(contrast(triage, panel) >= 4.5, 'on panel: ' + contrast(triage, panel).toFixed(2) + ':1');
});

// Task 69: the "Public exploit" label wears the normal text colour, never
// red (red is only for attacked), and keeps 4.5:1 on the page and on the
// panel in both themes.
test('the public exploit label keeps 4.5:1 in both themes', () => {
  const rule = css.match(/^\.tag-exploit\{[^}]*\}/m);
  assert.ok(rule, 'the .tag-exploit rule is in styles.css');
  assert.match(rule[0], /color:var\(--ink\)/, 'the label wears the normal text colour');
  const themes = {
    light: tokensOf(':root{'),
    dark: tokensOf('@media (prefers-color-scheme:dark){'),
  };
  for (const [name, tokens] of Object.entries(themes)) {
    const ink = hexToRgb(tokens.ink);
    for (const bgName of ['page', 'panel']) {
      const ratio = contrast(ink, hexToRgb(tokens[bgName]));
      assert.ok(ratio >= 4.5, name + ' ink on ' + bgName + ': ' + ratio.toFixed(2) + ':1 is under 4.5:1');
    }
  }
});
