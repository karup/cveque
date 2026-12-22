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
