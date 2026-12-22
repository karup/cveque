// Small helpers shared by the environment page files. Everything here is
// plain DOM: text only through textContent, no innerHTML, no style attributes
// in markup (the few values that must vary per element go in as CSS custom
// properties through the style object, which the strict CSP allows).

import { PRODUCT_LOGOS } from './icons.js';

export const SVG_NS = 'http://www.w3.org/2000/svg';

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function svgEl(tag, attrs) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

export function fmtInt(n) {
  return new Intl.NumberFormat('en-US').format(n);
}

// A date as people read it: "18 Dec 2026", in UTC like the rest of the page.
export function fmtDate(iso) {
  if (!iso) return '';
  const date = new Date(iso.length === 10 ? iso + 'T00:00:00Z' : iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);
}

// A short date for the tile tags: "18 Dec", no year.
export function fmtDay(iso) {
  if (!iso) return '';
  const date = new Date(iso.length === 10 ? iso + 'T00:00:00Z' : iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(date);
}

export function plural(n, word) {
  return n + ' ' + word + (n === 1 ? '' : 's');
}

// The priority glyphs, the same shapes as on the list page: a red diamond for
// P1+, coloured circles for the rest, a dashed one for what is unknown. The
// shape carries the meaning, so colour is never the only sign.
export function glyph(kind) {
  const svg = svgEl('svg', { class: 'g', viewBox: '0 0 22 22', 'aria-hidden': 'true' });
  if (kind === 'p1x') {
    svg.append(svgEl('path', { d: 'M11 1 21 11 11 21 1 11Z', fill: 'var(--p1x)' }));
  } else if (kind === 'none') {
    svg.append(
      svgEl('circle', {
        cx: 11,
        cy: 11,
        r: 7,
        fill: 'none',
        stroke: 'var(--p4)',
        'stroke-width': 2.5,
        'stroke-dasharray': '4 3',
      })
    );
  } else {
    const color = { p1: 'var(--p1)', p2: 'var(--p2)', p3: 'var(--p3)', p4: 'var(--p4)' }[kind] ?? 'var(--p4)';
    svg.append(svgEl('circle', { cx: 11, cy: 11, r: 8, fill: color }));
  }
  return svg;
}

// The glyph of one deadline: red diamond for 3 days, orange for 14, violet
// for 60, grey for "at the next upgrade".
export function deadlineGlyph(days) {
  if (days === 3) return glyph('p1x');
  if (days === 14) return glyph('p1');
  if (days === 60) return glyph('p2');
  return glyph('p4');
}

// One count sign: the deadline's glyph and the number, so colour is never the
// only sign and the number is always there.
export function sign(glyphKind, n) {
  const span = el('span', 'sign');
  span.setAttribute('aria-hidden', 'true');
  span.append(glyph(glyphKind));
  span.append(el('b', null, String(n)));
  return span;
}

// The icon of one system: the product's filled logo when we have one, else the
// role's line icon from the environment, else two letters. roleIcons maps a
// kind to its line path.
export function iconNode(kind, name, roleIcons) {
  const box = el('span', 'icon');
  box.setAttribute('aria-hidden', 'true');
  const logo = PRODUCT_LOGOS[kind];
  if (logo) {
    const svg = svgEl('svg', { viewBox: '0 0 24 24' });
    svg.append(svgEl('path', { fill: '#' + logo[0], d: logo[1] }));
    box.append(svg);
    return box;
  }
  const line = roleIcons && roleIcons.get(kind);
  if (line) {
    const svg = svgEl('svg', { viewBox: '0 0 24 24' });
    svg.append(svgEl('path', { fill: 'none', stroke: 'currentColor', 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', d: line }));
    box.append(svg);
    return box;
  }
  const words = String(name || kind).trim().split(/\s+/);
  const letters = words.length >= 2 ? words[0][0] + words[1][0] : String(name || kind).slice(0, 2);
  box.append(el('b', null, letters.toUpperCase()));
  return box;
}

// --- focus that survives a re-render ------------------------------------
// The page rebuilds its lists often (every lookup answer, every change). The
// focus must stay where it was: an element that is rebuilt carries the same
// data-focus-key, so focus can be put back on the same control.

let focusKey = null;
let focusSel = null;

export function captureFocus() {
  const active = document.activeElement;
  if (!active || !active.dataset || active.dataset.focusKey === undefined) {
    focusKey = null;
    return;
  }
  focusKey = active.dataset.focusKey;
  focusSel =
    typeof active.selectionStart === 'number' ? [active.selectionStart, active.selectionEnd] : null;
}

export function restoreFocus() {
  if (focusKey === null) return;
  const key = focusKey;
  const sel = focusSel;
  focusKey = null;
  focusSel = null;
  // the keys are unique across the page, so one search finds the same control
  const target = document.querySelector('[data-focus-key="' + cssEscape(key) + '"]');
  if (!target) return;
  target.focus({ preventScroll: true });
  if (sel && typeof target.setSelectionRange === 'function') {
    try {
      target.setSelectionRange(sel[0], sel[1]);
    } catch {
      // some inputs refuse a selection: the focus itself is what matters
    }
  }
}

// CSS.escape is not in every browser this page must run in; this covers the
// keys used here (plain words, dashes and colons).
function cssEscape(value) {
  return String(value).replace(/(["\\])/g, '\\$1');
}

// --- the live region ------------------------------------------------------

export function makeAnnouncer(node) {
  let timer = null;
  return {
    say(message) {
      node.textContent = '';
      clearTimeout(timer);
      // one tick later so the same text replacing itself is announced again
      timer = setTimeout(() => {
        node.textContent = message;
      }, 30);
    },
  };
}