// The drawing view: the tiles over the canvas, the dock to drag from, the
// suggestions around the selected tile and the card at the side. It owns the
// switch between the drawing and the lists (remembered, drawing from 700 px),
// the arrangement (Layers, Urgency) and the pause of the motion. Every
// change goes through the store, so each drop can be undone.

import { computeLayout, freeAngle, narrowHeight } from './layout.js';
import { createScene, springStep } from './scene.js';
import { createTiles } from './tiles.js';
import { createDock } from './dock.js';
import { createDrag } from './drag.js';
import { el, iconNode, glyph, ownSentence, fmtInt, exploitTag, leadsTag, signFor, countsOf, moreButton, lessButton } from './dom.js';
import { likely } from '../latest/model.js';
import { productsOf } from './could.js';
import { sourceOf } from './options.js';
import { reachText, versionField, chipGroup, helpNode, removeButton, kindName, productField, notLookedUp, NOT_LOOKED_UP_TEXT } from './details.js';
import { branchIcon, displayName as repoName, headLines as repoHeadLines, bodyNodes as repoBodyNodes, cardRowWhere, listRowWhere } from './repo.js';
import { whatWouldHelp, reachOf } from '../env/brain.js';
import {
  INTERNET,
  addSystem,
  connect,
  putInFront,
  removeSystem,
  place,
  setVersion,
  usersOf,
} from '../env/graph.js';
import { readStored, writeStored } from '../keys.js';
import { specialReason } from '../words.js';
import { priorityText } from '../logic.js';
import { refusedVersionWords } from './sentences.js';
import { updateText, repairsText } from '../version-text.js';
import { versionChoice } from '../version-choice.js';
import { createNotMineLine } from '../env/not-mine-line.js';
import { firstChoice, counterRows, cardRows, headingCount } from './rows.js';

// The label of each counter, as the counters in page.js name them, for the
// heading of the card list a pressed counter narrows and the sentence of a
// system without any. The signs of the rows come from signFor (dom.js). The
// rows of a pressed counter come from counterRows (rows.js).
const COUNTER_LABEL = {
  p1plus: 'P1+',
  p1: 'P1',
  p2: 'P2',
  p3: 'P3',
  p4: 'P4',
  unscored: 'not rated yet',
  hand: 'check by hand',
};
// The sentence of a system without any of the counter's CVEs. The
// priorities follow the counter's own words; "not rated yet" is said the other way round, and "check by hand"
// is a verb, so its sentence reads "needs a check by hand".
const COUNTER_NONE = {
  p1plus: 'None of its CVEs is P1+.',
  p1: 'None of its CVEs is P1.',
  p2: 'None of its CVEs is P2.',
  p3: 'None of its CVEs is P3.',
  p4: 'None of its CVEs is P4.',
  unscored: 'All of its CVEs are rated.',
  hand: 'None of its CVEs needs a check by hand.',
};

const FORM_KEY = 'cveque-env-form';
const ARRANGE_KEY = 'cveque-env-arrange';

// The one place that says "phone": below 700 px, or a low touch screen (a
// phone on its side, where a picture that takes the finger would fill the
// window and leave no place to scroll). There the picture stands in the page
// for looking and tapping, whatever the wide window stored, and the stored
// choices wait for the wide window. styles.css asks the same question.
const PHONE = window.matchMedia('(max-width:699px), (max-height:480px) and (pointer:coarse)');
function onPhone() {
  return PHONE.matches;
}

// The one line under the switch of the drawing: what the arrangement means.
// The dashed line is a link the internet cannot reach: scene.js draws it
// dashed when one of its two ends is not exposed. The red line is an open way
// in from the internet to a system that carries a P1+ or a P1. In urgency the
// tiles are sized by what is left to fix, so the biggest is the first.
const MEANING = {
  layers: 'Red line: a way in from the internet to an urgent CVE. Dashed: a link the internet cannot reach.',
  urgency: 'Bigger: more to fix first.',
};

export function createMap(ctx) {
  let form = readForm();
  let arrange = readArrangement();
  let selected = null;
  const shownAll = new Set(); // the lists of this page that are shown in full
  let paused = false;
  let mounted = false;

  const scene = createScene({
    reducedMotion: () => window.matchMedia('(prefers-reduced-motion: reduce)').matches,
    motionPaused: () => paused,
    viewOpen: () => ctx.visible && ctx.visible(),
  });
  const tiles = createTiles(ctx);
  const dock = createDock(ctx);
  const drag = createDrag(ctx);
  // The short line of the world list of an empty drawing: the same
  // line as elsewhere, under the head of that list.
  const worldLine = ctx.notMine ? createNotMineLine({ notMine: ctx.notMine, short: true, heading: '#map-first-title' }) : null;

  // --- what the tiles, the dock and the drag ask of the page --------------

  ctx.countsOf = countsOf;

  ctx.reachOf = (state, id) => (state.reach && state.reach.get(id)) || null;

  ctx.isGuard = (kind) => {
    const entry = ctx.store.state.knowledge && ctx.store.state.knowledge.get(kind);
    return !!(entry && entry.inFront && entry.stops);
  };

  ctx.dockSort = () => {
    const knowledge = ctx.store.state.knowledge;
    const system = selected ? ctx.store.state.drawing.systems.find((s) => s.id === selected) : null;
    const wanted = new Set();
    if (system && knowledge) {
      const entry = knowledge.get(system.kind);
      for (const id of (entry && entry.goesWith) || []) wanted.add(id);
      for (const offer of whatWouldHelp(ctx.store.state.drawing, system.id, ctx.store.state.rawFindings, knowledge) || []) {
        wanted.add(offer.kind);
      }
    }
    return (a, b) => {
      const wa = wanted.has(a.id) ? 0 : 1;
      const wb = wanted.has(b.id) ? 0 : 1;
      // only the wanted-ness is compared; the sort is stable, so the dock's
      // own order (the common ones first, then by group) is kept within
      return wa - wb;
    };
  };

  ctx.startDrag = (ev, source) => drag.start(ev, source);
  ctx.justDropped = () => drag.justDropped();
  ctx.selectedId = () => selected;
  // the one "phone" say, for the drag: nothing drags on a phone
  ctx.onPhone = onPhone;

  ctx.select = (id, opts) => {
    selected = id;
    // the selection changes the box (the card shrinks it), so the layout is
    // recomputed; the tiles glide to their new places
    refresh();
    // opening a card puts the focus in it, so the keyboard never drops to the
    // page: its Version field, or its heading when there is none; a press that
    // asks for a tag (focusRef) goes into the tag field of a repo
    if (id) focusCard(id, opts && opts.focusRef);
  };

  function focusCard(id, focusRef) {
    const card = document.getElementById('map-card');
    if (!card || card.hidden) return;
    // on a phone the focus goes to the heading, not into the version field:
    // a focused field would open the keyboard over the picture
    const target = onPhone()
      ? card.querySelector('h2')
      : (focusRef ? card.querySelector('[data-focus-key="card-ref-' + id + '"]') : null) ||
        card.querySelector('[data-focus-key="card-ver-' + id + '"]') ||
        card.querySelector('h2');
    if (target) target.focus({ preventScroll: true });
  }

  // after a remove anywhere: the card closes on the removed system
  ctx.afterRemove = (id) => {
    if (selected === id) {
      selected = null;
    }
  };

  // A drop names the system from the knowledge ("Sign-in (IAM)", never the
  // kind id "signin"), and the note starts with that name and a capital. A
  // chip carries its version: it goes through the one check of the page
  // (ctx.versionFor, the check of addFromOption), before the change, and a
  // version the data refuses is left empty and the sentence says it, with the
  // words the fields say. A source that is only a kind (a text) has no
  // version, and nothing changes for it.
  ctx.dropOnEmpty = (source) => {
    const data = sourceOf(source);
    const knowledge = ctx.store.state.knowledge;
    const name = data.name || kindName(knowledge, data.kind);
    const { version, refused } = ctx.versionFor(data);
    let text = name + ' added';
    if (refused) text += refusedVersionWords(refused);
    const addedId = 't' + (ctx.store.state.drawing.seq + 1);
    ctx.setDrawing((drawing) => {
      const added = addSystem(drawing, data.kind, { name, products: data.products || null, version });
      return place(added, added.systems[added.systems.length - 1].id, knowledge);
    }, text, { kind: 'add', systemId: addedId });
  };

  ctx.dropOnTile = (source, tileId) => {
    const data = sourceOf(source);
    const knowledge = ctx.store.state.knowledge;
    const name = data.name || kindName(knowledge, data.kind);
    const { version, refused } = ctx.versionFor(data);
    let text = name + ' added';
    if (refused) text += refusedVersionWords(refused);
    const addedId = 't' + (ctx.store.state.drawing.seq + 1);
    ctx.setDrawing((drawing) => {
      const added = addSystem(drawing, data.kind, { name, products: data.products || null, version });
      const guardId = added.systems[added.systems.length - 1].id;
      if (ctx.isGuard(data.kind)) return putInFront(added, guardId, [tileId]);
      return connect(added, tileId, guardId).drawing || added;
    }, text, { kind: 'add', systemId: addedId });
  };

  ctx.moveTile = (id, targetId) => {
    if (id === targetId) return;
    const linked = connect(ctx.store.state.drawing, targetId, id);
    if (!linked.drawing) {
      // connect can refuse (a loop, already there): say why, add nothing
      refuse(linked.reason);
      return;
    }
    ctx.setDrawing(() => linked.drawing, 'Connected');
  };

  // A refused connection is reported in the note and the live region.
  function refuse(reason) {
    const text = reason || 'That connection is not possible';
    if (ctx.showNote) ctx.showNote(text);
    if (ctx.say) ctx.say(text);
  }

  ctx.removeTile = (id) => {
    const system = ctx.store.state.drawing.systems.find((s) => s.id === id);
    ctx.setDrawing(
      (drawing) => removeSystem(drawing, id, ctx.store.state.knowledge),
      (system ? system.name : 'The system') + ' removed'
    );
    if (selected === id) selected = null;
  };

  // --- the pieces of the view ---------------------------------------------

  function init() {
    if (mounted) return;
    mounted = true;
    const map = document.getElementById('env-map');
    const area = document.getElementById('map-area');
    scene.mount(area);
    tiles.mount(area);
    dock.mount(map);
    document.getElementById('map-pause').addEventListener('click', () => {
      paused = !paused;
      const btn = document.getElementById('map-pause');
      btn.setAttribute('aria-pressed', String(paused));
      btn.textContent = paused ? 'Resume motion' : 'Pause motion';
      syncMotion();
      cancelGlide(); // a pause stands the tiles in place at once
      scene.kick();
    });
    window.matchMedia('(prefers-reduced-motion: reduce)').addEventListener('change', () => {
      syncMotion();
      cancelGlide();
    });
    syncMotion();
    for (const btn of document.querySelectorAll('#map-bar .seg [data-arrange]')) {
      btn.addEventListener('click', () => {
        arrange = btn.dataset.arrange;
        write(ARRANGE_KEY, arrange);
        markArrange();
        refresh();
      });
    }
    // a click on the empty part of the drawing lets the selection go, as a
    // drawing does everywhere; the click a drop leaves behind does not count
    area.addEventListener('click', (event) => {
      if (!selected || event.target.closest('button')) return;
      if (ctx.justDropped && ctx.justDropped()) return;
      ctx.select(null);
    });
    document.getElementById('form-drawing').addEventListener('click', () => setForm('drawing'));
    document.getElementById('form-lists').addEventListener('click', () => setForm('lists'));
    // the keyboard on the picture: arrows walk the tiles, Delete removes the
    // focused one (the undo lives in the note), Escape closes the card and
    // puts the focus back on the tile. On a phone the picture stands whatever
    // the form says, so the keys work there too, with a keyboard.
    document.addEventListener('keydown', (event) => {
      if (!(ctx.visible && ctx.visible()) || (!onPhone() && currentForm() !== 'drawing')) return;
      const active = document.activeElement;
      const onTile = !!(active && active.classList && active.classList.contains('tile'));
      const step = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0] }[event.key];
      if (onTile && step) {
        event.preventDefault();
        const target = nearestTile(active.dataset.id, step[0], step[1]);
        const btn = target && document.querySelector('.tile[data-id="' + target + '"]');
        if (btn) btn.focus();
        return;
      }
      if (onTile && event.key === 'Delete') {
        event.preventDefault();
        ctx.removeTile(active.dataset.id);
        return;
      }
      // an open panel takes the Escape; the card behind it stays
      if (event.key === 'Escape' && selected && !document.querySelector('dialog[open]')) {
        const id = selected;
        ctx.select(null);
        const btn = document.querySelector('.tile[data-id="' + id + '"]');
        if (btn) btn.focus();
      }
    });
    // a resize renders once per frame, not on every event
    let resizeRaf = 0;
    window.addEventListener('resize', () => {
      if (resizeRaf) return;
      resizeRaf = requestAnimationFrame(() => {
        resizeRaf = 0;
        refresh();
      });
    });
    // leaving the view stops the drawing and takes the class off; coming back
    // starts it again and puts it on, so the page follows the view
    new MutationObserver(() => {
      applyForm();
      if (ctx.visible && ctx.visible()) scene.kick();
      else scene.stop();
    }).observe(document.body, { attributes: true, attributeFilter: ['data-view'] });
    markArrange();
  }

  // Reduced motion or pause: nothing moves by itself.
  function syncMotion() {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    document.body.classList.toggle('no-motion', paused || reduced);
  }

  function markArrange() {
    for (const btn of document.querySelectorAll('#map-bar .seg [data-arrange]')) {
      btn.setAttribute('aria-pressed', String(btn.dataset.arrange === arrange));
    }
    const mean = document.getElementById('map-mean');
    // on a phone the picture always wears layers, whatever is stored
    if (mean) mean.textContent = MEANING[onPhone() ? 'layers' : arrange] || '';
  }

  function setForm(next) {
    form = next;
    write(FORM_KEY, form);
    applyForm();
    refresh();
  }

  // The form on screen: the stored one, or drawing from 700 px and lists
  // below it. Drawing needs the width; lists never do. The stored choice is
  // the choice of the wide window; a phone never reads it and never writes it.
  function currentForm() {
    const wide = window.innerWidth >= 700;
    const chosen = form || (wide ? 'drawing' : 'lists');
    return chosen === 'drawing' && wide ? 'drawing' : 'lists';
  }

  // The picture stands: on a wide window as the form says; on a phone always,
  // whatever the form says, but never with nothing but the internet in the
  // drawing (there is nothing to draw, and the lists carry the work).
  function pictureStands(state) {
    if (onPhone()) return state.drawing.systems.some((s) => s.kind !== INTERNET);
    return currentForm() === 'drawing';
  }

  function applyForm() {
    const phone = onPhone();
    const chosen = currentForm() === 'drawing';
    const stands = pictureStands(ctx.store.state);
    const live = stands && !!(ctx.visible && ctx.visible());
    document.getElementById('form-drawing').setAttribute('aria-pressed', String(form ? form === 'drawing' : chosen));
    document.getElementById('form-lists').setAttribute('aria-pressed', String(form ? form === 'lists' : !chosen));
    document.getElementById('env-map').hidden = !stands;
    // on a phone the lists stand below the picture and never go away; on a
    // wide window they go while the drawing is open, as today
    document.getElementById('env-cols').hidden = !phone && chosen;
    // the bar keeps only the pause on a phone: the two switches go, the
    // picture and its meaning stay above it. The bar itself never hides:
    // on a wide window it stays with the lists, because it holds the way
    // back to the drawing.
    document.getElementById('map-bar').hidden = false;
    const formSeg = document.querySelector('#map-bar .seg:not(:has([data-arrange]))');
    if (formSeg) formSeg.hidden = phone;
    for (const seg of document.querySelectorAll('#map-bar .seg:has([data-arrange])')) {
      seg.hidden = phone || !chosen;
    }
    document.getElementById('map-pause').hidden = !stands;
    document.getElementById('map-mean').hidden = !stands;
    // body.map-open stops the page from scrolling and hides the foot: never
    // on a phone, where the picture stands in the page and the lists follow
    document.body.classList.toggle('map-open', live && !phone);
    markArrange();
    if (live) scene.kick();
    else scene.stop();
  }

  let lastLayout = null;
  let lastBox = null; // {l,t,r,b} the box the tiles were laid out in
  let lastView = null; // {state, layout}, kept so selecting need not recompute
  let glideRaf = 0;

  function refresh() {
    if (!mounted) return;
    const state = ctx.store.state;
    applyForm();
    const phone = onPhone();
    if (!pictureStands(state)) return;
    const area = document.getElementById('map-area');
    const areaW = area.clientWidth || 800;
    const map = document.getElementById('env-map');
    let areaH = area.clientHeight || 500;
    if (phone) {
      // the picture takes the height it needs, from the same file that lays
      // it out, and the lists follow it in the page
      areaH = narrowHeight(state.drawing, areaW);
      map.style.height = areaH + 'px';
    } else if (map.style.height) {
      map.style.height = '';
    }
    scene.sizeTo(areaW, areaH);
    // the tiles get the box without the dock (82 + 12) and, when it is open,
    // without the card (304 + 16); a phone has neither: the dock is out, and
    // the card is a sheet over the picture, so it takes no width
    const cardOpen =
      !phone &&
      (!!selected || (areaW >= FIRST_MIN_WIDTH && (firstRows(state).length > 0 || ctx.could().rows.length > 0)));
    const width = Math.max(240, areaW - (cardOpen ? 320 : 0));
    const height = phone ? areaH : Math.max(240, areaH - 94);
    lastBox = { l: 0, t: 0, r: width, b: height };
    const rank = urgencyRank(state);
    const weights = new Map();
    for (const row of state.findings) {
      const w = (weights.get(row.system) || 0) + (row.priority === 'P1+' ? 3 : row.priority === 'P1' ? 1 : 0);
      weights.set(row.system, w);
    }
    // on a phone the arrangement is always layers, whatever is stored
    const layout = computeLayout(state.drawing, {
      mode: phone ? 'layers' : arrange,
      width,
      height,
      rank,
      weights,
      narrow: phone,
    });
    const withReach = Object.assign({}, state, { reach: reachOf(state.drawing, state.knowledge), could: ctx.could().bySystem });
    const prevPositions = lastLayout ? lastLayout.positions : null;
    lastLayout = layout;
    lastView = { state: withReach, layout };
    scene.render(withReach, layout, selected);
    renderSelection();
    dock.render(state);
    startGlide(prevPositions, layout.positions);
  }

  // The nearest tile in an arrow direction: the way along leads, the way
  // across counts three times, so the pick stays in the cone.
  function nearestTile(id, ux, uy) {
    if (!lastView) return null;
    const from = lastView.layout.positions.get(id);
    if (!from) return null;
    let best = null;
    let bestScore = Infinity;
    for (const [other, p] of lastView.layout.positions) {
      if (other === id) continue;
      const dx = p.x - from.x;
      const dy = p.y - from.y;
      const along = dx * ux + dy * uy;
      if (along <= 0) continue;
      const across = Math.abs(dx * uy - dy * ux);
      const score = along + across * 3;
      if (score < bestScore) {
        bestScore = score;
        best = other;
      }
    }
    return best;
  }

  // --- the glide ------------------------------------------------------------
  // The tiles move to their new places with the spring of scene.js, by
  // transform, and the canvas reads the same offsets. The first picture and a
  // pause stand in place; reduced motion stands in place too.

  function motionOK() {
    return !paused && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  function cancelGlide() {
    if (glideRaf) cancelAnimationFrame(glideRaf);
    glideRaf = 0;
    scene.setGlide(null);
  }

  function startGlide(prev, next) {
    cancelGlide();
    if (!prev || !prev.size || !motionOK()) return;
    const area = document.getElementById('map-area');
    const off = new Map(); // id -> where the tile still stands off its place
    const vel = new Map(); // id -> the speed of that walk
    for (const [id, p] of next) {
      const old = prev.get(id);
      if (!old) continue; // a new tile stands where it lands
      const o = { x: old.x - p.x, y: old.y - p.y };
      if (Math.abs(o.x) < 0.5 && Math.abs(o.y) < 0.5) continue;
      off.set(id, o);
      vel.set(id, { x: 0, y: 0 });
    }
    if (!off.size) return;
    let last = performance.now();
    const began = last;
    const step = (now) => {
      const dt = (now - last) / 16.7;
      last = now;
      let settled = true;
      for (const [id, o] of off) {
        const v = vel.get(id);
        const nx = springStep(o.x, v.x, 0, dt);
        const ny = springStep(o.y, v.y, 0, dt);
        o.x = nx.x;
        v.x = nx.v;
        o.y = ny.x; // the spring returns {x, v}: the walk of this axis
        v.y = ny.v;
        if (
          Math.abs(o.x) < 0.4 &&
          Math.abs(o.y) < 0.4 &&
          Math.abs(v.x) < 0.4 &&
          Math.abs(v.y) < 0.4
        ) {
          o.x = 0;
          o.y = 0;
        } else {
          settled = false;
        }
        const btn = area.querySelector('.tile[data-id="' + id + '"]');
        if (btn) btn.style.transform = o.x || o.y ? 'translate(' + o.x + 'px, ' + o.y + 'px)' : '';
      }
      scene.setGlide(new Map(off));
      // a glide ends at the latest after two seconds, even if the spring
      // still whispers: the tiles stand in place then
      if (settled || now - began > 2000) {
        for (const [id, o] of off) {
          o.x = 0;
          o.y = 0;
          const btn = area.querySelector('.tile[data-id="' + id + '"]');
          if (btn) btn.style.transform = '';
        }
        glideRaf = 0;
        scene.setGlide(null);
        return;
      }
      glideRaf = requestAnimationFrame(step);
    };
    glideRaf = requestAnimationFrame(step);
  }

  // The marks, the card and the suggestions for the current selection, without
  // recomputing the layout or starting the picture anew.
  function renderSelection() {
    if (!lastView) return;
    const { state, layout } = lastView;
    tiles.render(state, layout, {
      countsOf: ctx.countsOf,
      reachOf: ctx.reachOf,
      selected,
      dimmed: dimmedSet(state),
    });
    renderSuggestions(state, layout);
    renderCard(state);
    renderFirst(state);
    scene.setSelection(selected);
  }

  // The most urgent first, as a rank for the "Urgency" arrangement.
  function urgencyRank(state) {
    const rank = new Map();
    const order = { 'P1+': 0, P1: 1, P2: 2, P3: 3, P4: 4 };
    for (const row of state.findings) {
      const r = order[row.priority] ?? 5;
      const cur = rank.get(row.system);
      if (cur === undefined || r < cur) rank.set(row.system, r);
    }
    return rank;
  }

  // The tiles the current counter filter hides: those without a finding of the
  // chosen priority (or without a maybe finding for "check by hand").
  function dimmedSet(state) {
    const filter = ctx.currentFilter ? ctx.currentFilter() : null;
    if (!filter) return null;
    const have = new Set();
    for (const row of counterRows(state, filter)) have.add(row.system);
    const dim = new Set();
    for (const s of state.drawing.systems) {
      if (s.kind === INTERNET) continue;
      if (!have.has(s.id)) dim.add(s.id);
    }
    return dim;
  }

  // Up to three dashed small tiles around the selected one: what goes with it
  // and what would help, one click adds them.
  function renderSuggestions(state, layout) {
    const area = document.getElementById('map-area');
    area.querySelectorAll('.tile-sugg').forEach((n) => n.remove());
    // no suggestions around a tile on a phone: the picture is for looking and
    // tapping, and the lists carry the adding
    if (onPhone()) return;
    if (!selected) return;
    const knowledge = state.knowledge;
    const system = state.drawing.systems.find((s) => s.id === selected);
    if (!system || !knowledge) return;
    const p = layout.positions.get(selected);
    if (!p) return;
    const entry = knowledge.get(system.kind);
    const ids = [...((entry && entry.goesWith) || [])];
    for (const offer of whatWouldHelp(state.drawing, selected, state.rawFindings, knowledge) || []) {
      if (!ids.includes(offer.kind)) ids.push(offer.kind);
    }
    const others = [...layout.positions.entries()].filter(([id]) => id !== selected).map(([, q]) => q);
    // the names hang below their tiles, the selected one included: a
    // suggestion must not cover one
    const names = [...layout.positions.entries()].map(([id, q]) => {
      const side = (layout.sizes && layout.sizes.get(id)) || layout.size;
      return { x: q.x, y: q.y + side / 2 + 29 };
    });
    const box = lastBox || { l: 0, t: 0, r: area.clientWidth, b: area.clientHeight };
    const placed = [];
    for (const kind of ids.slice(0, 3)) {
      const add = knowledge.get(kind);
      if (!add) continue;
      // walk the angles, best first, and take the first whose label (130 x 34)
      // fits: never above the selected tile or its name, never over a tile, a
      // name or another suggestion
      let spot = null;
      for (const ang of freeAngle(p, others, box, placed)) {
        const x = p.x + Math.cos(ang) * 100;
        const y = p.y + Math.sin(ang) * 84;
        if (y < p.y) continue;
        if (placed.some((q) => Math.abs(q.x - x) < 130 && Math.abs(q.y - y) < 34)) continue;
        if (others.some((q) => Math.abs(q.x - x) < 90 && Math.abs(q.y - y) < 40)) continue;
        if (names.some((q) => Math.abs(q.x - x) < 135 && Math.abs(q.y - y) < 30)) continue;
        spot = { x, y };
        break;
      }
      if (!spot) continue;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'tile-sugg';
      btn.textContent = '+ ' + add.name;
      btn.dataset.focusKey = 'sugg-' + selected + '-' + kind;
      btn.style.left = spot.x + 'px';
      btn.style.top = spot.y + 'px';
      btn.addEventListener('click', () => ctx.dropOnTile(kind, selected));
      area.append(btn);
      placed.push(spot);
    }
  }

  // The list beside the drawing while no system is selected: the CVEs by name,
  // most urgent first. The dots of the drawing say where and how many; this
  // says which. A pressed counter narrows it to its CVEs, and a drawing
  // without systems shows the ones of the world. A narrow window has no room
  // for both, and there the Lists carry the names. The rows, the title, the
  // why and the systems that wait for a version are the one choice of
  // rows.js (firstChoice).
  const FIRST_MIN_WIDTH = 940;
  const FIRST_SHORT = 20;

  // The world's rows of a drawing without systems: the ones the short line
  // shows, with the products the person does not have left out.
  function worldRows() {
    const world = ctx.world();
    const rows = (world && world.first) || [];
    return ctx.notMine ? ctx.notMine.split(rows).shown : rows;
  }

  function firstRows(state) {
    return firstChoice(state, { filter: ctx.currentFilter ? ctx.currentFilter() : null, worldRows: worldRows() }).rows;
  }

  // One CVE of a list on this page: its place, its sign, the id, one quiet line
  // and the chance. A press opens the panel. opts: {rank, where, note, open}.
  // The rows are findings (they carry exploit) or world rows (the overview
  // entry carries it), so one read serves both.
  function cveRowNode(row, opts) {
    const li = el('li');
    const btn = el('button', 'map-first-row');
    btn.type = 'button';
    btn.setAttribute('aria-haspopup', 'dialog');
    btn.dataset.focusKey = opts.key;
    btn.append(el('span', 'lt-rank', String(opts.rank)));
    const sign = el('span', 'sign');
    sign.setAttribute('aria-hidden', 'true');
    // a row the data has not rated wears the hollow sign of the "not rated
    // yet" counter, never the dashed circle of "check by hand"
    sign.append(glyph(signFor(row.priority)));
    const mid = el('span', 'map-first-mid');
    // the id and the two quiet labels on one line: the order label
    // first and the "Public exploit" label second; the labels wrap
    // under the id when there is no room, and never push the id out
    const idLine = el('span', 'map-first-idline');
    idLine.append(el('b', null, row.cve));
    const leads = leadsTag(row);
    if (leads) idLine.append(leads);
    const exploit = exploitTag(row.exploit, row.priority);
    if (exploit) idLine.append(exploit);
    mid.append(idLine);
    if (opts.where) mid.append(el('span', null, opts.where));
    // the priority in words for the screen reader: "Not rated yet" on the
    // screen, never the inner "Unscored"; the exports keep it
    btn.append(sign, el('span', 'visually-hidden', priorityText(row.priority)), mid);
    const [chance, word] = likely(row.epss);
    const pc = el('span', 'map-first-pc', chance);
    pc.append(el('small', null, word));
    btn.append(pc);
    btn.addEventListener('click', opts.open);
    li.append(btn);
    return li;
  }

  // A list with its head, its one line of why, the first 20 and "Show all".
  // opts.line puts a node (the line) under the head; opts.asks puts one button
  // under the why line per system that waits for its version.
  function cveList(box, { title, id, why, rows, node, key, again, line, asks }) {
    const head = el('div', 'map-first-head');
    const h = el('h2', null, title);
    if (id) h.id = id;
    // the head counts the CVEs once, as the counters and the menu count them;
    // the rows keep one per system (rows.js, headingCount)
    head.append(h, el('span', 'latest-count', fmtInt(headingCount(rows))));
    box.append(head);
    if (line) box.append(line);
    if (why) box.append(el('p', 'map-first-why', why));
    if (asks && asks.length) {
      const wrap = el('p', 'map-first-asks');
      for (const system of asks) {
        // a repo waits for its tag, the others for their version
        const btn = el(
          'button',
          'btn',
          system.repo ? 'Give ' + system.repo.name + ' a tag' : 'Give ' + system.name + ' its version'
        );
        btn.type = 'button';
        btn.dataset.focusKey = 'first-ver-' + system.id;
        // a press selects the system, and the focus goes to its Version field,
        // into the tag field of a repo that waits for its tag
        btn.addEventListener('click', () => ctx.select(system.id, { focusRef: !!system.repo }));
        wrap.append(btn);
      }
      box.append(wrap);
    }
    // an order of work, so an ordered list; the role keeps it a list in
    // browsers that drop it with the list style
    const list = el('ol', 'map-first-list');
    list.setAttribute('role', 'list');
    const all = shownAll.has(key);
    const shown = all ? rows : rows.slice(0, FIRST_SHORT);
    list.style.setProperty('--rank-w', String(shown.length).length + 'ch');
    shown.forEach((row, i) => list.append(node(row, i + 1)));
    // the list and its button in a box of their own, so "Show less" floats
    // over this list only
    const wrap = el('div', 'map-first-wrap');
    wrap.append(list);
    box.append(wrap);
    if (rows.length > FIRST_SHORT) {
      const turn = () => {
        if (all) shownAll.delete(key);
        else shownAll.add(key);
        again();
        const next = document.querySelector('[data-focus-key="more-' + key + '"]');
        if (!next) return;
        // closed again: back to the head of the list, inside the card
        const opened = next.closest('.map-first-wrap');
        if (all && opened) opened.previousElementSibling.scrollIntoView({ block: 'nearest' });
        next.focus({ preventScroll: true });
      };
      wrap.append(
        all ? lessButton('more-' + key, turn) : moreButton('Show all ' + fmtInt(rows.length), 'more-' + key, turn, 'link')
      );
    }
  }

  // The CVEs of the world that could be about one system, or about all of
  // them: never counted as the reader's own.
  function couldNode(system) {
    return (row, rank) =>
      cveRowNode(row, {
        rank,
        key: 'could-' + (system ? system.id : '') + '-' + row.cve,
        where: row.name,
        open: () => ctx.openWorldCve(row, system),
      });
  }

  function renderFirst(state) {
    const box = document.getElementById('map-first');
    const wide = (document.getElementById('map-area').clientWidth || 0) >= FIRST_MIN_WIDTH;
    const open = !selected && wide;
    const choice = open
      ? firstChoice(state, { filter: ctx.currentFilter ? ctx.currentFilter() : null, worldRows: worldRows() })
      : null;
    const rows = choice ? choice.rows : [];
    const could = open && !(ctx.currentFilter && ctx.currentFilter()) ? ctx.could().rows : [];
    box.replaceChildren();
    box.hidden = !rows.length && !could.length;
    const again = () => renderFirst(state);
    if (rows.length) {
      const byId = new Map(state.drawing.systems.map((s) => [s.id, s]));
      const world = choice.world;
      // the short line of the world list: the counts of its own rows
      if (world && worldLine) {
        const answer = ctx.world();
        const split = ctx.notMine && answer ? ctx.notMine.split(answer.first || []) : null;
        worldLine.render(split ? { hidden: split.hidden.length, attacked: split.attackedHidden } : { hidden: 0, attacked: 0 });
      }
      cveList(box, {
        title: choice.title,
        id: 'map-first-title',
        // why a row stands where it stands, so a lower chance above a higher
        // one is no riddle: in a drawing the deadline and the dependents lead,
        // and the hand rows say what decides them (rows.js)
        why: choice.why,
        line: world && worldLine ? worldLine.node : null,
        asks: choice.ask,
        rows,
        key: 'first',
        again,
        node: (row, rank) => {
          if (world) return couldNode(null)(row, rank);
          const system = byId.get(row.system);
          const due = { 3: '3 days', 14: '14 days', 60: '60 days' }[row.days] || '';
          // a repo's CVE reads "juice-shop · tar 6.2.1", as the lists do; a row
          // that is not certain says "check by hand", never a deadline: the
          // version decides it, not the day
          const where =
            row.sure === false
              ? (system ? system.name : '') + ' · check by hand'
              : system && system.repo
                ? listRowWhere(state, system, row) + (due ? ' · ' + due : '')
                : (system ? system.name : '') + (due ? ' · ' + due : '');
          const li = cveRowNode(row, {
            rank,
            key: 'first-' + row.system + '-' + row.cve,
            where,
            open: () =>
              ctx.openCve(row, system ? [{ text: 'Open ' + system.name, main: false, run: () => ctx.select(row.system) }] : []),
          });
          const btn = li.firstChild;
          const mark = (on) => {
            const tile = document.querySelector('.tile[data-id="' + row.system + '"]');
            if (tile) tile.classList.toggle('hot', on);
          };
          btn.addEventListener('pointerenter', () => mark(true));
          btn.addEventListener('pointerleave', () => mark(false));
          btn.addEventListener('focus', () => mark(true));
          btn.addEventListener('blur', () => mark(false));
          return li;
        },
      });
    }
    if (could.length) {
      cveList(box, {
        title: 'Could be yours',
        id: rows.length ? null : 'map-first-title',
        why: 'From the world list, for the boxes marked “?”. Press a box and name its product to know.',
        rows: could,
        key: 'could',
        again,
        node: couldNode(null),
      });
    }
  }

  // The card at the side: the details of the selected system, the same parts
  // the list carries (details.js), with its own head, its CVEs and the things
  // dragging can do as buttons too.
  function renderCard(state) {
    const card = document.getElementById('map-card');
    if (!selected) {
      card.hidden = true;
      card.replaceChildren();
      return;
    }
    const system = state.drawing.systems.find((s) => s.id === selected);
    if (!system) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    card.replaceChildren();
    const st = Object.assign({}, state, { reach: reachOf(state.drawing, state.knowledge) });
    const byId = new Map(state.drawing.systems.map((s) => [s.id, s]));

    // the head: the icon, the name, the close. The name can take the focus
    // when the card has no Version field to take it. A repo system wears the
    // branch sign and the name a person reads (site/env-page/repo.js).
    const head = el('div', 'map-card-head');
    head.append(
      system.repo ? branchIcon() : iconNode(system.kind, system.name, ctx.lineIcons)
    );
    const headName = el('h2', null, system.repo ? repoName(state, system) : system.name);
    headName.tabIndex = -1;
    // it keeps the focus when the card is drawn again, as the fields do
    headName.dataset.focusKey = 'card-name-' + system.id;
    head.append(headName);
    const close = el('button', 'map-card-close', '×');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close the card');
    close.dataset.focusKey = 'card-close';
    close.addEventListener('click', () => {
      // the focus goes back to the tile the card was opened from
      const id = selected;
      ctx.select(null);
      const btn = document.querySelector('.tile[data-id="' + id + '"]');
      if (btn) btn.focus();
    });
    head.append(close);
    card.append(head);

    // the repo address and when it was checked stand above the reach line;
    // a repo has no product and no version of its own, so its tag field and
    // its check take the place of those
    if (system.repo) card.append(...repoHeadLines(ctx, state, system));

    // how it is reached, then the version field
    const reach = ctx.reachOf(st, selected);
    card.append(
      line('Reachable', reach ? reachText(reach, byId) || 'unknown' : 'unknown until the knowledge is loaded')
    );
    if (system.repo) card.append(...repoBodyNodes(ctx, state, system));
    const info = state.systemInfo && state.systemInfo.get(selected);
    const could = ctx.could().bySystem.get(selected) || [];
    const unnamed = !!info && (info.state === 'no_product' || info.state === 'unknown_product') && !notLookedUp(state.knowledge, system);
    // a product the CVE records say too little about: never looked up, so the
    // card says why it has no CVEs, and nobody asks which product it is
    const silent = !!info && info.state === 'no_product' && notLookedUp(state.knowledge, system);
    // without a product nothing can be looked up, so that is the question; the
    // version is the next one
    if (unnamed) card.append(whichProduct(system, could));
    if (!system.repo && (!unnamed || info.state === 'unknown_product')) {
      card.append(versionField(ctx, state, system, { label: true, key: 'card-' }));
    }
    if (could.length && !system.repo) {
      const box = el('div', 'map-card-could');
      cveList(box, {
        title: 'Could be yours',
        why: 'From the world list: what a ' + kindName(state.knowledge, system.kind) + ' can have. Name the product to see only yours.',
        rows: could,
        key: 'could-' + selected,
        again: () => renderCard(state),
        node: couldNode(system),
      });
      card.append(box);
    }

    // what would help, the priority change first
    const help = helpNode(ctx, state, state.knowledge, system, (offer) =>
      ctx.dropOnTile(offer.kind, selected)
    );
    if (help) card.append(help);

    // its CVEs, by priority (P1+, P1, P2, P3, P4, then not rated), inside one
    // priority the certain ones before the ones to check by hand, and inside
    // these the order the store gives them (cardRows in rows.js). A pressed
    // counter narrows this list to that counter's CVEs of this system: the
    // heading names the counter, pressing it again shows all, and a system
    // without any says so in words.
    const rows = state.findings.filter((r) => r.system === selected);
    const filter = ctx.currentFilter ? ctx.currentFilter() : null;
    const settled = !!system.version || rows.length > 0;
    const listRows = filter
      ? counterRows(state, filter).filter((r) => r.system === selected)
      : cardRows(state, selected);
    const title = filter
      ? 'Its CVEs, ' + (COUNTER_LABEL[filter] || filter)
      : settled
        ? 'Its CVEs'
        : 'Could be yours';
    if (silent) {
      // where a looked-up system shows its CVEs, this one line says why there
      // are none, in the one text the row carries (details.js)
      const box = el('div', 'map-card-could');
      box.append(el('p', 'map-card-none', NOT_LOOKED_UP_TEXT));
      card.append(box);
    } else if (filter && !listRows.length) {
      const box = el('div', 'map-card-could');
      box.append(el('p', 'map-card-none', COUNTER_NONE[filter] || 'None of its CVEs match.'));
      card.append(box);
    } else if (listRows.length) {
      const box = el('div', 'map-card-could');
      cveList(box, {
        title,
        why: filter || settled ? '' : 'Every CVE of ' + system.name + '. Give the version to see only yours.',
        rows: listRows,
        key: 'own-' + selected,
        again: () => renderCard(state),
        node: (row, rank) => {
          const lowered = (row.reasons || []).find((r) => r.code === 'lowered');
          // the row of a repo names its package and its fixed version
          const where = system.repo
            ? cardRowWhere(state, system, row) + (row.base && row.base !== row.priority ? ', was ' + row.base : '')
            : row.sure === false
              ? 'check by hand'
              : lowered
                ? lowered.text
                : row.base && row.base !== row.priority
                  ? 'was ' + row.base
                  : specialReason(row);
          return cveRowNode(row, {
            rank,
            key: 'card-cve-' + row.cve,
            // the reason already says "was P1. …", so it stands as it is
            where,
            open: () => ctx.openCve(row),
          });
        },
      });
      card.append(box);
    }

    // uses, used by and often used with
    card.append(chipGroup(ctx, state, system, 'Uses', system.uses, true));
    card.append(
      chipGroup(ctx, state, system, 'Used by', usersOf(state.drawing, selected).map((s) => s.id), false)
    );
    const entry = state.knowledge && state.knowledge.get(system.kind);
    const goes = (entry && entry.goesWith) || [];
    if (goes.length) {
      const group = el('div', 'chip-group');
      group.append(el('span', 'chip-label', 'Often used with'));
      for (const kind of goes) {
        const other = state.knowledge.get(kind);
        group.append(el('span', 'chip', other ? other.name : kind));
      }
      card.append(group);
    }

    // The update the library names, with its repair count, and the button that
    // sets it. "Update to X" (never "or later" when the library only knows the
    // fix is above a version), the repairsText line beside it, and one action:
    // set the version, or, when it is a "later than" and there is no version to
    // set, open the small choice that asks which version runs now.
    if (info && info.update && info.update.version && rows.length) {
      const upd = info.update;
      const later = !!upd.later_than;
      const box = el('div', 'map-card-fix');
      box.append(el('span', 'map-card-fix-to', updateText(upd)));
      const rep = repairsText(upd);
      if (rep) box.append(el('span', 'map-card-fix-repairs', rep));
      // the quiet second sentence: the version's own CVEs, the
      // urgent part in the P1 colour, beside the repairs line
      const own = ownSentence(upd, 'map-card-fix-own');
      if (own) box.append(own);
      const fix = el('button', 'btn', 'Fix');
      fix.type = 'button';
      fix.dataset.focusKey = 'card-fix';
      fix.addEventListener('click', () => {
        if (!later) {
          ctx.setDrawing(
            (drawing) => setVersion(drawing, selected, upd.version),
            system.name + ' set to ' + upd.version
          );
          return;
        }
        // a "later than" has no version to set: ask which version runs now,
        // with the small choice of site/version-choice.js
        const old = card.querySelector('.q-choose');
        if (old) old.remove();
        let choice = null;
        choice = versionChoice({
          question: 'Which version runs now?',
          versions:
            info.near && info.near.version && !info.near.later_than ? [info.near.version] : [],
          fieldLabel: 'the version you run',
          onPick: (v) => {
            if (choice) choice.remove();
            ctx.setDrawing(
              (drawing) => setVersion(drawing, selected, v),
              system.name + ' set to ' + v
            );
          },
        });
        card.append(choice);
        const field = choice.querySelector('input');
        if (field) field.focus();
      });
      box.append(fix);
      card.append(box);
    }
    // a repo carries its own Check and Remove in its body; the others take
    // the remove at the end of the card
    if (!system.repo) {
      card.append(removeButton(ctx, state, state.knowledge, system, { class: 'map-card-remove' }));
    }
  }

  // The question of a box without a product: the products of the CVEs that
  // could be about it, the most urgent first, and a field for any other.
  function whichProduct(system, could) {
    const box = el('div', 'map-card-which');
    box.append(el('p', 'map-card-label', 'Which product is it?'));
    const choices = productsOf(could).slice(0, 5);
    if (choices.length) {
      const wrap = el('div', 'map-card-choices');
      for (const product of choices) {
        const btn = el('button', 'btn', product.name);
        btn.type = 'button';
        btn.dataset.focusKey = 'which-' + system.id + '-' + product.id;
        btn.addEventListener('click', () => ctx.setProduct(system, product));
        wrap.append(btn);
      }
      box.append(wrap);
    }
    box.append(productField(ctx, system, { key: 'card-', placeholder: choices.length ? 'Another product' : 'Name the product' }));
    return box;
  }

  function line(dt, dd) {
    const wrap = document.createElement('p');
    wrap.className = 'map-card-line';
    const t = document.createElement('strong');
    t.textContent = dt + ': ';
    wrap.append(t, document.createTextNode(dd));
    return wrap;
  }

  return { init, refresh };
}

function readForm() {
  const v = readStored(window.localStorage, FORM_KEY);
  return v === 'lists' || v === 'drawing' ? v : null;
}
function readArrangement() {
  const v = readStored(window.localStorage, ARRANGE_KEY);
  return ['layers', 'urgency'].includes(v) ? v : 'layers';
}
function write(key, value) {
  writeStored(window.localStorage, key, value);
}
