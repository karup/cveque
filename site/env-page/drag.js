// Dragging with pointer events, so mouse, pen and touch all work. A move under
// six pixels is a click (the click handler does the adding or the selecting),
// six or more is a drag. While a tile is dragged the tile that would be hit is
// marked, a short text says what will happen and the bin appears; the bin never
// shows for a chip. A chip let go outside the picture is cancelled. Escape
// cancels. Everything goes through the store, so each drop can be undone.

const THRESHOLD = 6;
const CLICK_GAP = 350; // ms: a click right after a drop belongs to the drop

export function createDrag(ctx) {
  let drag = null;
  let endedAt = 0;

  function start(ev, source) {
    // a phone looks and taps: nothing drags there, and the page scrolls from
    // the picture. map.js owns the one "phone" say, and hands it over.
    if (ctx.onPhone && ctx.onPhone()) return;
    if (ev.button !== undefined && ev.button !== 0) return;
    drag = {
      source,
      x0: ev.clientX,
      y0: ev.clientY,
      moved: false,
      hit: null,
      ghost: null,
      hint: null,
    };
    document.addEventListener('pointermove', move);
    document.addEventListener('pointerup', up);
    document.addEventListener('pointercancel', cancel);
    document.addEventListener('keydown', onKey);
  }

  function makeGhost() {
    const ghost = document.createElement('div');
    ghost.className = 'drag-ghost';
    document.body.append(ghost);
    const hint = document.createElement('div');
    hint.className = 'drag-hint';
    hint.setAttribute('role', 'status');
    document.body.append(hint);
    drag.ghost = ghost;
    drag.hint = hint;
  }

  function move(ev) {
    if (!drag) return;
    if (!drag.moved) {
      if (Math.hypot(ev.clientX - drag.x0, ev.clientY - drag.y0) < THRESHOLD) return;
      drag.moved = true;
      makeGhost();
    }
    drag.ghost.style.left = ev.clientX + 'px';
    drag.ghost.style.top = ev.clientY + 'px';
    const hit = tileAt(ev.clientX, ev.clientY);
    setHit(hit);
    drag.hint.textContent = hintFor(hit);
    drag.hint.style.left = ev.clientX + 14 + 'px';
    drag.hint.style.top = ev.clientY + 14 + 'px';
    const bin = document.getElementById('map-bin');
    if (bin) bin.hidden = !!drag.source.kind; // the bin only for a tile
  }

  function tileAt(x, y) {
    const el = document.elementFromPoint(x, y);
    const tile = el && el.closest ? el.closest('.tile') : null;
    if (tile && tile.dataset.id !== (drag.source.id || '')) return tile;
    return null;
  }

  function setHit(tile) {
    if (drag.hit === tile) return;
    if (drag.hit) drag.hit.classList.remove('hit');
    drag.hit = tile;
    if (tile) tile.classList.add('hit');
  }

  function hintFor(tile) {
    const source = drag.source;
    if (!tile) return source.kind ? 'drop inside to add' : 'drop to keep it here';
    const name = tile.querySelector('.tile-name');
    const who = name ? name.textContent : 'the tile';
    if (source.kind) {
      if (source.kind === 'backup' || source.kind === 'linux') return 'used by ' + who;
      if (ctx.isGuard(source.kind)) return 'in front of ' + who;
      return who + ' uses it';
    }
    return 'connect to ' + who;
  }

  function up(ev) {
    if (!drag) return;
    const d = drag;
    // the hit tile and the bin must be taken before finish(): finish clears
    // the hit and hides the bin on the same state, and the drop below still
    // needs to know where it went
    const hit = d.hit;
    const onBin = overBinAt(ev.clientX, ev.clientY);
    finish();
    if (!d.moved) return; // a click: the click handler adds or selects
    endedAt = Date.now();
    if (hit) {
      if (d.source.kind) ctx.dropOnTile(d.source, hit.dataset.id);
      else ctx.moveTile(d.source.id, hit.dataset.id);
      return;
    }
    if (onBin) {
      if (!d.source.kind) ctx.removeTile(d.source.id);
      return;
    }
    if (d.source.kind) {
      // a chip counts only inside the picture; elsewhere it is cancelled.
      // The whole source goes: a data chip carries its products.
      if (insidePicture(ev.clientX, ev.clientY)) ctx.dropOnEmpty(d.source);
    }
    // a tile let go on empty space goes back to its place: nothing to do
  }

  function insidePicture(x, y) {
    const area = document.getElementById('map-area');
    if (!area) return false;
    const r = area.getBoundingClientRect();
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
  }

  function overBinAt(x, y) {
    const bin = document.getElementById('map-bin');
    if (!bin || bin.hidden) return false;
    const r = bin.getBoundingClientRect();
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
  }

  function cancel() {
    finish();
  }

  function onKey(ev) {
    if (ev.key === 'Escape') cancel();
  }

  function finish() {
    if (!drag) return;
    setHit(null);
    if (drag.ghost) drag.ghost.remove();
    if (drag.hint) drag.hint.remove();
    const bin = document.getElementById('map-bin');
    if (bin) bin.hidden = true;
    document.removeEventListener('pointermove', move);
    document.removeEventListener('pointerup', up);
    document.removeEventListener('pointercancel', cancel);
    document.removeEventListener('keydown', onKey);
    drag = null;
  }

  // True when a pointerup just ended a drag, so the click that follows is the
  // drop's, not a second add.
  function justDropped() {
    return Date.now() - endedAt < CLICK_GAP;
  }

  return { start, justDropped };
}
