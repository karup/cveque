// The first page: the headline with its period, the field, the picture of
// every new CVE and the ranked list on the right. The numbers and the words
// come from site/latest/model.js; this file puts them on the page and listens
// to it. Data reaches the page through the api client only, and as text: no
// markup strings, no inline handlers.

import { extractCves, splitProducts, lastProductPart, fmtInt } from '../logic.js';
import { createPlot } from './plot.js';
import { createLevels } from './levels.js';
import { buildLevels, filterItems } from './levels-model.js';
import { createNotMineLine } from '../env/not-mine-line.js';
import { optionRows } from '../env-page/combobox.js';
import { askWhich, askSentence, partsAnswers } from '../env-page/options.js';
import { rowIconNode, SVG_NS, exploitTag, lessButton, backToHead } from '../env-page/dom.js';
import { logoForName } from '../env-page/icons.js';
import {
  PERIODS,
  PERIOD_WORDS,
  headlineFew,
  ledeText,
  newestYear,
  latestHash,
  legendEntries,
  KEY_LINES,
  rowModel,
  exportRow,
  emptyText,
  exactSuggestionAt,
  placeItems,
  pictureRows,
  depsSplit,
  pkgLabel,
  tabName,
  defaultPeriod,
  nextUpLine,
  nextUpOf,
  moreLine,
  shownLine,
} from './model.js';

// The rows of the list before "Show all", and again after "Show less".
const SHORT = 8;
// The rows of "Next up" before its own "Show all", and again after "Show less".
const NEXT_SHORT = 5;

const $ = (id) => document.getElementById(id);

/**
 * startLatestPage({api, env, search, onOpenCve, onChoose, onChooseMany,
 * onGoList, onError, onSuccess, onSay}) starts the page. route({view, layout,
 * period}) is called by the router on every hash change; it loads the period
 * when it changes and renders the view. env is the environment page, for the
 * product logos, the line icons; search(text) gives the suggestions of the
 * field. onChoose(option) joins one suggestion, onChooseMany(hits, misses,
 * unclear) joins a typed list of products in one step. notMine is the list of
 * the products a person does not have: the rows of those products are out of
 * the tiles, the counts,
 * the list and the exports, and the line under the list heading says how many
 * and offers them back. builtAt() is the day the data was made, null until the
 * page knows it; dated() writes the line under the headline again then.
 */
export function startLatestPage({ api, env, search, onOpenCve, onChoose, onChooseMany, onGoList, onRunLayout, onLayoutAsk, onError, onSuccess, onSay, notMine = null, builtAt = () => null }) {
  let data = null;
  let dataYear = null; // the year of the data, so a day outside it is told
  let period = 'week';
  let layoutId = 'levels';
  // the page chose the period itself: the hash carried no period, so the view
  // opened on its default, and a layout that opened on the year says why
  let autoPeriod = false;
  let place = null; // the pressed place: {line, cell}, or null
  let shown = SHORT;
  let nextShown = NEXT_SHORT; // the rows of "Next up" shown, as `shown` above
  let hot = null;
  let loading = false;
  let token = 0; // the answer of an old period never lands on a new one
  let started = false;
  let suggestions = [];
  let active = -1;
  let suggestTimer = 0;
  let suggestedFor = null; // the text the suggestions answer, null for none
  let question = null; // the question above the suggestions, null for none
  let suggestPromise = null;
  let arrowOpens = false; // the arrow asked for the list: the first option highlights
  let hotEls = new Map(); // cve -> the marks and paths of its row
  let pendingAsk = null; // the layout waiting for "Add to mine" or "Replace"
  let levelsComp = null; // the levels picture, built once on mount
  let levelsData = null; // the ways and places of the current period
  let levelsFilter = null; // the pressed tile: {kind, value}, or null
  let levelsInView = false; // whether the picture is in sight
  let spotCve = null; // the CVE the spotlight walks to

  const plot = createPlot($('latest-c'), $('latest-labels'));
  const rowByCve = new Map();
  // the same for the rows of "Next up"; each list clears only its own
  const nextByCve = new Map();

  // The rows the list counts and draws: the rows of the answer with
  // the products the person does not have taken out. The big number of all new
  // CVEs and the cloud of points stay: the data does not say whose they are.
  function shownRowsOf(d) {
    const rows = rowsOf(d);
    return notMine ? notMine.split(rows).shown : rows;
  }

  // The line under the list heading: how many products are hidden, their names
  // in the whole form, and "Show again" to bring them back.
  const hiddenLine = notMine ? createNotMineLine({ notMine, heading: '#latest-list-title' }) : null;

  // the model of a raw row, with the period so an old CVE can say so
  function modelOf(t) {
    return rowModel(t, data && data.since, dataYear);
  }

  // the field answers the pointer and the keyboard; the "Show all" of the
  // list head leads to the ranked view, where the whole list lives
  function mount() {
    if (started) return;
    started = true;
    if (hiddenLine) {
      const rowsBox = $('latest-rows');
      if (rowsBox) rowsBox.before(hiddenLine.node);
    }
    $('latest-all').addEventListener('click', () => {
      window.location.hash = latestHash('rank', period);
    });
    plot.mount();
    mountLevels();
    fit();
    window.addEventListener('resize', () => {
      fit();
      // the levels picture re-lays itself but keeps where its tiles were put;
      // the other views are drawn where the boxes were, so they are rebuilt
      if (layoutId === 'levels') {
        if (levelsComp) levelsComp.sizeTo();
      } else if (layoutId !== 'rank' && data) {
        renderLayoutView();
      }
    });
    $('latest-form').addEventListener('submit', (event) => {
      event.preventDefault();
      submitField();
    });
    // the field suggests while typing, like the environment view does
    $('latest-q').addEventListener('input', () => {
      showNote('');
      clearTimeout(suggestTimer);
      suggestTimer = window.setTimeout(runSuggest, 250);
    });
    $('latest-q').addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        if (!suggestions.length) {
          // the arrow down on an empty field opens the common stacks first
          if (event.key === 'ArrowDown' && !$('latest-q').value.trim()) {
            event.preventDefault();
            arrowOpens = true;
            runSuggest();
          }
          return;
        }
        event.preventDefault();
        active =
          event.key === 'ArrowDown'
            ? (active + 1) % suggestions.length
            : active <= 0
              ? suggestions.length - 1
              : active - 1;
        renderSuggest();
      } else if (event.key === 'Escape') {
        hideSuggest();
      }
    });
    // the empty field opens the common stacks on focus
    $('latest-q').addEventListener('focus', () => {
      if (!$('latest-q').value.trim()) {
        clearTimeout(suggestTimer);
        runSuggest();
      }
    });
    $('latest-q').addEventListener('blur', () => {
      window.setTimeout(() => hideSuggest(), 150);
    });
    // the picture answers the pointer: the row under the dot gets marked,
    // and the hand shows where a dot answers a click
    const canvas = $('latest-c');
    canvas.addEventListener('pointermove', (event) => {
      const box = canvas.getBoundingClientRect();
      const cve = plot.hit(event.clientX - box.left, event.clientY - box.top);
      setHot(cve);
      canvas.style.cursor = cve ? 'pointer' : '';
    });
    canvas.addEventListener('pointerleave', () => {
      setHot(null);
      canvas.style.cursor = '';
    });
    // a click on the picture opens that CVE in the list
    canvas.addEventListener('click', (event) => {
      const box = canvas.getBoundingClientRect();
      const cve = plot.hit(event.clientX - box.left, event.clientY - box.top);
      if (cve) openCve(cve);
    });
  }

  // the canvas fills its box, which the CSS sizes
  function fit() {
    const box = $('latest-plot-box');
    if (!box) return;
    const r = box.getBoundingClientRect();
    plot.sizeTo(Math.max(50, r.width), Math.max(50, r.height));
  }

  // --- the levels picture --------------------------------------------------

  // The picture is built once. It calls back when the spotlight changes (to
  // write the sentence and mark the row), when a tile is pressed (to narrow
  // the list), and when a drag has moved a tile (to offer "Tidy up"). It draws
  // only while the levels view is open and the picture is in sight.
  function mountLevels() {
    levelsComp = createLevels({
      pic: $('lv-pic'),
      onSpot: onLevelsSpot,
      onFilter: onLevelsFilter,
      onTidy: () => {
        $('lv-tidy').hidden = false;
      },
      reducedMotion: () => window.matchMedia('(prefers-reduced-motion: reduce)').matches,
    });
    const pauseBtn = $('lv-pause');
    const syncPause = () => {
      pauseBtn.textContent = levelsComp.isPaused() ? 'Play' : 'Pause';
    };
    pauseBtn.addEventListener('click', () => {
      levelsComp.setPaused(!levelsComp.isPaused());
      syncPause();
    });
    syncPause();
    $('lv-tidy').addEventListener('click', () => {
      levelsComp.tidy();
      $('lv-tidy').hidden = true;
    });
    // the picture is drawn only in sight: an observer tells when it enters or
    // leaves, and the loop stops when it is out
    const pic = $('lv-pic');
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(
        (entries) => {
          levelsInView = entries.some((e) => e.isIntersecting);
          syncLevels();
        },
        { threshold: 0 }
      ).observe(pic);
    } else {
      levelsInView = true;
    }
  }

  // The levels view is open and in sight: the picture lives and walks; else it
  // is told to stop so no timer or frame runs.
  function syncLevels() {
    if (!levelsComp) return;
    levelsComp.setVisible(layoutId === 'levels' && levelsInView && document.body.dataset.view === 'latest');
  }

  // The spotlight landed on a CVE: write the sentence under the picture and
  // mark its row when the row stands, never scrolling for it.
  function onLevelsSpot(it) {
    spotCve = it ? it.row.cve : null;
    renderSay(it);
    markSpot();
  }

  function renderSay(it) {
    const say = $('lv-say');
    say.replaceChildren();
    if (!it) {
      // an empty period says so on its empty floors; loading says nothing yet
      say.textContent = data ? 'Nothing urgent ' + (PERIOD_WORDS[data.period] || PERIOD_WORDS[period]) + '.' : '';
      return;
    }
    const way = (levelsData && levelsData.ways.find((w) => w.id === it.way)) || { name: it.way, sub: '' };
    const strong = document.createElement('strong');
    const cveBtn = document.createElement('button');
    cveBtn.type = 'button';
    cveBtn.className = 'lv-cve';
    cveBtn.setAttribute('aria-haspopup', 'dialog');
    cveBtn.textContent = (it.i + 1) + '. ' + it.row.cve;
    cveBtn.addEventListener('click', () => {
      if (onOpenCve) onOpenCve(it.row);
    });
    strong.append(cveBtn, document.createTextNode(', ' + (it.row.name || it.row.cve)));
    const line = document.createElement('span');
    const canText = it.row.can
      ? 'Attackers can ' + it.row.can + '.'
      : it.row.priority === 'P1+'
        ? 'Attackers already use it.'
        : 'Severe and likely.';
    line.textContent = way.name + ': ' + way.sub + '. ' + canText;
    say.append(strong, line);
  }

  function markSpot() {
    for (const [cve, node] of rowByCve) {
      node.classList.toggle('spot', cve === spotCve);
    }
  }

  // A tile pressed: the list holds its CVEs and the heading names it; pressed
  // again (filter null) the list holds all. "Next up" hides while a tile is
  // pressed: the picture holds only the rows of "Fix first".
  function onLevelsFilter(f) {
    levelsFilter = f || null;
    shown = SHORT;
    renderList();
    renderNext();
  }

  function levelName(f) {
    if (!levelsData || !f) return '';
    if (f.kind === 'way') {
      const w = levelsData.ways.find((x) => x.id === f.value);
      return w ? w.name : f.value;
    }
    const p = levelsData.places.find((x) => x.id === f.value);
    return p ? p.name : f.value;
  }

  // A row hovered or focused holds the walk on the levels view; leaving lets
  // it go on. On the other views this does nothing.
  function holdLevels(cve) {
    if (layoutId === 'levels' && levelsComp) levelsComp.setHold(cve);
  }

  async function load(next) {
    const mine = ++token;
    period = next;
    loading = true;
    render();
    let answer = null;
    let err = null;
    try {
      answer = await api.getOverview(next);
    } catch (e) {
      err = e;
    }
    if (mine !== token) return; // a newer period asked already
    loading = false;
    if (err) {
      data = null;
      render();
      if (onError) {
        onError(
          err.code === 'no_data'
            ? 'No snapshot loaded yet. The first download is still running.'
            : err.message || 'The latest CVEs could not be loaded.',
          () => reload()
        );
      }
      return;
    }
    data = answer;
    dataYear = newestYear(rowsOf(answer));
    shown = SHORT;
    nextShown = NEXT_SHORT;
    render();
    if (onSuccess) onSuccess();
    if (onSay) {
      const said = data.total || 0;
      onSay(
        fmtInt(said) +
          ' new CVE' +
          (said === 1 ? '' : 's') +
          ' ' +
          (PERIOD_WORDS[data.period] || PERIOD_WORDS[period]) +
          '. ' +
          headlineFew(data.first_total)
      );
    }
  }

  function reload() {
    return load(period);
  }

  // The environment lands after the first page has drawn: the tabs of the
  // layouts and the picture follow it. The store also tells of every lookup;
  // those change nothing here, and a redraw would take the focus away.
  let drawnLayouts = null;
  function refresh() {
    if (document.body.dataset.view !== 'latest') return;
    const st = env ? env.store.state : null;
    const layouts = (st && st.environment && st.environment.layouts) || null;
    if (layouts === drawnLayouts) return;
    drawnLayouts = layouts;
    render();
  }

  function route(r) {
    mount();
    if (r.view !== 'latest') return;
    const nextLayout = r.layout || 'levels';
    // a tile filter belongs to the picture it was pressed on; a new view drops it
    if (nextLayout !== layoutId) levelsFilter = null;
    layoutId = nextLayout;
    pendingAsk = null;
    // the ranked view starts on the week, the layouts on the year, until
    // someone chooses a period; the hash carries it once it was chosen, and
    // when it carries none the page chose the period itself
    autoPeriod = !r.period;
    const want = r.period || defaultPeriod(layoutId);
    if (want !== period) load(want);
    else if (!data && !loading) load(period);
    render();
  }

  // --- the field ------------------------------------------------------------

  // The suggestions of the field, the same search as in the environment view.
  function hideSuggest() {
    suggestions = [];
    suggestedFor = null;
    question = null;
    active = -1;
    const box = $('latest-listbox');
    const input = $('latest-q');
    box.replaceChildren();
    box.hidden = true;
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  }

  function renderSuggest() {
    const box = $('latest-listbox');
    const input = $('latest-q');
    const items = optionRows(suggestions, {
      active,
      idPrefix: 'latest',
      question,
      onOption: (li, _option, i) => {
        li.addEventListener('pointerdown', (ev) => {
          ev.preventDefault();
          chooseSuggestion(i);
        });
      },
    });
    box.replaceChildren(...items);
    box.hidden = !suggestions.length;
    input.setAttribute('aria-expanded', String(suggestions.length > 0));
    if (active >= 0 && suggestions[active]) {
      input.setAttribute('aria-activedescendant', 'latest-opt-' + active);
      const chosen = document.getElementById('latest-opt-' + active);
      if (chosen && chosen.scrollIntoView) chosen.scrollIntoView({ block: 'nearest' });
    } else {
      input.removeAttribute('aria-activedescendant');
    }
  }

  function runSuggest() {
    const raw = $('latest-q').value;
    if (extractCves(raw).length || !search) {
      hideSuggest();
      return Promise.resolve();
    }
    // an empty field opens the common stacks; while a list of products is
    // typed, the list offers for the last part
    const query = lastProductPart(raw).trim();
    if (!query && raw.trim()) {
      hideSuggest();
      return Promise.resolve();
    }
    suggestPromise = search(query)
      .then((found) => {
        // typed on while it was in flight: this answer is not for this text
        if (query !== lastProductPart($('latest-q').value).trim()) return;
        // the stacks of an empty field never open under someone who moved on
        if (!query && document.activeElement !== $('latest-q')) return;
        suggestions = found || [];
        suggestedFor = query;
        question = null;
        if (arrowOpens) {
          arrowOpens = false;
          active = suggestions.length ? 0 : -1;
        } else {
          active = -1;
        }
        renderSuggest();
        // nothing found says so, while typing as much as on the Enter; the
        // empty field leaves its note alone, so the hint of "Show mine"
        // stands beside the stacks it opened
        if (!suggestions.length) {
          if (query) showNote('Nothing found for ' + query + '.');
          else showNote('');
        } else if (query) {
          showNote('');
        }
      })
      .catch(() => hideSuggest());
    return suggestPromise;
  }

  // `typed` is the text of the field when no suggestion was chosen and the
  // page made a product of it anyway: the environment then says what was
  // made of the text (model.js, addedForText)
  function chooseSuggestion(i, typed) {
    const option = suggestions[i];
    hideSuggest();
    showNote('');
    $('latest-q').value = '';
    if (option && onChoose) onChoose(option, typed || null);
  }

  function showNote(text) {
    const note = $('latest-note');
    note.textContent = text || '';
    note.hidden = !text;
  }

  // The field: a suggestion (chosen or the first one) joins the environment;
  // a list of products joins them all in one step; CVE IDs go to the list;
  // a text that finds nothing says so.
  async function submitField() {
    // Enter right after the last key: the suggestions still answer an older
    // text, or none came yet. The text as it stands is asked first, so nobody
    // gets the product of the words before
    const now = lastProductPart($('latest-q').value).trim();
    if (now && suggestedFor !== now) {
      clearTimeout(suggestTimer);
      runSuggest();
    }
    if (suggestPromise) await suggestPromise;
    const text = $('latest-q').value;
    const trimmed = text.trim();
    // a list of products: no CVE IDs and 2 to 20 parts; each part
    // takes the first hit the field takes today for that word, and all hits
    // are added in one step with one Undo
    if (!extractCves(text).length) {
      const parts = splitProducts(trimmed);
      if (parts) {
        await addParts(parts);
        return;
      }
    }
    if (active >= 0 && suggestions[active]) {
      chooseSuggestion(active);
      return;
    }
    const ids = extractCves(text);
    if (ids.length > 0) {
      hideSuggest();
      if (onGoList) onGoList(text);
      return;
    }
    if (trimmed && suggestions.length > 0) {
      // a product whose name equals the text (without case) wins over one
      // that only begins alike; when none equals it and the first is a guess,
      // Enter adds nothing: the list stays open with the first row marked, the
      // question stands above it and is said, and the next Enter or press
      // of "Show mine" takes the marked row (active >= 0 does it). The mark
      // does not carry over to another text: a new key drops it. When the
      // first is no guess, it is added, and the page says what was made of
      // the text.
      const exact = exactSuggestionAt(suggestions, trimmed);
      if (exact >= 0) chooseSuggestion(exact);
      else {
        question = askWhich(suggestions);
        if (question) {
          active = 0;
          renderSuggest();
          // the box shows its top, so the question is seen; the note under
          // the field would stand behind the open list
          $('latest-listbox').scrollTop = 0;
          showNote('');
          if (onSay) onSay(question);
          return;
        }
        chooseSuggestion(0, trimmed);
      }
      return;
    }
    if (trimmed) {
      showNote('Nothing found for ' + trimmed + '.');
      if (onSay) onSay('Nothing found for ' + trimmed + '.');
      return;
    }
    // an empty field is not silence: it says what the field takes, and opens
    // the common stacks to choose from
    const ask = 'Choose a stack, type a product, paste CVE IDs or drop a file.';
    showNote(ask);
    if (onSay) onSay(ask);
    arrowOpens = false;
    runSuggest();
    $('latest-q').focus();
  }

  // The parts of a typed list: each part takes the first hit the field takes
  // today for that word when it is no guess; the hits go to the environment in
  // one step, with one Undo. A part whose first hit is a guess is NOT added
  // and is named, and a part without a hit is named too. When no part is sure,
  // nothing is added and the note asks which ones it has. Every part ends up
  // in exactly one of: added, not found, unclear; none is dropped in silence.
  async function addParts(parts) {
    const { added, misses, unclear } = await partsAnswers(parts, async (p) => search(p));
    if (!added.length && !unclear.length) {
      const ask = 'Nothing found for ' + parts.join(', ') + '.';
      showNote(ask);
      if (onSay) onSay(ask);
      return;
    }
    if (!added.length) {
      // no part is sure: nothing is added, and the note asks the question
      let note = askSentence(unclear);
      if (misses.length) note += ' Not found: ' + misses.join(', ') + '.';
      showNote(note);
      if (onSay) onSay(note);
      return;
    }
    hideSuggest();
    showNote('');
    $('latest-q').value = '';
    if (onChooseMany) onChooseMany(added, misses, unclear);
  }

  // --- the rows ---------------------------------------------------------------

  // the raw rows of the answer, in order; rowModel turns one into words when
  // the list is built, so the filter and the list never map twice
  function rowsOf(d) {
    return d && d.first ? d.first : [];
  }

  function setHot(cve) {
    hot = cve || null;
    plot.setHot(hot);
    for (const map of [rowByCve, nextByCve]) {
      for (const [key, row] of map) row.classList.toggle('hot', key === hot);
    }
    // the marks and the paths answer the row, and the row answers them
    for (const [key, els] of hotEls) {
      for (const el of els) el.classList.toggle('on', key === hot);
    }
  }

  // The icon of a row: the one function of the page, over the environment
  // data's products and the line icons of the knowledge.
  function iconSources() {
    const st = env ? env.store.state : null;
    return {
      logoFor: (name) => logoForName(st && st.environment ? st.environment.products : null, name),
      lineIcons: env ? env.ctx.lineIcons : null,
    };
  }

  // `rank` is the place of the row in the list it stands in, from 1: the list
  // is an order of work, and the number says so.
  function rowNode(model, t, rank) {
    const node = document.createElement('div');
    node.className = 'lt-row';
    node.dataset.cve = model.cve;
    const summary = document.createElement('button');
    summary.type = 'button';
    summary.className = 'lt-open';
    summary.setAttribute('aria-haspopup', 'dialog');
    summary.dataset.focusKey = 'lt-' + model.cve;
    const place = document.createElement('span');
    place.className = 'lt-rank';
    place.textContent = String(rank);
    const box = rowIconNode(model.name, model.kind, iconSources());
    const mid = document.createElement('span');
    mid.className = 'lt-mid';
    const nm = document.createElement('span');
    nm.className = 'lt-nm';
    const tag = document.createElement('span');
    // the dot wears the colour of the priority, as the key of the picture
    tag.className = 'lt-tag lt-tag-' + (model.priority === 'P1+' ? 'p1x' : model.priority === 'P2' ? 'p2' : 'p1');
    tag.append(document.createTextNode(model.priority));
    // the CVE leads: it is what the page counts, and the one part of a row
    // that is unique; the product stands beside it (owner, 2026-12-23)
    const id = document.createElement('span');
    id.className = 'lt-id';
    id.textContent = model.cve;
    const product = document.createElement('span');
    product.className = 'lt-product';
    product.textContent = model.name;
    nm.append(id, product, tag);
    // the quiet "Public exploit" label, beside the priority; on a
    // P1+ row the attacked word stands alone
    const exploit = exploitTag(model.exploit, model.priority);
    if (exploit) nm.append(exploit);
    const doLine = document.createElement('span');
    doLine.className = 'lt-do';
    // what attackers can do and, when CISA listed an old CVE inside the
    // period, when it was attacked; both together, on a phone in two lines
    const quiet = [model.doText, model.oldText].filter(Boolean).join(' · ');
    if (quiet) doLine.textContent = quiet;
    mid.append(nm, doLine);
    const pc = document.createElement('span');
    pc.className = 'lt-pc';
    pc.append(document.createTextNode(model.likely[0]));
    const small = document.createElement('small');
    small.textContent = model.likely[1];
    pc.append(small);
    summary.append(place, box, mid, pc);
    // the row answers the pointer and the keyboard, and on the levels view it
    // holds the spotlight walk while it is hovered or focused
    summary.addEventListener('pointerenter', () => {
      setHot(model.cve);
      holdLevels(model.cve);
    });
    summary.addEventListener('pointerleave', () => {
      setHot(null);
      holdLevels(null);
    });
    summary.addEventListener('focusin', () => {
      setHot(model.cve);
      holdLevels(model.cve);
    });
    summary.addEventListener('focusout', () => {
      setHot(null);
      holdLevels(null);
    });
    summary.addEventListener('click', () => {
      if (onOpenCve) onOpenCve(t);
    });
    node.append(summary);
    return node;
  }

  // --- the render -------------------------------------------------------------

  // the line under the headline names the day of the data, whose CVEs these
  // are, the period and the order; a view that opened on the year by the
  // page's own choice says why (YEAR_WHY in model.js)
  function renderLede() {
    if (!data) return;
    const autoYear = autoPeriod && (data.period || period) === 'year';
    $('latest-lede').textContent = ledeText(data.since, dataYear, autoYear, builtAt());
  }

  function renderHeadline() {
    const h1 = $('latest-h1');
    if (!data) {
      // the question stays until the answer lands: nothing jumps
      h1.textContent = 'Which CVEs should you fix first?';
      return;
    }
    renderLede();
    h1.replaceChildren();
    const total = data.total || 0;
    const totalNode = document.createElement('span');
    totalNode.className = 'lt-total';
    totalNode.textContent = fmtInt(total);
    h1.append(totalNode, document.createTextNode(' new CVE' + (total === 1 ? '' : 's') + ' '));
    const when = document.createElement('span');
    when.className = 'lt-when';
    const select = document.createElement('select');
    select.id = 'latest-when';
    select.setAttribute('aria-label', 'Period');
    for (const p of PERIODS) {
      const option = document.createElement('option');
      option.value = p;
      option.textContent = PERIOD_WORDS[p];
      if (p === (data.period || period)) option.selected = true;
      select.append(option);
    }
    select.addEventListener('change', () => {
      // the period lives in the hash, so Back works; the view stays where it is
      window.location.hash = latestHash(layoutId, select.value);
    });
    when.append(select);
    h1.append(when, document.createElement('br'), document.createElement('em'));
    // the red number counts the rows that are shown: the products
    // the person does not have are out of it, the big number of the headline
    // stays as it was when nothing is hidden
    const all = rowsOf(data);
    const shown = shownRowsOf(data);
    const urgent = shown.filter((t) => t.priority === 'P1+' || t.priority === 'P1').length;
    h1.lastChild.textContent = headlineFew(shown.length !== all.length ? urgent : data.first_total);
  }

  function renderKey() {
    const key = $('latest-key');
    key.replaceChildren();
    if (!data) return;
    for (const entry of legendEntries(data.counts, data.unscored)) {
      const item = document.createElement('span');
      const mark = document.createElement('i');
      // not rated yet wears the dashed ring of the picture, not a filled dot
      mark.className =
        'lt-mark' + (entry.shape === 'diamond' ? ' d' : '') + (entry.plain ? ' ring' : '');
      mark.style.setProperty('--k', 'var(' + entry.var + ')');
      item.append(mark);
      const b = document.createElement('b');
      b.textContent = fmtInt(entry.count);
      item.append(b);
      item.append(document.createTextNode(' ' + entry.name));
      key.append(item);
    }
    // the two dashed lines of the picture are named once, here
    for (const line of KEY_LINES) {
      const item = document.createElement('span');
      const mark = document.createElement('i');
      mark.className = 'lt-line' + (line.dir === 'v' ? ' v' : '');
      item.append(mark);
      item.append(document.createTextNode(line.text));
      key.append(item);
    }
  }

  // The rows the list holds now: the whole ranked list, or what the picture
  // shows, or the chosen place. The list and the click of the picture read it.
  // The rows of the hidden products are out of it.
  function currentFiltered() {
    const all = shownRowsOf(data);
    // the levels view: the pressed tile narrows the list, else the whole list
    if (layoutId === 'levels') {
      return levelsFilter && levelsData
        ? filterItems(levelsData.items, levelsFilter).map((it) => it.row)
        : all;
    }
    const layout = currentLayout();
    const ranked = layoutId === 'rank' || (layoutId !== 'deps' && !layout);
    if (ranked) return all;
    const cell =
      place && layout && layout.rows[place.line] ? layout.rows[place.line][place.cell] : null;
    return cell
      ? placeItems(layout, all, cell)
      : layoutId === 'deps'
        ? depsSplit(all).libs
        : pictureRows(layout, all);
  }

  // A click on the picture opens that CVE, and marks its row when it stands in
  // the list.
  function openCve(cve) {
    const t = currentFiltered().find((row) => row.cve === cve);
    if (!t) return;
    const node = rowByCve.get(cve);
    if (node) node.scrollIntoView({ block: 'nearest' });
    setHot(cve);
    if (onOpenCve) onOpenCve(t);
  }

  function renderList() {
    // the row under the pointer is about to go, and a row that goes sends no leave
    holdLevels(null);
    const head = $('latest-count');
    const clear = $('latest-clear');
    const allBtn = $('latest-all');
    const rows = $('latest-rows');
    rowByCve.clear();
    rows.replaceChildren();
    if (!data && loading) {
      // while the answer runs: what is loading, and three grey rows, never an
      // empty page with a headline that looks finished
      const line = document.createElement('p');
      line.className = 'lt-loading';
      line.textContent = "Loading today's CVEs...";
      rows.append(line);
      for (let i = 0; i < 3; i++) {
        const sk = document.createElement('div');
        sk.className = 'lt-skel';
        sk.append(document.createElement('span'), document.createElement('span'));
        rows.append(sk);
      }
      rows.setAttribute('aria-busy', 'true');
      head.textContent = '';
      return;
    }
    rows.removeAttribute('aria-busy');
    const all = shownRowsOf(data);
    const layout = currentLayout();
    const ranked = layoutId === 'rank' || (layoutId !== 'deps' && !layout);
    const cell =
      place && layout && layout.rows[place.line] ? layout.rows[place.line][place.cell] : null;
    const filtered = currentFiltered();
    // the list is always the same thing, the order to fix in; a place only
    // narrows it, and a picture that cannot place every CVE says how many
    const lvName = layoutId === 'levels' && levelsFilter ? levelName(levelsFilter) : '';
    const title = lvName ? 'Fix first: ' + lvName : cell ? 'Fix first: ' + cell.name : 'Fix first';
    const part = !ranked && !cell && !lvName && filtered.length < all.length;
    head.textContent = data
      ? fmtInt(filtered.length) + (part ? ' of ' + fmtInt(all.length) : '')
      : '';
    clear.hidden = !cell && !lvName;
    clear.textContent = 'Show all';
    // the rest of the list stays readable at the button of the head
    allBtn.hidden = !data || ranked || !!cell || !!lvName;
    allBtn.textContent = data ? 'Show all ' + fmtInt(all.length) : 'Show all';
    if (!data) return;
    // the list paginates in every view; the head button of a layout carries
    // the whole list, the bottom button the rest of the picture
    const visible = filtered.slice(0, shown);
    // every number gets the room of the longest one, so the rows stay in line
    rows.style.setProperty('--rank-w', String(visible.length).length + 'ch');
    for (const [i, t] of visible.entries()) {
      const model = modelOf(t);
      const node = rowNode(model, t, i + 1);
      rowByCve.set(model.cve, node);
      rows.append(node);
    }
    if (shown < filtered.length) {
      const rest = document.createElement('p');
      rest.className = 'lt-rest';
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = 'Show all ' + fmtInt(filtered.length);
      button.addEventListener('click', () => {
        shown = 1e6;
        renderList();
      });
      rest.append(button);
      rows.append(rest);
    }
    if (shown > SHORT && filtered.length > SHORT) {
      rows.append(
        lessButton('latest-less', () => {
          shown = SHORT;
          renderList();
          backToHead($('latest-list-title'), rows.querySelector('.lt-rest button'));
        })
      );
    }
    if (!filtered.length) {
      const quiet = document.createElement('p');
      quiet.className = 'lt-rest';
      quiet.textContent = emptyText(lvName || (cell ? cell.name : ''));
      rows.append(quiet);
    }
    $('latest-list-title').textContent = title;
    markSpot();
  }

  // The rows of "Next up" the data holds; none in older data.
  function nextRowsOf(d) {
    const up = nextUpOf(d);
    return up ? up.rows : [];
  }

  // "Next up", below the rows of "Fix first" and its buttons: the same rows by
  // the same rowNode, the numbers from 1 again. It stands in every view while
  // nothing is selected: a pressed place or level narrows "Fix first" and
  // hides it, because the pictures hold only the rows of "Fix first". The rows
  // of the hidden products go, as in the list above; without any row left the
  // whole section goes.
  function renderNext() {
    const rowsBox = $('latest-next-rows');
    const up = nextUpOf(data);
    const layout = currentLayout();
    const cell = place && layout && layout.rows[place.line] ? layout.rows[place.line][place.cell] : null;
    const selected = !!cell || (layoutId === 'levels' && !!levelsFilter);
    const all = nextRowsOf(data);
    const rows = notMine ? notMine.split(all).shown : all;
    // the row under the pointer is about to go, and a row that goes sends no leave
    holdLevels(null);
    nextByCve.clear();
    rowsBox.replaceChildren();
    $('latest-next').hidden = selected || !rows.length;
    if (selected || !rows.length) return;
    // the data holds the whole list or its first 40: only the whole list can
    // say how many are left without the hidden products
    const cut = up.total > all.length;
    $('latest-next-count').textContent = fmtInt(cut ? up.total : rows.length);
    // the line follows the rows the section holds: one public exploit among
    // them, and the line says so
    $('latest-next-why').textContent = nextUpLine(rows);
    const visible = rows.slice(0, nextShown);
    // every number gets the room of the longest one, as in the list above
    rowsBox.style.setProperty('--rank-w', String(visible.length).length + 'ch');
    for (const [i, t] of visible.entries()) {
      const model = modelOf(t);
      const node = rowNode(model, t, i + 1);
      nextByCve.set(model.cve, node);
      rowsBox.append(node);
    }
    if (visible.length < rows.length) {
      const rest = document.createElement('p');
      rest.className = 'lt-rest';
      const button = document.createElement('button');
      button.type = 'button';
      // "Show all 40" would promise all of them while the data holds a part
      button.textContent = (cut ? 'Show ' : 'Show all ') + fmtInt(rows.length);
      button.addEventListener('click', () => {
        nextShown = 1e6;
        renderNext();
      });
      rest.append(button);
      rowsBox.append(rest);
    }
    if (nextShown > NEXT_SHORT && rows.length > NEXT_SHORT) {
      rowsBox.append(
        lessButton('latest-next-less', () => {
          nextShown = NEXT_SHORT;
          renderNext();
          backToHead($('latest-next-title'), rowsBox.querySelector('.lt-rest button'));
        })
      );
    }
    // the cut of the data, once every row it holds is on the page
    const cutText = cut && visible.length === rows.length ? shownLine(up.total, visible.length) : '';
    $('latest-next-shown').hidden = !cutText;
    $('latest-next-shown').textContent = cutText;
    const moreText = moreLine(data.counts, up.total, data.unscored);
    $('latest-next-more').hidden = !moreText;
    $('latest-next-more').textContent = moreText;
  }

  // --- the layouts: the tabs, the tiers of places and the flow of a library ---

  function currentLayouts() {
    const st = env ? env.store.state : null;
    const list = st && st.environment ? st.environment.layouts : null;
    return Array.isArray(list) ? list : [];
  }

  function currentLayout() {
    return currentLayouts().find((l) => l.id === layoutId) || null;
  }

  function renderLens() {
    const box = $('latest-lens');
    const have = currentLayouts().map((l) => l.id);
    // Levels first and Ranked second always; the answer's layouts after; the
    // old "Way in" is gone (Levels says the same and more)
    const ids = ['levels', 'rank', 'saas', 'app', 'deps', 'office'].filter(
      (id) => id === 'levels' || id === 'rank' || id === 'deps' || have.includes(id)
    );
    box.replaceChildren();
    for (const id of ids) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = tabName(id, currentLayouts());
      button.setAttribute('aria-pressed', String(id === layoutId));
      button.addEventListener('click', () => {
        place = null;
        shown = SHORT;
        pendingAsk = null;
        // a view opens on its own default period, and the hash carries no
        // period until someone chooses one: the page then knows it chose the
        // period itself, and a layout that opened on the year says why
        const target = '#latest/' + id;
        if (window.location.hash === target) render();
        else window.location.hash = target;
      });
      box.append(button);
    }
    // on a narrow screen the row scrolls sideways; move only the row itself so
    // the selected lens is whole, never the page
    const current = box.querySelector('button[aria-pressed="true"]');
    if (current) {
      const boxRect = box.getBoundingClientRect();
      const curRect = current.getBoundingClientRect();
      const pad = 8;
      if (curRect.left < boxRect.left + pad) {
        box.scrollLeft -= boxRect.left + pad - curRect.left;
      } else if (curRect.right > boxRect.right - pad) {
        box.scrollLeft += curRect.right - (boxRect.right - pad);
      }
    }
  }

  function renderLayoutView() {
    hotEls = new Map();
    const plotSec = document.querySelector('.latest-plot');
    const box = $('latest-layout');
    const levelsSec = $('latest-levels');
    const isLevels = layoutId === 'levels';
    const ranked = layoutId === 'rank';
    if (plotSec) plotSec.hidden = !ranked;
    if (levelsSec) levelsSec.hidden = !isLevels;
    if (isLevels) {
      box.hidden = true;
      if (data) {
        // the picture is built from the rows that are shown: no tile
        // for a way or place left without a CVE
        levelsData = buildLevels(shownRowsOf(data));
        // a pressed tile the new period does not hold is let go
        if (!filterItems(levelsData.items, levelsFilter).length) levelsFilter = null;
        levelsComp.render(levelsData, levelsFilter);
      } else {
        levelsData = null;
        levelsComp.render(null);
      }
      syncLevels();
      markSpot();
      return;
    }
    levelsData = null;
    syncLevels();
    if (ranked || !data) {
      box.hidden = true;
      return;
    }
    const layout = currentLayout();
    if (!layout && layoutId !== 'deps') {
      // a layout the answer does not hold: the ranked view stands in
      box.hidden = true;
      if (plotSec) plotSec.hidden = false;
      return;
    }
    box.hidden = false;
    box.replaceChildren();
    if (layoutId === 'deps') buildFlow(box);
    else buildTiers(box, layout);
    if (pendingAsk) box.append(askNode(pendingAsk));
  }

  // One mark of a place or a flow: decoration only, that answers the pointer
  // with its row. P1+ is a diamond, P1 a circle: the two never differ by
  // colour alone.
  function markNode(t) {
    const model = modelOf(t);
    const mark = document.createElement('i');
    mark.className = 'lt-dia' + (model.priority === 'P1' ? ' round' : '');
    mark.style.setProperty('--k', t.priority === 'P1+' ? 'var(--p1x)' : 'var(--p1)');
    mark.dataset.cve = model.cve;
    if (!hotEls.has(model.cve)) hotEls.set(model.cve, []);
    hotEls.get(model.cve).push(mark);
    mark.addEventListener('pointerenter', () => setHot(model.cve));
    mark.addEventListener('pointerleave', () => setHot(null));
    return mark;
  }

  function buildTiers(box, layout) {
    const rows = shownRowsOf(data);
    if (layout.top) {
      const from = document.createElement('div');
      from.className = 'lt-from';
      from.textContent = layout.top;
      box.append(from);
    }
    layout.rows.forEach((line, li) => {
      const tier = document.createElement('div');
      tier.className = 'lt-tier';
      tier.style.gridTemplateColumns = line
        .map((cell) => 'minmax(0,' + ((cell.size || 1) + 0.6) + 'fr)')
        .join(' ');
      line.forEach((cell, ci) => {
        const items = placeItems(layout, rows, cell);
        const seen = items.filter((t) => t.kev_added).length;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'lt-place' + (items.length ? '' : ' none');
        button.setAttribute('aria-pressed', String(!!place && place.line === li && place.cell === ci));
        button.setAttribute(
          'aria-label',
          cell.name + ', ' + items.length + ' to fix first, ' + seen + ' attacked' +
            (items.length ? ', first ' + items[0].cve : '')
        );
        const ph = document.createElement('span');
        ph.className = 'lt-ph';
        ph.append(document.createTextNode(cell.name));
        const count = document.createElement('b');
        count.textContent = String(items.length);
        ph.append(count);
        const marks = document.createElement('span');
        marks.className = 'lt-marks';
        for (const t of items) marks.append(markNode(t));
        button.append(ph, marks);
        const cellBox = document.createElement('div');
        cellBox.className = 'lt-cell' + (items.length ? '' : ' none');
        cellBox.append(button);
        // the CVE to start with in this place, by name: the marks show how
        // many and how bad, this line says which one is first and opens it
        if (items.length) {
          const top = document.createElement('button');
          top.type = 'button';
          top.className = 'lt-top';
          top.setAttribute('aria-haspopup', 'dialog');
          top.addEventListener('click', () => {
            if (onOpenCve) onOpenCve(items[0]);
          });
          const id = document.createElement('b');
          id.textContent = items[0].cve;
          top.append(document.createTextNode('First: '), id);
          cellBox.append(top);
        }
        button.addEventListener('click', () => {
          place = place && place.line === li && place.cell === ci ? null : { line: li, cell: ci };
          shown = SHORT;
          render();
        });
        tier.append(cellBox);
      });
      box.append(tier);
    });
    box.append(layoutFoot(layout));
  }

  // The foot of a layout: what the diamonds mean, and the button that runs
  // the layout in the environment, when the layout brings a starting drawing.
  function layoutFoot(layout) {
    const foot = document.createElement('div');
    foot.className = 'layout-foot';
    const lg = document.createElement('span');
    lg.className = 'lg';
    for (const entry of [
      ['P1+', 'attacked', true],
      ['P1', 'severe and likely', false],
    ]) {
      const s = document.createElement('span');
      const m = document.createElement('i');
      m.className = 'lt-dia' + (entry[2] ? '' : ' round');
      m.style.setProperty('--k', entry[0] === 'P1+' ? 'var(--p1x)' : 'var(--p1)');
      s.append(m, document.createTextNode(' ' + entry[0] + ' ' + entry[1]));
      lg.append(s);
    }
    // the picture leaves the rest out, so it says so
    const less = document.createElement('span');
    less.textContent = 'Less urgent CVEs are not drawn';
    lg.append(less);
    foot.append(lg);
    if (layout.start) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = layout.use || 'I run something like this';
      button.addEventListener('click', () => {
        if (onRunLayout) onRunLayout(layout);
      });
      foot.append(button);
    }
    return foot;
  }

  // The question the page asks when the environment already holds a drawing
  // and the layout's button is pressed: add, replace, or leave it be.
  function askNode(layout) {
    const bar = document.createElement('div');
    bar.className = 'layout-ask';
    const q = document.createElement('p');
    q.className = 'q';
    q.textContent =
      'Your environment already holds your systems. Add the systems of this layout to them, or replace yours? Replacing can be undone.';
    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'btn';
    add.textContent = 'Add to mine';
    add.addEventListener('click', () => answerAsk('add'));
    const rep = document.createElement('button');
    rep.type = 'button';
    rep.className = 'btn';
    rep.textContent = 'Replace';
    rep.addEventListener('click', () => answerAsk('replace'));
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'quiet';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => answerAsk(null));
    bar.append(q, add, rep, cancel);
    return bar;
  }

  function answerAsk(mode) {
    const layout = pendingAsk;
    pendingAsk = null;
    if (layout && mode && onLayoutAsk) onLayoutAsk(layout, mode);
    renderLayoutView();
  }

  // The Dependencies view: a flaw, its package, your app, with a curve for
  // every way, and the libraries that cannot be placed counted in words.
  function buildFlow(box) {
    const rows = shownRowsOf(data);
    const split = depsSplit(rows);
    const flow = document.createElement('div');
    flow.className = 'lt-flow';
    const svg = document.createElementNS(SVG_NS, 'svg');
    const left = document.createElement('div');
    left.className = 'lt-fl';
    const h3a = document.createElement('h3');
    h3a.textContent = 'Flaw in';
    left.append(h3a);
    const mid = document.createElement('div');
    mid.className = 'lt-fm';
    const h3b = document.createElement('h3');
    h3b.textContent = 'Package';
    mid.append(h3b);
    const app = document.createElement('div');
    app.className = 'lt-fa';
    app.textContent = 'Your app';
    const pairs = [];
    // a short name that stands for more than one package gets its group in
    // front, so the two are told apart in the column
    const shorts = new Map();
    for (const t of split.libs) {
      for (const p of t.packages || []) {
        const key = String(p.name || '').replace(/^.*:/, '');
        shorts.set(key, (shorts.get(key) || 0) + 1);
      }
    }
    for (const t of split.libs) {
      const model = modelOf(t);
      const fi = document.createElement('div');
      fi.className = 'lt-fi';
      const name = document.createElement('span');
      name.textContent = model.name;
      fi.append(markNode(t), name);
      left.append(fi);
      for (const p of (t.packages || []).slice(0, 2)) {
        const cleaned = String(p.name || '').replace(/^github\.com\//, '');
        const short = cleaned.replace(/^.*:/, '');
        const label = pkgLabel(cleaned, (shorts.get(short) || 0) > 1);
        const fp = document.createElement('div');
        fp.className = 'lt-fp';
        const span = document.createElement('span');
        span.textContent = label.text;
        // the whole name on the hover, and when the keyboard lands on it
        fp.title = label.full;
        fp.tabIndex = 0;
        fp.setAttribute('aria-label', label.full);
        fp.addEventListener('focus', () => {
          span.textContent = label.full;
        });
        fp.addEventListener('blur', () => {
          span.textContent = label.text;
        });
        const small = document.createElement('small');
        small.textContent = p.ecosystem || '';
        fp.append(span, small);
        mid.append(fp);
        pairs.push({ a: fi, e: fp, model });
      }
      // a flaw whose data names no package still gets a line, in quiet text
      if (!(t.packages || []).length) {
        const fp = document.createElement('div');
        fp.className = 'lt-fp lt-fp-none';
        const span = document.createElement('span');
        span.textContent = 'no package named';
        fp.append(span);
        mid.append(fp);
        pairs.push({ a: fi, e: fp, model });
      }
    }
    flow.append(svg, left, mid, app);
    box.append(flow);
    // the curves, once the boxes have their places
    const o = flow.getBoundingClientRect();
    const ar = app.getBoundingClientRect();
    svg.setAttribute('viewBox', '0 0 ' + o.width + ' ' + o.height);
    for (const pair of pairs) {
      const a = pair.a.getBoundingClientRect();
      const e = pair.e.getBoundingClientRect();
      const color = pair.model.priority === 'P1+' ? 'var(--p1x)' : 'var(--p1)';
      const curve = (x1, y1, x2, y2) => {
        const path = document.createElementNS(SVG_NS, 'path');
        const m = (x1 + x2) / 2;
        path.setAttribute(
          'd',
          'M' + (x1 - o.x) + ' ' + (y1 - o.y) +
            'C' + (m - o.x) + ' ' + (y1 - o.y) + ' ' +
            (m - o.x) + ' ' + (y2 - o.y) + ' ' +
            (x2 - o.x) + ' ' + (y2 - o.y)
        );
        path.style.stroke = color;
        path.dataset.cve = pair.model.cve;
        if (!hotEls.has(pair.model.cve)) hotEls.set(pair.model.cve, []);
        hotEls.get(pair.model.cve).push(path);
        path.addEventListener('pointerenter', () => setHot(pair.model.cve));
        path.addEventListener('pointerleave', () => setHot(null));
        svg.append(path);
      };
      curve(a.right + 4, a.y + a.height / 2, e.x - 6, e.y + e.height / 2);
      if (ar.width) curve(e.right + 6, e.y + e.height / 2, ar.x, ar.y + ar.height / 2);
    }
    const foot = document.createElement('div');
    foot.className = 'layout-foot';
    // the count of the rows that are shown, as the list beside it counts them
    const few = shownRowsOf(data).length;
    // a lock file or an SBOM is refused, so the foot does not offer
    // one; it says where the libraries really come from and what shows which
    // of them are yours
    foot.append(
      document.createTextNode(
        split.libs.length +
          ' of the ' +
          fmtInt(few) +
          ' are in libraries. You rarely choose them: they arrive with something else you use. ' +
          "A scanner's CVE list shows which are yours."
      )
    );
    box.append(foot);
  }

  function render() {
    renderHeadline();
    renderKey();
    renderLens();
    renderLayoutView();
    renderList();
    renderNext();
    if (hiddenLine) {
      const split = notMine ? notMine.split([...rowsOf(data), ...nextRowsOf(data)]) : null;
      hiddenLine.render(split ? { hidden: split.hidden.length, attacked: split.attackedHidden } : { hidden: 0, attacked: 0 });
    }
    plot.setData(data);
  }

  $('latest-clear').addEventListener('click', () => {
    if (layoutId === 'levels' && levelsComp) {
      levelsComp.setFilter(null);
      return;
    }
    place = null;
    shown = SHORT;
    render();
  });

  // The first rows of the world, for a view that has no systems yet: the same
  // rows as here, most urgent first, in any list element. The rows of the
  // hidden products are out; the number of the rows that stand comes
  // back, for the count of the list that holds them.
  function fillWorld(host, answer, n) {
    const all = shownRowsOf(answer);
    const list = all.slice(0, n);
    const year = newestYear(rowsOf(answer));
    host.style.setProperty('--rank-w', String(list.length).length + 'ch');
    host.replaceChildren(
      ...list.map((t, i) => rowNode(rowModel(t, answer.since, year), t, i + 1))
    );
    return all.length;
  }

  return {
    route,
    fillWorld,
    iconOf: (name, kind) => rowIconNode(name, kind, iconSources()),
    // the layouts arrive with the environment, after the first page has
    // already drawn its tabs: this re-draws them when they land
    refresh,
    // the day of the data is known now
    dated: renderLede,
    // the list changed: draw everything again from the rows that
    // are shown, wherever the view stands
    redraw: () => render(),
    // the raw rows of the current period, for the toast that counts a hide
    rows: () => [...rowsOf(data), ...nextRowsOf(data)],
    exportRows: () => (data ? shownRowsOf(data).map(exportRow) : []),
    askLayout: (layout) => {
      pendingAsk = layout;
      renderLayoutView();
    },
  };
}