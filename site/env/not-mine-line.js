// The line that says what the list hides: how many CVEs of the rows this list
// stands at are left out, with the "Show again" button beside it and the small
// list the button opens (one "Show" per product and "Show all"). The whole
// form names the products, the short form (the environment and the compare)
// names none of them. Every view asks the one list of site/env/not-mine.js;
// this only puts the words and the buttons on the page, as text.
//
// render(counts) takes the counts of the rows this list stands at, from the
// split() of exactly those rows: {hidden, attacked}. The focus stays in the
// line: after a "Show" it goes to the next "Show", else to "Show again", else
// to the heading of the list when the line is gone; Escape closes the small
// list and puts the focus on "Show again"; a press outside closes it.

import { el } from '../env-page/dom.js';
import { lineText } from './not-mine.js';

/**
 * createNotMineLine({notMine, short, heading}) gives {node, render}: the line
 * and its small list. render(counts) reads the list again, so a change of
 * another tab or of another view shows here too. "Show" takes one product off
 * the list and "Show all" takes the whole list off; the views redraw
 * themselves through the onChange of the list. heading is the selector of the
 * heading of the list the line stands at, for the focus when the line goes.
 */
export function createNotMineLine({ notMine, short = false, heading = null }) {
  const node = el('div', 'nm-line');
  node.hidden = true;
  const text = el('span', 'nm-text');
  const toggle = el('button', 'link', 'Show again');
  toggle.type = 'button';
  toggle.setAttribute('aria-expanded', 'false');
  const pop = el('div', 'nm-pop');
  pop.hidden = true;
  node.append(text, toggle, pop);
  let open = false;

  function setOpen(on) {
    open = !!on && !node.hidden;
    pop.hidden = !open;
    toggle.setAttribute('aria-expanded', String(open));
  }

  // the heading of the list, for the focus when the line is gone
  function focusHeading() {
    let h = heading ? document.querySelector(heading) : null;
    if (!h) {
      let sec = node.closest('section');
      while (sec && !sec.querySelector('h1, h2')) {
        const parent = sec.parentElement && sec.parentElement.closest('section');
        if (!parent || parent === sec) break;
        sec = parent;
      }
      h = sec && sec.querySelector('h1, h2');
    }
    if (!h) return false;
    // a heading is not in the tab order by itself: it takes the focus once
    h.tabIndex = -1;
    h.focus({ preventScroll: true });
    return true;
  }

  // the focus after a button of the small list is gone: the next "Show", else
  // "Show again", else (the line gone) the heading of the list
  function focusAfterShow(at) {
    if (node.hidden) {
      focusHeading();
      return;
    }
    const buttons = [...pop.querySelectorAll('.nm-pop-row button')];
    const target = buttons[Math.min(at, buttons.length - 1)] || toggle;
    target.focus({ preventScroll: true });
  }

  toggle.addEventListener('click', () => setOpen(!open));

  // Escape closes the small list and puts the focus on "Show again"
  node.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && open) {
      setOpen(false);
      toggle.focus({ preventScroll: true });
    }
  });

  // A press outside the line closes the small list. The path of the event is
  // fixed when the press starts its way up, so a "Show" that the redraw has
  // taken away still counts as inside, and so does a click a screen reader
  // sends without a pointer or a key.
  document.addEventListener('click', (event) => {
    if (open && !event.composedPath().includes(node)) setOpen(false);
  });

  function render(counts) {
    const entries = notMine.read();
    if (!entries.length) {
      node.hidden = true;
      setOpen(false);
      return;
    }
    node.hidden = false;
    text.textContent = lineText(entries, counts, short);
    pop.replaceChildren();
    for (const [at, entry] of entries.entries()) {
      const row = el('div', 'nm-pop-row');
      row.append(el('span', 'nm-pop-name', entry.name || 'this'));
      const show = el('button', 'link', 'Show');
      show.type = 'button';
      show.setAttribute('aria-label', 'Show ' + (entry.name || 'this'));
      show.addEventListener('click', () => {
        notMine.remove(entry); // the views and this line redraw now
        focusAfterShow(at);
      });
      row.append(show);
      pop.append(row);
    }
    const all = el('button', 'link', 'Show all');
    all.type = 'button';
    all.addEventListener('click', () => {
      notMine.clear();
      focusAfterShow(0);
    });
    pop.append(all);
  }

  render({ hidden: 0, attacked: 0 });
  return { node, render };
}
