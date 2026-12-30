// An accessible combobox, the ARIA pattern: the input is role=combobox with
// aria-expanded, aria-controls and aria-activedescendant; the suggestions are
// role=option inside a role=listbox. Arrow keys move, Enter or a click picks,
// Escape closes. The caller gives a search function and a pick function; this
// file knows nothing about products or systems.
//
// search(text) gives a promise of [{value, label, detail, data}]; a late
// answer is dropped, so fast typing never shows an old list.

// The option rows of one search answer, as both fields draw them: a group
// header when the group changes (the header is not an option, so the arrow
// keys step over it), and one <li> per option with its quiet second line and
// its detail. A question ("Which one do you have?") is the first line, above
// the group heads and no option. The caller adds its own keys, listeners and
// aria on top.
export function optionRows(options, { active = -1, idPrefix = '', onOption = null, question = null } = {}) {
  const items = [];
  if (question) {
    const askLine = document.createElement('li');
    askLine.setAttribute('role', 'presentation');
    askLine.className = 'combo-ask';
    askLine.textContent = question;
    items.push(askLine);
  }
  let lastGroup = null;
  options.forEach((option, i) => {
    const group = option.groupLabel || null;
    if (group && group !== lastGroup) {
      const head = document.createElement('li');
      head.setAttribute('role', 'presentation');
      head.className = 'combo-group';
      head.textContent = group;
      items.push(head);
    }
    lastGroup = group;
    const li = document.createElement('li');
    li.setAttribute('role', 'option');
    li.id = idPrefix + '-opt-' + i;
    li.dataset.index = String(i);
    li.setAttribute('aria-selected', String(i === active));
    if (option.also) {
      // a joined group: the name, and under it the other names the data
      // holds for it as a quiet note
      const main = document.createElement('span');
      main.className = 'opt-main';
      main.append(document.createTextNode(option.label));
      const also = document.createElement('span');
      also.className = 'opt-also';
      also.textContent = option.also;
      main.append(also);
      li.append(main);
    } else {
      li.append(document.createTextNode(option.label));
    }
    if (option.detail) {
      const detail = document.createElement('span');
      detail.className = 'detail';
      detail.textContent = option.detail;
      li.append(detail);
    }
    if (onOption) onOption(li, option, i);
    items.push(li);
  });
  return items;
}

export function createCombobox({
  input,
  listbox,
  search,
  pick,
  minChars = 0,
  debounceMs = 150,
  ask = null,
  announce = null,
}) {
  let options = [];
  let shownFor = null; // the text the options answer
  let active = -1;
  let isOpen = false;
  let timer = null;
  let seq = 0;
  // the person moved the mark with an arrow, Home or End since the list was
  // set: Enter then picks the marked row at once. Without it the first Enter
  // asks when the first answer is a guess (ask(options) gives a text), and the
  // next Enter picks the row that stands marked.
  let chosen = false;
  // the question of a guess: the first line of the listbox, or null
  let question = null;

  function setOpen(open) {
    isOpen = open && options.length > 0;
    input.setAttribute('aria-expanded', String(isOpen));
    listbox.hidden = !isOpen;
    if (!isOpen) {
      input.removeAttribute('aria-activedescendant');
      active = -1;
      // the question goes away with the list
      chosen = false;
      question = null;
    }
  }

  function optionId(i) {
    return listbox.id + '-opt-' + i;
  }

  function render() {
    const items = optionRows(options, { active, idPrefix: listbox.id, question });
    listbox.replaceChildren(...items);
    // the box shows its top, so the question is seen and not a row far below
    if (question) listbox.scrollTop = 0;
    if (isOpen && active >= 0) input.setAttribute('aria-activedescendant', optionId(active));
    else input.removeAttribute('aria-activedescendant');
  }

  function setActive(i) {
    active = i;
    // only the options, so a group header does not shift the steps
    const lis = listbox.querySelectorAll('[role=option]');
    for (let k = 0; k < lis.length; k++) {
      lis[k].setAttribute('aria-selected', String(k === i));
    }
    if (i >= 0) {
      input.setAttribute('aria-activedescendant', optionId(i));
      const option = lis[i];
      if (option && option.scrollIntoView) {
        option.scrollIntoView({ block: 'nearest' });
      }
    } else {
      input.removeAttribute('aria-activedescendant');
    }
  }

  async function update() {
    const text = input.value.trim();
    const mine = ++seq;
    if (text.length < minChars) {
      options = [];
      render();
      setOpen(false);
      return;
    }
    let result;
    try {
      result = await search(text);
    } catch {
      result = [];
    }
    if (mine !== seq) return; // a late answer for an older text
    // the text changed while the search ran: the answer is not for this field
    if (text !== input.value.trim()) return;
    options = Array.isArray(result) ? result : [];
    shownFor = text;
    render();
    // open only while the input still has the focus, so a finished search does
    // not pop a list under someone who has moved on
    setOpen(options.length > 0 && document.activeElement === input);
    if (isOpen) setActive(0);
  }

  function pickAt(i) {
    const option = options[i];
    if (!option) return;
    setOpen(false);
    pick(option);
  }

  // Enter on the marked row. The row the person chose with an arrow, Home or
  // End, and the question that already stands, go at once; else a guess (ask
  // gives a text) is asked instead of added: nothing is added, the list stays
  // open with the first row still marked, the question stands as the first
  // line of the list and is said aloud, and the next Enter picks the marked
  // row. Without an `ask` the field keeps its way: Enter picks.
  function enter() {
    if (question || chosen || !ask) {
      pickAt(active);
      return;
    }
    const text = ask(options);
    if (text) {
      question = text;
      render();
      if (announce) announce(text);
      return;
    }
    pickAt(active);
  }

  input.addEventListener('input', () => {
    // a new text drops the choice of the older list, and the question belongs
    // to the text before: it goes away with it, and the new text is asked
    // again when Enter comes
    chosen = false;
    if (question) {
      question = null;
      render();
    }
    // the common stacks of an empty field never stand beside words
    // that are not their own; between two words the list stays, so it does
    // not blink at every key
    if (shownFor === '') {
      options = [];
      render();
      setOpen(false);
    }
    clearTimeout(timer);
    timer = setTimeout(update, debounceMs);
  });

  input.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      // an arrow, Home or End is a choice: Enter then picks at once
      chosen = true;
      if (!isOpen) {
        clearTimeout(timer);
        update();
      } else if (options.length) {
        setActive(Math.min(active + 1, options.length - 1));
      }
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      chosen = true;
      if (isOpen && options.length) setActive(Math.max(active - 1, 0));
    } else if (event.key === 'Home' && isOpen) {
      event.preventDefault();
      chosen = true;
      setActive(0);
    } else if (event.key === 'End' && isOpen) {
      event.preventDefault();
      chosen = true;
      setActive(options.length - 1);
    } else if (event.key === 'Enter') {
      // only when a suggestion is highlighted: otherwise the form submits
      if (isOpen && active >= 0) {
        event.preventDefault();
        if (shownFor === input.value.trim()) {
          enter();
        } else {
          // Enter right after the last key: the list still answers an older
          // text, so the text as it stands is asked first, and the rule above
          // works on the answer of this text
          clearTimeout(timer);
          const text = input.value.trim();
          update().then(() => {
            if (isOpen && active >= 0 && shownFor === text && input.value.trim() === text) enter();
          });
        }
      } else if (!isOpen && input.value.trim() && shownFor !== input.value.trim()) {
        // a name pasted or typed so fast that no list came yet: the same way
        event.preventDefault();
        clearTimeout(timer);
        const text = input.value.trim();
        update().then(() => {
          if (isOpen && active >= 0 && shownFor === text && input.value.trim() === text) enter();
        });
      }
    } else if (event.key === 'Escape') {
      if (isOpen) {
        event.preventDefault();
        setOpen(false);
      }
    } else if (event.key === 'Tab') {
      setOpen(false);
    }
  });

  // a click on a suggestion must not blur the input before the pick
  listbox.addEventListener('mousedown', (event) => event.preventDefault());
  listbox.addEventListener('click', (event) => {
    const li = event.target.closest('[role=option]');
    if (li && li.dataset.index !== undefined) pickAt(Number(li.dataset.index));
  });

  input.addEventListener('blur', () => {
    // give a click on a suggestion a moment to arrive first
    setTimeout(() => {
      if (document.activeElement !== input) setOpen(false);
    }, 150);
  });

  return {
    update,
    close() {
      setOpen(false);
    },
    // the option the input points at, or null
    activeOption() {
      return isOpen && active >= 0 ? options[active] : null;
    },
  };
}