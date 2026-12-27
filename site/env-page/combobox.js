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
// its detail. The caller adds its own keys, listeners and aria on top.
export function optionRows(options, { active = -1, idPrefix = '', onOption = null } = {}) {
  const items = [];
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

export function createCombobox({ input, listbox, search, pick, minChars = 0, debounceMs = 150 }) {
  let options = [];
  let shownFor = null; // the text the options answer
  let active = -1;
  let isOpen = false;
  let timer = null;
  let seq = 0;

  function setOpen(open) {
    isOpen = open && options.length > 0;
    input.setAttribute('aria-expanded', String(isOpen));
    listbox.hidden = !isOpen;
    if (!isOpen) {
      input.removeAttribute('aria-activedescendant');
      active = -1;
    }
  }

  function optionId(i) {
    return listbox.id + '-opt-' + i;
  }

  function render() {
    const items = optionRows(options, { active, idPrefix: listbox.id });
    listbox.replaceChildren(...items);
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

  input.addEventListener('input', () => {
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
      if (!isOpen) {
        clearTimeout(timer);
        update();
      } else if (options.length) {
        setActive(Math.min(active + 1, options.length - 1));
      }
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (isOpen && options.length) setActive(Math.max(active - 1, 0));
    } else if (event.key === 'Home' && isOpen) {
      event.preventDefault();
      setActive(0);
    } else if (event.key === 'End' && isOpen) {
      event.preventDefault();
      setActive(options.length - 1);
    } else if (event.key === 'Enter') {
      // only when a suggestion is highlighted: otherwise the form submits
      if (isOpen && active >= 0) {
        event.preventDefault();
        if (shownFor === input.value.trim()) {
          pickAt(active);
        } else {
          // Enter right after the last key: the list still answers an older
          // text, so the text as it stands is asked first
          clearTimeout(timer);
          const text = input.value.trim();
          update().then(() => {
            if (isOpen && active >= 0 && shownFor === text && input.value.trim() === text) pickAt(active);
          });
        }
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