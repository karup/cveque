// The small in-row choice that asks which version runs now. The queue's Done
// and the map card's "Fix all of it" both open it, so the two are one component
// and not a copy. It shows the question, the candidate versions as buttons, and
// a field for a version of its own; onPick(version) runs when a version is
// chosen, by a button or by the field with its Set (or Enter). The caller owns
// closing the choice and setting the version.

import { el } from './env-page/dom.js';

export function versionChoice({ question, versions, fieldLabel, onPick }) {
  const box = el('div', 'q-choose');
  if (question) box.append(el('p', 'q-choose-q', question));
  const list = (versions || []).filter((v) => typeof v === 'string' && v);
  if (list.length) {
    const opts = el('div', 'q-choose-opts');
    for (const v of list) {
      const b = el('button', 'btn q-choose-opt', v);
      b.type = 'button';
      b.addEventListener('click', () => onPick(v));
      opts.append(b);
    }
    box.append(opts);
  }
  const field = el('input');
  field.type = 'text';
  field.placeholder = fieldLabel || 'or the version you run';
  field.setAttribute('aria-label', fieldLabel || 'or the version you run');
  const ok = el('button', 'btn', 'Set');
  ok.type = 'button';
  const submit = () => {
    const v = field.value.trim();
    if (v) onPick(v);
  };
  ok.addEventListener('click', submit);
  field.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') submit();
  });
  const own = el('div', 'q-choose-own');
  own.append(field, ok);
  box.append(own);
  return box;
}
