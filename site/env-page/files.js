// Files in and files out for the environment view: "Open a file" (and a file
// dropped anywhere on the view) takes a saved environment or a docker-compose
// file and shows the notes; a saved view or a report of CVE IDs goes to the
// list page, which is built for those and holds the view's question and undo;
// a file that is neither stays here and says what it is not. Saving the
// drawing is the Export menu's "Save view", which the header's Save button
// does too. "Start again" asks first and can be undone.
// "Start with an example" loads the example company.

import { fromFile, readCompose } from '../env/files.js';
import { emptyDrawing } from '../env/graph.js';
import { extractCves, looksLikePackageList, PACKAGE_LIST_NOTE } from '../logic.js';
import { isViewFile } from '../viewfile.js';

// The same limit the saved files carry: over it, a compose or saved file is
// refused, and a report is left to the list page, which reads big files.
const MAX_FILE_BYTES = 1024 * 1024;

function isSavedEnv(text) {
  try {
    const file = JSON.parse(text);
    // the new mark, and what was saved under the old name
    return (
      !!file &&
      (file.format === 'cveque-environment' || file.format === 'cve-prioritizer-environment')
    );
  } catch {
    return false;
  }
}

// Hand a file to the list page: switch to it and put the file in its input,
// which reads it as a report.
function forwardToList(file) {
  window.location.hash = '#list';
  const input = document.getElementById('file-input');
  if (!input || typeof DataTransfer === 'undefined') return;
  const transfer = new DataTransfer();
  transfer.items.add(file);
  input.files = transfer.files;
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

export function createFiles(ctx) {
  const $ = (id) => document.getElementById(id);

  async function handleFile(file) {
    if (!file) return;
    const name = String(file.name || '').toLowerCase();
    if (name.endsWith('.yml') || name.endsWith('.yaml')) {
      // a docker-compose file
      if (file.size > MAX_FILE_BYTES) {
        ctx.showNote('That file is too large');
        ctx.render();
        return;
      }
      const knowledge = ctx.knowledge();
      if (!knowledge) {
        ctx.showNote('Wait a moment for the knowledge to load, then try again');
        ctx.render();
        return;
      }
      try {
        const text = await file.text();
        const loaded = readCompose(text, knowledge);
        // the products the file brings take their entry off the list (task 72)
        ctx.takeOffForDrawing(loaded.drawing);
        ctx.setDrawing(() => loaded.drawing, file.name + ' opened');
        // the notes of the file stand after the change they came with (task 61)
        if (loaded.notes.length) {
          ctx.showNote(loaded.notes.join(' '));
          ctx.render();
        }
      } catch (err) {
        ctx.showNote((err && err.message) || 'That file could not be read');
        ctx.render();
      }
      return;
    }
    if (name.endsWith('.json')) {
      if (file.size > MAX_FILE_BYTES) {
        forwardToList(file);
        return;
      }
      const text = await file.text();
      if (isSavedEnv(text)) {
        try {
          // the knowledge is passed when it is loaded, so a saved drawing
          // with an unknown kind opens with a note (task 62)
          const loaded = fromFile(text, ctx.knowledge());
          // the products the file brings take their entry off the list (task 72)
          ctx.takeOffForDrawing(loaded.drawing);
          ctx.setDrawing(() => loaded.drawing, file.name + ' opened');
          // the notes of the file stand after the change they came with (task 61)
          if (loaded.notes.length) {
            ctx.showNote(loaded.notes.join(' '));
            ctx.render();
          }
        } catch (err) {
          ctx.showNote((err && err.message) || 'That file could not be read');
          ctx.render();
        }
      } else if (isViewFile(text) || extractCves(text).length) {
        // a view file is opened by the list page, which holds the question and
        // the undo; a JSON report of CVE IDs is a list, and goes there too
        forwardToList(file);
      } else {
        notAViewOrList(file, text);
      }
      return;
    }
    // anything else: over the limit it is left to the list page, which reads
    // big reports; a small file is a list only when it holds CVE IDs
    if (file.size > MAX_FILE_BYTES) {
      forwardToList(file);
      return;
    }
    const text = await file.text();
    if (extractCves(text).length) {
      forwardToList(file);
      return;
    }
    notAViewOrList(file, text);
  }

  // Neither a saved view nor a list of CVEs: the reader stays where they are,
  // and the quiet line under the headline says what the file is. A package
  // list gets its own answer (task 61).
  function notAViewOrList(file, text) {
    ctx.showNote(
      looksLikePackageList(file.name, text)
        ? PACKAGE_LIST_NOTE
        : file.name + ' is not a saved view or a list of CVEs.'
    );
    ctx.render();
  }

  function openFile() {
    const input = $('env-file-input');
    if (input) input.click();
  }

  async function loadExample() {
    try {
      const res = await fetch('env-page/example.json');
      if (!res.ok) throw new Error('The example could not be loaded');
      const text = await res.text();
      const loaded = fromFile(text);
      // the products the example brings take their entry off the list (task 72)
      ctx.takeOffForDrawing(loaded.drawing);
      ctx.setDrawing(() => loaded.drawing, 'Example company loaded');
      // the notes of the example stand after the change they came with (task 61)
      if (loaded.notes.length) {
        ctx.showNote(loaded.notes.join(' '));
        ctx.render();
      }
    } catch (err) {
      ctx.showNote((err && err.message) || 'The example could not be loaded');
      ctx.render();
    }
  }

  function startAgain() {
    const dialog = $('env-start-again');
    if (dialog && dialog.showModal) dialog.showModal();
  }

  // the file input of this view
  $('env-file-input').addEventListener('change', (event) => {
    const file = event.target.files && event.target.files[0];
    event.target.value = '';
    if (file) handleFile(file);
  });

  // the "Start again" dialog
  const dialog = $('env-start-again');
  $('env-again-yes').addEventListener('click', () => {
    if (dialog) dialog.close();
    ctx.leaveBlank();
    ctx.setDrawing(() => emptyDrawing(), '');
    // the note stands after the change it belongs to, with its Undo (task 61)
    ctx.showNote({ text: 'Started again.', undo: true });
    ctx.render();
  });
  $('env-again-no').addEventListener('click', () => {
    if (dialog) dialog.close();
  });

  // a file dropped anywhere on this view: this view decides, so the list
  // page's own drop handler must not also fire
  const view = $('env-view');
  view.addEventListener('dragover', (event) => {
    event.preventDefault();
  });
  view.addEventListener('drop', (event) => {
    event.preventDefault();
    event.stopPropagation();
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) handleFile(file);
  });

  return { openFile, loadExample, startAgain, handleFile };
}