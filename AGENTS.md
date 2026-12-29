# cveque

The front end of CVEQue: a static page that ranks CVEs. Plain ES modules,
no dependencies; it talks to its own worker and public data files only.

## Commands

    npm run dev                     dev server on http://127.0.0.1:5173 with the mock set
    npm test                        unit tests (node --test tests/), no browser
    node tests/e2e/run.mjs stacks   one browser part: only the parts whose name holds "stacks"
    node tests/e2e/run.mjs          all browser parts (needs Chrome)
    node tests/e2e/requests.mjs     the request proof: every ask of a browser run

## Where things are

    site/start.js      a small classic script: a file that did not load brings the page back once
    site/app.js        the list view's DOM code and the switch between views
    site/local.js      the local API: messages to the worker, nothing else
    site/local/        the worker and the rules of the data: files, versions, priority, scores
    site/env/          the environment's brain: knowledge, graph, files, store, no DOM
    site/env-page/     the environment view's DOM
    site/latest/       the first page
    site/compare/      the compare
    dev.mjs            dev server: static site/, /data/ from the packed set or CVEQUE_EXPORT
    mock/              the small real set (data.json.gz) and the files the tests read
    tests/             unit tests (node --test) and the e2e run (Chrome, CDP)
    docs/              the contract of the local answers (api-contract.md), the README pictures

## Rules

- No dependencies: Node built-ins for tools, browser standards for the page.
- Nothing a user types leaves the browser: no calls beyond the public data
  files under /data/, no third-party requests. Two exceptions: a press on
  "Check repos" asks GitHub and OSV, through `site/repos/ask.js` only; and
  a build with a visit counter asks for one picture when the page opens
  (`site/counter.js`), which says nothing about the visitor's list, systems
  or views. The page of this repo has no counter.
- No calls to NVD, EPSS or KEV: P1+ to P4 come from
  `site/local/`, the only place with the priority and version rules, which
  follow the data files exactly. Never invent or change a rule.
- `site/env/` reads the user's drawing, which never leaves the browser; it
  looks deadlines up in the table of the data files, holds none of its own.
- All data reaches the page as text, never as markup, and no inline scripts
  or styles: `dev.mjs` and `site/index.html` carry the same strict CSP.
- Commit or push only when the person you work for asks.
