# Contributing

Thanks for looking at this code. It is the front end of the CVE prioritizer:
plain ES modules, no framework, no bundler and no npm packages.

## Setup

You need Node 22 or newer. Nothing to install: the repo has no dependencies.

    git clone <this repo>
    cd cve_prioritizer_view
    npm run dev            # serves the page on http://127.0.0.1:5173 with mock data

## Tests

    node --test tests/     # unit tests, no browser needed
    npm run e2e            # end-to-end checks in a real Chrome

The e2e run needs Chrome. It finds it through `CHROME_PATH` or the usual
install places. Without Chrome it exits with an error; set `E2E_ALLOW_SKIP=1`
to skip it locally instead.

The checks live in `tests/e2e/parts/NN-name.mjs`. The runner
(`tests/e2e/run.mjs`) starts the servers once, then runs the parts in separate
node processes, at most `E2E_JOBS` (1 to 8, default 4) at once, the longest
first. To run only the parts whose name holds a word, pass the word:

    node tests/e2e/run.mjs stacks        # only the parts named *stacks*
    E2E_JOBS=2 node tests/e2e/run.mjs    # two parts at once

Servers and browsers are stopped in every case, also at Ctrl+C.

Please run both before proposing a change.

## Rules that matter

- The priority and version rules live in `site/local/` only, the local
  worker. The rest of the page shows what it answers and never calls NVD,
  EPSS or KEV itself.
- All data reaches the page as text, never as markup. No `innerHTML`, no
  inline scripts or styles; the page runs under a strict
  Content-Security-Policy.
- Keep the no-dependency style: Node built-ins for tools, browser standards
  for the page.
- The shape of the answers lives in `docs/api-contract.md`; it describes the
  local module `site/local.js`. A change to it needs `site/local/` updated in
  the same change.

## Proposing a change

Open an issue first for anything beyond a small fix, so the approach can agree
before work starts. In the pull request, say what changed, how you tested it
and paste the test output. Small, focused pull requests are quicker to check.

By sending a pull request you agree that your contribution is licensed under
the BSD 3-Clause License, see `LICENSE`.
