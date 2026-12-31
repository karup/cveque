# CVEQue

Which CVEs should you fix first? CVEQue ranks them by known attacks (CISA),
likelihood (EPSS) and severity (CVSS), and tells you which ones concern the
systems you run. It is a static page: your browser works everything out from
public data files, and what you type stays there, except the repos you ask
GitHub and OSV about.

**Use it: <https://karup.github.io/cveque/>**, with new data several times a day.

- **Latest**: the newest CVEs. The first page is the levels view, how the CVEs
  get in and what they hit; beside it the ranked list, and tabs for the dot
  chart (Ranked), a SaaS, an app, the dependencies and a company. Below the
  list, "Next up" holds the P2 CVEs that CISA itself calls easy to automate
  with full control.
- **Your environment**: draw what you run, with versions, and see what applies.
- **Compare**: your CVEs on two axes of your choice.
- **Your list**: paste CVE IDs or drop a scanner's report.

**GitHub repos.** "+ Git repos" at the top of every page holds the public repos
you care about, at a tag, a commit or the latest state. "Check" asks GitHub for
their packages and OSV for the flaws; nothing is asked before you press it.
Their CVEs are ranked like all others, name the package and the version that
repairs it, and stand in **Your environment** beside your other systems. For a
single look, paste repos into **Your list**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screens/latest-dark-1440.webp">
  <img src="docs/screens/latest-light-1440.webp" alt="The first page: how the new CVEs get in and what they hit, and beside it the ranked list" width="900">
</picture>

**Your environment**, here with the example company: red lines are ways in
from the internet to an urgent CVE.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screens/environment-dark-1440.webp">
  <img src="docs/screens/environment-light-1440.webp" alt="A drawing of an example company, its systems in layers with their CVEs around them, and the list of what to fix first" width="900">
</picture>

**Your list** and **Compare**:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screens/list-dark-1440.webp">
  <img src="docs/screens/list-light-1440.webp" alt="Nine CVEs ranked on a chart of severity and likelihood" width="440">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screens/compare-dark-1440.webp">
  <img src="docs/screens/compare-light-1440.webp" alt="The CVEs of the example company as dots, severity against likelihood" width="440">
</picture>

Plain ES modules, no framework, no bundler, no npm packages. Data reaches the
page as text, never as markup.

## Privacy

Your list, your systems and your searches stay in this browser. Only
adding or checking a repo asks others: GitHub and OSV. The host of the page can
see which of 256 product files and which blocks of 1,000 CVEs a browser loads. That hints
at what someone looks at; the list, the versions and the searches never reach
it. A public host should keep no access log for `/data/p/` and `/data/c/`;
GitHub, which hosts the public site, does log visitors' addresses. Run your own
copy (see Setup) if that matters to you. The
footer says the first sentence, from one constant (`site/privacy.js`). The
drawing stays in `localStorage` (`cveque-environment`), with your two
limits (`cveque-thresholds`) and how the drawing is shown (`cveque-env-form`,
`cveque-env-arrange`). There are no cookies. The public site
counts visits with [GoatCounter](https://www.goatcounter.com/help/privacy); a
fork or your own copy counts none unless you name a counter for its build. It is
one small picture when the page opens, which says that somebody opened it and
nothing about your list, your systems or the view; the footer then says so, and
a browser that asks not to be tracked is not counted. Apart from that the page makes no
third-party request except when you add a repo or press a button that checks
repos ("+ Add" and the Check in the "+ Git repos" list, a GitHub link added as
a system, "Check repos" on the list, "Check" on a repo system), which asks GitHub and OSV about the repos you typed, with no cookies
and no referrer. The only external links are the NVD link in the row details, the CISA and EPSS links of the CVE panel, the five
links of the "How this works" page (NVD, the CISA list, EPSS, OSV and the
directive) and the credit links in the footer, which you click yourself. The
page follows none of them itself, and the request proof of the end-to-end run
holds that.

## Setup

You need Node 22 or newer; there is nothing to install, the repo has no
dependencies.

### Look at it

Clone the repo and start the dev server:

    git clone https://github.com/karup/cveque
    cd cveque
    npm run dev

Open <http://127.0.0.1:5173>. The dev server serves `site/` and the data of a
small real set at `/data/`: 1,528 CVEs, packed in `mock/data.json.gz`. Press
"Try a sample" to rank nine CVEs. URL parameters: `?theme=light|dark` pins
the colour scheme, `?sample` loads the sample and ranks it straight away.
`npm run dev` is the same as `node dev.mjs --mock`. With a full set of real
export files, point the dev server at it:

    CVEQUE_EXPORT=<folder> node dev.mjs

The dev modes:

| Flag             | Effect                                                   |
|------------------|----------------------------------------------------------|
| `--mock`         | serve the small real set from `mock/data.json.gz`        |
| `--mock=slow`    | the data with a delay, to see the loading state          |
| `--mock=error`   | the data that fails every ask (500)                      |
| `--mock=no_data` | no `index.json` yet (404), like a set still loading      |
| `--port=N`       | listen on port N (default 5173)                          |

`CVEQUE_DEV_RECORD=1` keeps a log of every ask for the request proof of the
end-to-end run. The page talks to its worker (`site/local.js`), never to a
server: there is no `/api/`, the dev server answers 404 for it.

### With today's data

Clone the library that makes the data,
[cveque-lib](https://github.com/karup/cveque-lib), in the folder beside this
one, and run there:

    python start.py

It downloads the data and serves this page. Its README has the details.

### On your own web server

It is a static site. Serve the content of `site/`, and at `/data/`, beside
`index.html`, the files the library makes:

    python -m cveque_lib export <folder>

Any static server does. It must send `index.json` with `cache-control:
no-cache` (the set can change), may cache the other data files for good (their
names carry a hash), and should send the security headers of `dev.mjs`:

    Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self' https://api.github.com https://raw.githubusercontent.com https://api.osv.dev; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; object-src 'none'
    X-Content-Type-Options: nosniff
    Referrer-Policy: no-referrer

Pack the files (gzip or brotli) if the server can: the first list loads 4.0 MB
packed (measured with gzip over `scores.bin`, `names.bin`, `names.txt`,
`weakness.bin` and `kev.json`); unpacked, those five files are 14,754,380
bytes (about 14.1 MiB) in the full set (451,456 CVEs).

### The public site

`.github/workflows/site.yml` builds <https://karup.github.io/cveque/> four times
a day (09:07, 12:37, 15:23 and 20:41 UTC, sometimes later): it downloads the public data with the library, writes the files, puts
them beside the page (`tools/build-site.mjs`) and checks the finished folder
with the page's own code. A run that fails publishes nothing; the last good
site stays, and the page says so when its data is older than 48 hours. A
change to the page goes online with the next run, or at once with "Run
workflow" on the Actions tab. GitHub switches timed runs off after 60 days
without a change in the repository; the same tab switches them on again.

The repository variable `CVEQUE_COUNTER` holds the name of the GoatCounter
site that counts the visits. Without it, as in every fork, the site is built
without a counter.

GitHub Pages sends no headers of ours: the content policy stands in
`index.html`, but another site could show this page in a frame.

## Tests

    node --test tests/    unit tests, no browser needed
    npm run e2e           end-to-end checks in a real Chrome
    npm run shots         rewrites the screenshots in work/shots/
    node tools/readme-pictures.mjs https://karup.github.io/cveque/
                          takes the pictures of this README from the site

`CHROME_PATH` points the e2e run at a Chrome install; `E2E_ALLOW_SKIP=1` lets
`npm run e2e` pass without Chrome (CI does not set it, so a missing Chrome
fails there).

The e2e checks run in parts (`tests/e2e/parts/`) side by side. Pass a word to
run only the parts whose name holds it (`node tests/e2e/run.mjs stacks`), and
`E2E_JOBS` (1 to 8, default 4) sets how many parts run at once.

## The folder layout

    site/index.html    the page skeleton; data only ever lands as text nodes
    site/start.js      a small classic script: a file that did not load brings
                       the page back once, then the line and the button
    site/styles.css    design tokens and layout, light and dark
    site/app.js        the list view's DOM code and the switch between views
    site/local.js      the local API: messages to the worker, nothing else
    site/local/        the worker and the rules of the data: reading files,
                       versions, priority, scores
    site/env/          the environment's brain: knowledge, graph, files,
                       store, no DOM in any of them
    site/env-page/     the environment view's DOM
    site/latest/       the first page
    site/compare/      the compare
    site/privacy.js    the one privacy sentence of the footer
    dev.mjs            dev server: static site/, /data/ from the packed set
                       or CVEQUE_EXPORT, strict CSP
    tools/             build-site.mjs, the folder of the public site, and
                       readme-pictures.mjs
    mock/              the small real set (data.json.gz) and the files the
                       tests read
    tests/             unit tests (node --test) and the e2e run (Chrome, CDP)
    docs/              the contract of the local answers (api-contract.md),
                       the pictures of the README (docs/screens/), and
                       docs/mocks/ with the original design the page was
                       built against

`mock/` holds the small real set the dev server serves (`data.json.gz`, packed
by `mock/make-data.py` from a real snapshot) and the files the tests and the
browser checks read: the example company (`environment.json`), a real lookup
of 13 systems (`lookup-example.json`), the knowledge and its search cases
(`entities.json`, `search_cases.json`) and one overview file
(`overview-week.json`). `mock/make-data.py` rebuilds the set from a real
snapshot and names the CVE IDs the other `*.json` carry; `mock/make-environment.mjs`
builds `environment.json` from `entities.json` and `mock/make-products.mjs`
builds `products.json` from it. Nothing serves them over HTTP: the dev server
serves only `data.json.gz` at `/data/`.

The shape of the answers lives in `docs/api-contract.md`; it describes the
local module `site/local.js`.

## Data sources

- CVSS scores and severity: the NVD.
- EPSS scores: FIRST.
- KEV listings and due dates: CISA.

This product uses data from the NVD API but is not endorsed or certified by
the NVD.

## Browsers

The end-to-end checks run in Chrome, and that is where the page is tested.
The layout's oldest requirement is CSS container queries, which means Chrome
and Edge 105+, Firefox 110+ and Safari 16+ (late 2022 and early 2023
releases). Older browsers still get the page and the table.

## Licence and credit

Copyright (C) 2026 CVEQue contributors. CVEQue is free software under the GNU
Affero General Public License, version 3 or later (`AGPL-3.0-or-later`), see
`LICENSE`. You may use, change and share it, at work too. Who passes on a
changed copy, or lets others use one over a network, must offer them its source
under the same license; the footer of the page has a link for that, so point it
at your copy. Copies that were published under BSD 3-Clause before this
change stay under it.

**No AI training.** We do not want this code used to train AI models. Using AI
tools with it is welcome: they may read, run, explain and change it. The full
notice is in `NOTICE`, and every copy and every changed version must keep it
(section 7(b) of the AGPL).

Built on CVE_Prioritizer by Mario Rojas Chinchilla
(BSD 3-Clause): <https://github.com/TURROKS/CVE_Prioritizer>. CVE is a
trademark of The MITRE Corporation. CVEQue is not affiliated with MITRE or the
CVE Program. The page font is Hanken Grotesk, licensed under the SIL Open Font
License; the license text is in `site/fonts/OFL.txt`.