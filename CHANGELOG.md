# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The first page can count the last 24 hours: choose "in 24 hours" where the headline says "this week".

- A CVE that CISA lists as attacked before NVD publishes it is on the page at once, as P1+ with CISA's description. Before, it came only when NVD had it, which can take days.

### Changed

- A new logo: the name with the sign in it, CVE and then a C that holds a red Q with a 1, and "ue". The old sign read as "O123". The browser tab and the app icon show the C with the Q.
- The line under the first headline begins with the day of the data ("Updated 31 Dec."), so "since 24 Dec" is not read as the last update.
- The line is shorter, so it still fits on one line; the line below it names the order as before.
- A repo is checked as soon as it is added, in the "+ Git repos" list and as a system; before, it waited for "Check". A repo added while a check runs comes right after it. The footer, the "How this works" page and the list say so.
- The public site counts visits now (GoatCounter): one small picture when the page opens, no cookies, nothing about your list, systems or views, and none for a browser that asks not to be tracked. The footer says so. Forks and copies count nothing.

### Fixed

- A CVE without a likelihood says "not known" on the first page and beside your systems; it said "under 1% likely".
- A checked repo whose CVEs are certain no longer reads "Give its tag to see which of 27 CVEs apply". Only a repo that is a product itself, like php/php-src, is asked for its tag, and only for the CVEs that wait for it.
- After a check, the card and the row of a repo that is a product said "packages: not checked yet" when GitHub had no package list for it or did not answer. They say which of the two it is now.

## [1.0.2] - 2026-12-30

### Changed

- Enter in an "Add a system" field never adds a guess: when the first answer is not what the text names (a maker's name, a part of a longer name, a match found by a tag, a role or a typing error), the first Enter adds nothing and asks "Which one do you have?", or "Is it this one?" when one answer stands. The question stands above the rows of the list, and beside the field of the dock, and the next Enter, or a click, adds the row that is marked. A typed list adds its sure parts and names the guesses: "Which hikvision do you have? Add it by its model."

### Fixed

- A name pasted into an "Add a system" field with Enter right after it was ignored; it is added now, or asked about.
- In the side panel of the drawing a long label ("Easy to automate, full control") covered the likelihood beside it.

## [1.0.1] - 2026-12-30

Repairs of names and versions that led to the wrong product or to a false
"Nothing urgent".

### Fixed

- A model number is not a version: "FortiGate 60F" was read as FortiOS 60, newer than every repair, so the page said that nothing applies. A single number far above every version the records name now puts every CVE under "check by hand", and the page says that it does not know this version.
- A version that carries a package part ("2.4.52-1ubuntu4") is no longer read as newer than the version it packages: a CVE that reaches up to the packaged version, or names it alone, now stands as "check by hand" instead of vanishing, and a row that names the packaged version with such a hyphen ("before 13.1-49.15") still decides.
- The iPhone entry of the knowledge is named "iPhone (iOS)" with the aliases "apple ios", "ios" and "iphone os", as the library names it: "ios" now finds the iPhone, and "cisco ios" still finds Cisco IOS.
- A year behind a product name now reaches our own entry with the version: "office 2019" and "sql server 2019" offer Microsoft Office or SQL Server with the year set, and every CVE of the entry applies instead of the few of the side product of its own.
- Edition words at the end of a text ("lts", "pro", "datacenter", "bookworm" and the rest of the small list) fall away when a digit stands before them, so "ubuntu 22.04 lts", "windows 11 pro" and "debian 12 bookworm" answer like the text without them; "gitlab enterprise" and "red hat enterprise linux" are untouched.
- Small words behind a product name no longer hide it: "nginx server", "wordpress core 6.4.2", "ubuntu server 22.04 lts", "office professional plus 2019", "gitlab enterprise edition 16.5.1" and "windows 10 pro 22h2" find the product, with the version. "jenkins server" and "apache tomcat server" lead with Jenkins and Tomcat instead of a small side product. A name that holds such a word itself ("sql server", "mysql server", "web server") keeps its answer.
- "vault" leads with HashiCorp Vault, not with the general "Secrets vault".
- A name that ends in a company word is read as the maker and the product, not as the maker alone: "microsoft project" leads with Microsoft Project, and our Microsoft Office entry that holds it, instead of the maker's biggest Windows products. The cut counts only for an exact product, never for a part, so "juniper networks", "arista networks", "veeam software" and "red hat inc" keep today's answers, because no such product exists under them.
- Names copied from a command, a banner or a label find their product: "nginx/1.18.0", "redis:7.2", "php7.4", "openssh-server", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6", "VMware ESXi 7.0 U3", "macOS Ventura 13.4", "Mozilla Firefox (x64 en-US) 115.0".
- "iPhone 13" was read as iOS 13. The number is the phone, so the page asks for the version; "iPhone 17.4" and "iOS 17.4" keep theirs.

## [1.0.0] - 2026-12-29

The first release. CVEQue answers "which CVEs should I fix first?" in the
browser, at <https://karup.github.io/cveque/>:

- **Latest**: the newest CVEs, ranked by known attacks (CISA), likelihood
  (EPSS) and severity (CVSS), in several drawings and a list.
- **Your environment**: draw what you run, with versions, and see which CVEs
  apply and what to fix first.
- **GitHub repos**: check public repos, also at a tag or commit, after a press
  of a button.
- **Your list** and **Compare**: rank your own CVE IDs or a scanner's report.
- What you type stays in your browser, except the repos you ask GitHub and OSV
  about. What cannot be decided is "check by hand", never "safe".

Everything below is the full list of what was built and repaired on the way.

### Added

- A visit counter that a build can switch on (GoatCounter), off on the public site: one small picture when the page opens, no cookies, nothing about your list, systems or views, and none for a browser that asks not to be tracked. Only a build with `CVEQUE_COUNTER` has it; forks and copies count nothing.
- Versions with a patch, like OpenSSH "9.7p1", NTP "4.2.8p15" and Adobe Commerce "2.4.7-p3", are compared as the library does. Far fewer of their CVEs are left to "check by hand"; a patch below the one a CVE names still is.
- Task 104, "Your list" says that a checked repo is a product: after the answer of the ask and of "Check the rest", before the ranking, the repos that are products go to the lookup of the data (`productAsks` and `withProducts` are called at last): our own data, nobody outside, the progress stays while it runs, Stop or another text drops it, and a failed lookup ranks the answer of the repos with `product.failed` and never loses it. The row of the repo names the product and what its CVEs wait for ("PHP itself, version 8.1.10." / "PHP itself: 34 CVEs depend on the version. Give a tag, like php/php-src@php-1.2.3." / "PHP itself could not be checked."), the urgent CVEs to check by hand stand as buttons that open the CVE panel with the priorities of the lookup, the certain CVEs of a product with a version join the table, the counts, the chart, the filter and the exports as the project itself, the headline may not be calm while attacked ones wait ("3 attacked CVEs may hit php/php-src: check by hand."), the text export carries one line for the ones to check by hand, and "Add to your repos" keeps the packages while the environment finds the product itself.
- A repo that is a product brings the product's CVEs, in `site/repos/product.js` and `site/env/store.js`: the data names the repos that hold a product's own code ("repos") and what may stand before the version in its release tags ("repo_tags"); a repo system that is a product goes to the lookup with the product's names and the version its tag holds, apart from the state of the repo check, its certain CVEs stand as findings of the project itself and the rows of the repo keep the check alone; "Your list" gains `productAsks` and `withProducts` for the next task, `cvesOf` ranks the sure CVEs as own rows and `isClean` never lets a product that failed or holds a maybe through. No page yet.
- Task 102, the page now says that a repo is a product: the card holds a product line right under the tag field ("This repo is PHP itself. Which of its CVEs apply depends on the version: give a tag, like php-1.2.3.", with a "Try again" when the lookup failed), the rows of the "+ Git repos" list say the CVEs the product holds and what they wait for, the first choice of the drawing asks "Give php-src a tag" and the line under the headline reads "php-src added. Give its tag to see which of 35 CVEs apply.", the clean tick never stands on a product without a version or with a failed check, and the mock data names the repos and the tag prefixes of PHP and nginx in the loose and the packed set.
- The readers of pasted GitHub addresses and package lists, in `site/repos/`: pure functions that read the text and nothing else, with no page and no network.
- The asking of GitHub and OSV about repos and the sorting of the answers, in `site/repos/`: `ask.js` asks with the fetch it is given and gives every repo a state that never looks clean when it could not be read, and `fix.js` picks the version that repairs a flaw and the one update that helps most; no page yet, and the tests ask through a fake fetch.
- The repo start screen, in `site/repos/page.js`: the box of "Your list" reads repo lines and changes its button and its two service lines, only a press on the button asks GitHub and OSV with a progress and a Stop, the CVEs of the repos and the box are ranked together, and the last repo lines stay in `localStorage` (`cveque-repos`).
- The results screen of a repo check, in `site/repos/results.js` and `site/repos/page.js`: the headline names the worst repo that has a P1+ or a P1, a panel "Your repos" with the switch "Repos | Chart" stands in the place of the chart, one row per asked repo says its counts, its first update and its quiet lines, a pressed row shows only its CVEs in the table, the counts and the picture, every repo that was not checked says why, and "Check the rest" asks only for the repos a limit or a failure left out and joins the answer.
- The package column of a repo check: the table, the filter, the "In your repos" part of the detail, the CSV, JSON and "Copy as text" of the list name the package of each CVE with its version, its fixed version and its repos, and a saved view keeps the repo lines in its `repos` field.
- GitHub repos on "Your environment": a tile with the branch sign, a card with the first update, the packages, the tag or
  commit and "Check again", and "Add to your repos" on the results of "Your list", which asks nobody.
- The list of the top bar, in `site/repos/list.js`: the button "+ Git repos" with a branch sign before "Export" in every view opens one list
  of the repos of the drawing: add them from a field, check them with the progress and the Stop of the repo check, remove
  them with Undo, and "Show their CVEs" takes them to "Your list", where the answers of the session show the results at
  once; nothing is asked before a press on Check.
- On a phone, below 700 px or held sideways, the drawing stands in the page too: under the counters, above the lists, in the
  layers arrangement, for looking and tapping. It fits the width (few tiles per line, tiles at least 44 px,
  no floor labels lying on the tiles), the page scrolls from it and nothing drags; a tap opens the card with
  the focus on its heading; the dock, the two switches and the suggestions stay out, and the stored choices
  (`cveque-env-form`, `cveque-env-arrange`) keep ruling the wide window only. The motion rests while the
  picture is scrolled out of sight.

- The public site on GitHub Pages, built four times a day (`.github/workflows/site.yml`, `tools/build-site.mjs`).
  The packed data files go up under the plain names, 80 MB instead of 790 MB, and the finished folder must
  answer a few questions before it goes online. The page now asks for `index.json` afresh each time, so a
  copy in the browser's cache never names files of yesterday.

- "Show less" in every list that opens: it floats at the bottom of the window while the opened list is on screen,
  closes it with one press and leads back to its head. "Check by hand" and "Could be yours" open a hundred rows at
  a time; they used to open thousands at once, with no way back.

- A field clicked before the data is there now opens the common stacks as soon as it comes; it used to stay shut
  until the next click.

- Task 79, "How this works, and what it cannot tell you": a page of its own at `#how`, static text that
  stands before any data is there. It says the order and its rule with the signs of every view, what the
  page does with your systems, what it cannot tell you, the look back over the 60 flaws CISA listed after
  25 June 2026, and where the data comes from, with the date of the data from the same source as the
  header, the loading words as there. The ways in are the first link of the foot in every view and the
  last line of both "What do CVSS, EPSS and KEV mean?" boxes; the focus goes to its heading, the title
  names it, and Back leads back to where one was with the scroll place the browser keeps. The Export
  button is off there with its reason, as on the views that hold no list. The CVE panel gains its two
  links out (the CISA list for an attacked CVE, "How EPSS works" after the chance of attack) and, for
  P2, P3 and P4 the data does not list, the sentence "'No known attacks' does not mean safe." as a link to
  the page, once per panel. The drawing's class no longer leaks into the other views: at a wide window a
  resize used to put the environment under the page, hide the foot and clip the main; the class stands
  only while the environment view is in front.

- Task 78, the order inside P2: CISA's two answers, that the attack can be automated and that it
  gives full control, pick the P2 rows attacked later out better than EPSS does. Those come first
  inside P2, with the quiet label "Easy to automate, full control" beside the id, and the "Public
  exploit" label stands after it when both stand. The priority never changes. The rule is the one
  pure `leadsP2` (`site/logic.js`); the score table holds the same rule next to `rankRows`
  (`leadsRow`, `site/local/scores.js`), at the priority of the request's limits. `rankRows`,
  `sortResults` and its default chain (Your list, and the tie break of every column) and
  `compareResults` (`site/env/brain.js`, after the deadline, the triage and the attacked) put the
  leading ones first. The CVE panel says the fact in its own sentence, and the terms of the result
  screen name the label. The first page, which holds only P1+ and P1, is unchanged, and the exports
  follow the list they export with the same columns and values.
- Task 72, "I don't have PHP": a list of the products a person does not have, kept in this browser only under its
  own localStorage key. "I don't have PHP" (or "I don't have this" when the name does not fit) stands beside
  "I run this" in the CVE panel of every world row, and on a CVE of one's own system it takes the system off the
  drawing, links rejoined as its own remove rejoins them, and puts the product on the list. The rows of a hidden
  product are out of the levels picture and its tiles, the ranked list, the layout boxes, the red headline number,
  "Could be yours", the world list of the empty page and the world rows of the compare; the big number of all new
  CVEs and the cloud of points stay, the data does not say whose they are, and Your list keeps every row a person
  submitted. Where rows are left out the page says how many and offers them back: a line with "Show again" (one
  "Show" per product, "Show all") and a toast with Undo that brings back everything, the system with its links and
  version too. "I run this", the search, a stack, a layout and a file take a product off the list again. The rules
  are the one pure `site/env/not-mine.js` with unit tests; the exports hold what the list shows and the view file
  keeps its format.
- Task 76, the levels first page: the first page is now the levels view, the default tab on the week. Three floors
  (Outside, How they get in, What they hit) with a tile for every way and place that holds a CVE, the count in a red
  badge, lines from the outside to the way and from the way to the place whose width grows with their CVEs, the signs
  of the CVEs circling the tiles, and a spotlight that walks the ranks every 4.8 s with a sentence under the picture.
  A tile pressed filters the list; a drag moves a tile and "Tidy up" puts it back; "Pause" and reduced motion stop the
  frames. The rules are a pure `site/latest/levels-model.js` with unit tests. The "Way in" tab is gone: an old
  `#latest/way/...` opens Levels and `#latest/rank/...` still opens the dot chart.
- Task 73, the three things the new product data showed: the "not rated yet" counter
  (`summary.unscored`) after P4 and before "check by hand", shown only above 0, with the
  hollow ink sign, pressed it lists exactly the CVEs the data has not rated; one function
  (`idName`) writes the name of a product known only by its id, "Linux Kernel" when the
  product begins with the vendor's name and "Glibc (GNU)" when it does not, for the search
  and for every row that has only ids, while a name the data gives in words stays as it is
  and the exports keep the raw values; "linux kernel 6.12.100" is a product with its
  version in one text in the first page's field and in "Add a system", the whole text
  always first, a lone digit no version, and the version through the version field's own
  check, one it refuses left empty and named in the sentence; and every number a person
  sees counts a CVE once (headline, sentence, counters, the red number at the menu,
  "due within 3 days"), the lists keep one row per system, a CVE certain in one system
  and to check in another counts as certain only, and the hand heading says both numbers
  when the counter says fewer.
- Task 71, the common stacks: seven ready-made drawings (WordPress site, Python web app, JavaScript web app,
  Java web app, .NET on Windows, Containers, Office) in the "Common stacks" group of the first page's field and
  of the empty environment, each with the systems it holds, named by the environment data. Choosing one adds its
  systems in one step with one Undo, leaves the products already in the drawing alone and says "WordPress site
  added, 5 systems. Remove what you do not have and give the versions.". A text without CVE IDs at commas,
  semicolons or line ends joins every first hit in one step with one Undo and names the parts without one
  ("Not found: foo, bar."); no hit at all says the note of today with all the parts; while typing, the list offers
  for the last part. The hint of "Show mine" reads "Choose a stack, type a product, paste CVE IDs or drop a file."
  and opens the stacks, and it no longer squeezes the phone page: the hint was missing from the narrow rule of the
  hero.
- Task 69, the label "Public exploit": a quiet tag beside a CVE of every list
  when the data holds the public-exploit bit (512 in the flags of scores.bin,
  `exploit` in `facts`, in an overview entry), never on a P1+ row and never a
  rule: it changes no priority, no order, no count and no deadline. The CVE
  panel says the fact in its own line ("Exploit: Public, says CISA or NVD"),
  always, P1+ too, and no line when it is not known. The terms of Your list
  name it. The CSV and JSON exports are unchanged.
- A CVE opens in one panel at the side, from every list, dot and card of the page.
- "Could be yours": a system without a product or a version keeps the CVEs of the
  world that could be about it, hollow and never counted with the certain ones.
- The environment starts with the world's CVEs in order of priority, a numbered
  list stands beside the drawing, and "Start empty" gives an empty drawing.
- Compare says "to fix first", as the other screens do. "Reach" is gone from the
  drawing.
- The CVE leads every row of the first page in bold, the product stands beside it.
- An image of a compose file is the program its own name says: `gitlab-runner` is no
  longer taken for GitLab, nor `postgres-exporter` for PostgreSQL.
- Task 55, the one load shows itself: the worker adds up the files it loads at
  this moment and tells the progress at most every 100 ms, the page client
  hands those messages to the listeners of `onProgress`, and
  `site/load-bar.js` shows a 3 px line at the lower edge of the header, the
  words of the date slot and a `role="status"` line, only when the load runs
  longer than 500 ms; the line goes away 200 ms after the last file and at
  once when a load fails. The sentence of a failed load of the data is now the
  one constant "The data files could not be loaded. Try again." in
  `site/local/errors.js`, named by the worker's wire, the page client and the
  offline line of the environment, the queue and the compare.
- The library search (`site/env/search.js`): equal, then the beginning of the
  whole text, then the beginning of a word, then one typing error; the name,
  the aliases, the tags and the id; the entities before the products unless a
  product's own name equals the query; then the order and the name. Every case
  of `mock/search_cases.json` is a test.
- The real entities and products (`mock/entities.json`, 51 entities, 155
  products) with their tags, aliases, order and icon paths, used by the
  environment, the dock and the search.
- The page: paste, drop or type a list of CVE IDs, ranked on a
  severity/likelihood map and a sortable table.
- Priorities P1+ to P4 and Unscored, with the API's reason for each row.
- Threshold controls for the CVSS and EPSS limits, set in the two number fields.
- Filters by priority group and by text, CSV and JSON export.
- Light and dark themes, phone layout, screen-reader announcements.
- A dev server with mock answers (`npm run dev`), unit tests and end-to-end
  checks in a real Chrome.
- The real request and answer of the example company as test data
  (`mock/lookup-example.json`, 13 systems, 865 CVEs), used in the end-to-end
  checks and the screenshots of the environment, the queue and the compare.
- The fix queue, rebuilt: one bar per row with the shares of the priorities
  and the counts with their signs, the headline that answers the position of
  the line, the line between the rows with a handle that drags over a hidden
  range, rows that open their CVEs, and a Done that asks the version you
  installed when the library only knows the fix is above a version.
- The compare, rebuilt: the headline that answers how many stand out, the list
  of first-page rows beside the picture, the priority filter in place of the
  deadline buttons, and the axes that name their ends.
- The Export menu, in the same place in every view: "CSV of what you see" with
  the count, "Copy as text", and "Save view". The CSV carries a BOM so Excel
  shows the names; the environment, queue, compare, list and latest each
  export what they show, and a "check by hand" row is in it with its reason.
- The view file (`cveque-view`): "Save view" writes one file with the input and
  the view, not the results; "Open a file" or dropping it brings it back, asks
  first when something is there, and is judged with the data of the day. No
  request carries the file's content.
- A system of "Your environment" can carry a GitHub repo (the model in `site/env/`, not on the page yet): its CVEs
  come from a check of the repo and get their priority from the data of the day, like every other CVE.
- "Next up" on the first page: below the rows of "Fix first", the P2 CVEs that CISA itself calls easy to automate
  with full control, with their number, the two quiet lines, "Show all" and "Show less"; older data without the
  keys shows nothing new, and a pressed place or level hides the section.

### Changed

- A maker and a product typed together find the product in every "Add a system" field: "oracle virtualbox" leads with Oracle VirtualBox, "fortinet fortios" with our FortiGate, "microsoft exchange" with our Exchange and "trend micro apex one" with Apex One.
- A name with its version leads with the product: "ubuntu 24.04", "exchange server 2016" and ".net 8.0" no longer show only a side product with a few CVEs of its own. The same with a single digit: "rhel 7", "drupal 7".
- A CVE that names "7.0" and "7.0.0" no longer rules out 7.0.2: these are one version in two writings.
- The product search leads with the maker's products: a maker's name finds the products of that maker with at least 10 CVEs of their own first ("mikrotik" leads with RouterOS), and a small product that only holds the word stands behind them.
- The newest release stands first in the search of "Add a system": "windows 10" leads with 22H2 and no longer with the build of 2016, "windows 11" with 26H2, "windows server" with 2025.
- The repo check says "Harmful package, remove it" only when that exact version is known to be harmful. A package that only has the name of one is to be checked.
- The repo check says that GitHub's own list also counts test and example folders.
- The license: AGPL 3.0 or later, before it was BSD 3-Clause (copies published until then stay under it). The footer links
  to the source code. `NOTICE` says no to AI training, and every
  copy must keep that notice.
- Every "Add a system" field offers a product with exactly the typed name, and at least 10 CVEs, before a weak
  match: "opera" leads with Opera Browser and no longer with Linux, "git" with Git, "flash" with Flash Player.
- Task 86: the two limits of Your list are set in the number fields only. The two
  knobs in the chart stay as plain labels of the value: no slider, no drag, no grab
  cursor; the hover text and the click on a point stay.
- Task 75, the e2e run is no longer one function of about 5,100 lines: the checks are cut into 33 parts under `tests/e2e/parts/`, each opening its own pages and relying on nothing an earlier part left behind, and the runner starts the servers once and runs the parts in separate processes (at most `E2E_JOBS`, default 4, the longest first), stopping every server and browser at the end and at Ctrl+C. A full run went from about 6.2 minutes to about 1.7 minutes at 4 jobs, and the sorted list of the 546 check names is the same as before, duplicates counted.
- Task 64, the page shows the new answers: the advised version's own CVEs as a quiet second sentence (the urgent part in the P1 colour) in the fix list and the drawing card and as the last two CSV columns, a joined product search hit its other names as an "also …" note under the name, and the version field takes a build number a person types and keeps it as typed.
- Task 63, the browser answers like the library again: the library's version
  rules are ported into `site/local/` (letter case in `compare_versions`,
  `normalize_version` build and version words, `other_numbering`,
  `answer_version`, `foreign_numbering`, `same_walk_line`, `fixed_in_line` and
  `judge` with `_limit`), so a version in another numbering is a "maybe" and
  never a wrong "not affected"; the joined products of the environment file
  widen a system's products, cap a `see` to a "maybe" and never call a group
  name unknown; `update` and `near` carry `own` and `own_urgent` and the advice
  leaves an attacked line; the product search joins a `same` group into one hit;
  and every answer text goes through `answerVersion`. Proven against the
  recorded library answers of the real export, field by field with the order.
- Task 61, no CVE is lost, and small untruths: the CVE scan reads every dash
  form, the space, the underscore and the line break for the dash, drops the
  soft hyphen and the zero width space, and lists everything that looks like an
  id but is none as "not recognised", so the numbers add up and no CVE a user
  gives is lost; a file without IDs shows its message and clears the old
  result; a package list (a lock file, a CycloneDX or SPDX SBOM) gets the
  answer "CVEQue cannot read package lists yet."; the Compare CSV builds its
  rows from the same findings as the environment export, one pure module for
  both, and holds the rows to check by hand it draws; the number sentences follow the number; the saved file names carry the
  reader's local day; and the note belongs to the last change only.
- Task 60, a CVE to check by hand keeps its priority: the maybe findings keep
  their real priority, deadline and attacked state everywhere (headline, line,
  counters, drawing, lists, queue, compare and exports), are never counted
  among the certain ones, are never silent when attacked, and never trigger a
  false "Not affected by the CVEs we know."; the queue export carries them
  with "check by hand" in the certain column and the environment export keeps
  the columns it has carried.
- Task 53, the words say what is true now: the footer's one sentence, the two
  start-screen lines and the README no longer say anything is sent to a
  server; the "How it ranks" help adds that the host sees only which of 256
  product files and which blocks of 1,000 CVEs load; the contract file says at
  its top that it describes the local module; and a test watches the old
  sentences out of site/ and README.md.
- Task 54, the dock search finds every product: the built-in things at once,
  the products of the data when the search answers, and the last chip always
  "Add '…' without a product"; a click, Enter, Space or a drag adds a data
  product with its products; Enter, ArrowDown and Escape work in the field, a
  status line only screen readers get says how many were found, and after an
  add the field is empty again and holds the focus.
- Task 43, the page works out everything itself: the page reads its data in a
  worker from `/data/` (`createLocalApi`), the dev server serves the packed set
  and answers 404 for `/api/`, the CVSS v3/v4 switch is gone (the files hold one
  selection per CVE), the values a list does not have (vector, source, published
  date) come from the detail and `modified` is gone, and a request recording
  proves every ask is a GET of the site or of a name of the set.
- Task 48, the same look in every view: the one line that says what CVEQue
  ranks and a title for every view; the period as a choice that looks like a
  link; the plot answers a click; the key names the two dashed lines once and
  gives "not rated yet" its dashed ring; one two-tone headline style and white
  flat cards at 14 px in every view; "repairs all N" and the bar of the square
  root of the CVEs in the queue; the centred "Nothing to patch yet" panel and
  the foot at the bottom in the queue and the compare; the loading state with
  three grey rows; 44 px targets and the fixed light and dark contrast; names
  cut at 14 characters with rows of more than twelve tiles going on; and the
  one line under the switch of the drawing.
- The compare of task 47 and one word for one thing: the axes are the seven
  built-in ones only, each once in each field, with tick labels and a key of
  the signs, and no axis of pure unknowns; the headline is a true sentence
  over the rows ("14 CVEs are due within 3 days.", "865 CVEs by priority and
  date published.") and never "0 stand out" above rows; the list leads with
  the CVE in bold, then "in the system", then what attackers can do, and the
  chance as "43% likely"; on a phone the list comes first and the page scrolls
  it; and the page says one thing one way: "attacked" for P1+, whole per cent
  with "over 99%" and "under 1%", "not rated yet", "check by hand", "your
  systems", "Common systems" and "More products" with the product names as
  people write them, "Add a system" in the dock and the lists, and "was due"
  for a date that has passed.
- The page flow of task 46: the first added system opens its card with the
  focus in its Version field, the field's example fits the product, and the
  line under the headline says which CVEs await the version; the card takes
  the focus when it opens and gives it back on close, the dock is one Tab stop
  the arrow keys, Home and End walk, and the focus never lands on the body
  after adding, removing, closing or patching; the queue's Done leaves one
  patched line ("Jenkins set to 2.588. 57 CVEs are gone. Undo") whose Undo
  brings the row, the version and the headline back; the effect line says what
  an action did ("No CVE moved.", "Undone.", "added to your systems."); Save
  stands beside Open a file with the Export menu's warning, and the save and
  the copy show their confirmation for four seconds where one looks; the queue
  counts speak in words and the Export menu answers to arrow keys; and the
  offline headline, the start-again note and the phone header say what is true.
- The compare row gives its name 8 px from the logo: the icon sits in a 22 px
  column of its own, so the text never touches it. Measured in the end-to-end
  checks at every view.
- All five views start at the same outer margin: the left edge of the heading
  is 32 px at 1440 in Latest, Your environment, Fix queue, Compare and Your
  list, and 16 px on a phone. The end-to-end checks measure the five edges.
- The dock search shows everything the search returns, in its order and up to
  40: the entities first, then the products, so "waf" brings the Web filter and
  the products with that tag (Cloudflare, FortiWeb) after it. The names stand
  beside the icons with 8 px between them.
- The lookup results say what attackers can do, from the library's words for
  the first CWE number (`does`): "Attackers can …" in the compare, in the
  queue's opened row, and in the environment's CVE detail. An unknown number
  or no table gives no sentence.
- The queue leads with `near`, the best version that stays in the version line,
  when it repairs every P1+ and P1 that `update` repairs: the text is "Update
  to X / repairs N of M" with the other version quiet beside it, and Done
  offers both. The headline and the start count with the version that leads.
  Without `near`, nothing changes.
- The page never works out which CVE an update repairs. The library says it:
  every affected CVE carries `repaired_by` ({update, near}), and the queue,
  its headline, the start, the bars, the "no fix yet" line, the lead and the
  CSV count from that alone. An answer without `repaired_by` counts nothing as
  repaired and the row says "Update to X" without a number. The version
  comparison is gone from the queue.
- `update` and `near` carry `maybe`, the CVEs the data cannot say for: the row
  reads "repairs 1 of 37, 35 to check by hand".
- A system whose version the data does not recognise (`version_form: "unknown"`)
  says so, with an example and where to find it, offers a field to correct it,
  and never a tick: "This version does not look like the ones in the data."
- The add-a-system box groups its results: our own first, then "From NVD" with
  the number of CVEs, then "Add '…' without a product". It says why an entry
  was found when it is not the name ("Sign-in (IAM), okta"), and a product the
  library has no NVD name for is "not looked up" instead of being asked for.
- A system can carry the reader's own tags (up to 8): saved in the file, shown
  on its row, filterable in "What you run", never sent anywhere, and with no
  influence on the priority.

- The first page says what its period counts: the line under the headline
  names the first day of the period, and a row whose CVE is older than the
  period but that CISA listed inside it says so quietly ("seen in attacks
  since 16 Dec").
- The list beside a layout holds the picture, counted in its heading
  ("In this picture 259"), with the whole list at a button beside it; the
  foot sentence that counted what the picture does not show is gone.
- "I run something like this" uses the starting drawing the layout brings
  (its systems and uses, the internet fixed first); a layout without one has
  no button, and an environment that already holds a drawing is asked first:
  add to it, replace it (undo works), or cancel.
- The first page writes the year with a day that is not in the data's year
  ("since 22 Dec 2025"), and a row shows what attackers can do and, when CISA
  listed an old CVE inside the period, when it was attacked, in one line.
- The header at 390 carries one icon, and the links keep their own row and
  scroll sideways, the current one scrolled into view.
- The queue headline counts the attacked CVEs and says "G of Total" unless
  every one is repaired; the systems whose attacked CVEs have no fix join the
  second line as links that open the row.
- The dock lists the entities before the products, each by name, and every
  entry shows the icon path of its entity or of its role, never an empty
  square.
- The chance is told by one function everywhere, so a CVE never says 100% in
  one view and 99% in another; over 99.5% reads "over 99%".

The ten corrections of 22 December, after the run on the real data:

- The queue's count text is one function (`repairsText`): the number is always
  the repairs, and "all M" only when the repairs equal the total. GitLab's
  "repairs 343 of 350" no longer says "all 350", and PHP's 29 of 30 no longer
  says "all 30". A unit test has the case where they differ.
- The green tick is one meaning, one function (`isClean`), for the map tiles,
  the system lists and the screen reader: the products looked up, the version
  understood, 0 affected and 0 to check by hand. Its text is "No known CVE". A
  system with any CVE, without a version or without products gets no tick, only
  its rings and numbers; MySQL with 220 CVEs is no longer ticked.
- Without `repaired_by` the queue leads with the named `update` (not `near`),
  the start is every system with a P1+, and the headline says "Patch these N
  systems first." with no promise and no sentence about missing fixes. With
  `repaired_by`, `near` leads only when it repairs at least one P1+ or P1 and
  covers every attacked one that `update` repairs.
- One "Done" button per row. When a row has two answers or a "later than",
  Done opens a small choice in the row ("Which version runs now?") with the
  versions as buttons and a field. The rows are a fixed grid, 74 px high, and
  the other version is a quiet grey line ("or 9.2.26: all 13").
- The environment header drops "Save file" (Export carries the view now); "Open
  a file" and "Start again" stay, and the old environment files still open.
- Replacing what you have with a view file asks in the page (Add, Replace,
  Cancel), not in a browser dialog, and the undo brings back both the drawing
  and the CVE list.
- The environment CSV carries the columns of the specification: system,
  version, CVE, priority here and general, reason, fix within days, deadline
  reason, CVSS, EPSS, KEV added, reachable, fixed in, update to, certain,
  estimated and data date. The "check by hand" rows are in it with certain =
  the reason; they are never left out.
- The footer is one constant: "Your files are read in this browser. CVE IDs,
  product names and versions are sent to the server of this page to look them
  up; nothing is stored." It changes when the lookup moves into the browser.
- The compare row says "attackers use it" only for P1+ and leaves the line out
  for the rest; the logo is 32 px and the name and the priority chip sit on one
  line, as on the first page, so more rows fit.
- The dock shows no empty square: an entry without a path uses the first letter
  of its name in a circle. Checked against the real entities.json.

The nine corrections of 22 December, after the checkpoint commit:

- The map card's "Fix all of it" no longer sets the whole update object as the
  version. The card names the update ("Update to 9.2.26") and the repairs
  ("repairs 12 of 14, 1 to check by hand"), and its Fix button opens the same
  in-row version choice the queue's Done uses (`site/version-choice.js`), so a
  picked version is text. `graph.setVersion` refuses a non-text, non-null
  version with a TypeError, and the store leaves the drawing as it was. The
  end-to-end check adds a generated system, runs, clicks Fix, and sees the
  stored version is text and the count of CVEs goes down.
- "Update to X or later" was wrong in three places: the fixes headline, the CSV
  "Update to" column, and the queue. One shared text function (`updateText` in
  `site/version-text.js`) now writes it everywhere, and `later_than` reads "Update
  to later than X". Every use of `update.version`, `near.version` and
  `fixed_in` was walked: the queue's alt line and choice buttons (version numbers
  only), the map card and the fixes head (now shared), the store's map building
  and the findings table's "Fixed in" column (plain version, correct).
- The tiles no longer say "nothing urgent" when the state is unknown. Each state
  has its true text ("choose the product", "product not known", "could not be
  checked", "being looked up") and a visible "?" dashed-circle sign; the internet
  is left out because the store skips it. A unit test walks every state.
- On a phone (390 px) the queue and compare headers sit 14 px further left and
  the logo at the edge: the header padding is shared, so the brand has the same x
  in all five views (the end-to-end check measures it at 390 and 1440). The nav
  scrolls only the row's scrollLeft, not the page. The Export button drops to the
  second line and the counters one per line where they did not fit. The first
  page's selected lens ("Dependencies") is scrolled whole into view.
- The environment header at 1440 keeps 14 px between the subtitle and the chips,
  with and without the undo note, and the drawing does not jump when the note
  comes or goes (the map reserves two lines).
- The dock names every chip under its icon (small, one line, ellipsis, the full
  name as the title), and the ~12 common kinds come first (firewall, web filter,
  load balancer, nginx, Windows, Linux, Docker, PostgreSQL, MySQL, Jenkins,
  GitLab, WordPress), then the rest by group. The dock may grow, but the drawing
  still fits 1440x900.
- Every priority with at least one CVE gets a visible piece of at least 4 px in
  the queue bars (`min-width: 4px`), so GitLab's single P1+ no longer shows no
  red.
- "CVEs" always means distinct CVEs. The row counts say "rows" (the CSV of 897
  rows is 897 rows, not 897 CVEs), and the list and latest say "CVEs" because
  their rows are distinct. The effect sentence counts distinct CVEs, so a CVE on
  two systems is one.
- The compare's "attackers use it" is capitalised ("Attackers use it") next to
  "Attackers can …"; the "Attacks likely →" label keeps 14 px from the card edge;
  and the list keeps its own scroll bar with no "Show more" beside it (one
  control, not two).

### Removed

- The Fix queue is not in this version.

### Fixed

- One file that does not load no longer leaves an empty page. The public host now and then refuses a file and is fine a second later. When a script or stylesheet of the page fails, the page loads again by itself, once; if that does not help, it says "Part of the page did not load." with the button "Load again". A data file and the worker are asked once more before the page shows an error.
- A system the page cannot look up is never silent: a product the CVE records say too little about (the knowledge gives it no NVD name, like a cloud service) speaks its own sentence, "1 system cannot be checked: the CVE records say too little about it.", where "Nothing to fix yet." stood, in the headline, the line below and the empty list, and beside real findings, never twice in the line. The card of such a system says "Cannot be checked: the CVE records say too little about this product. Its maker's own notices are the place to look." where the CVEs of a looked-up system stand, the line wraps on a phone, and the row of "What you run" and its NVD product fact carry the same words from one constant. Neither the card nor the row asks which product it is. The "What it cannot tell you" list adds that the public data names only a part of the flaws of a Linux distribution, and the fewest for its newest releases.
- The exact versions of a CVE are counted per product name for the exception that clears a version a CVE lists only as a beginning: a CVE that lists 7 on one product and 7.6 on another (the long-support edition of a Linux, say) no longer lets the 7.6 of the second clear the 7.9 of the first, and 7.9 stays "check by hand". The names one joined group calls the very same product share one set, and the update advice counts the sets per product as the lookup does, so it never names a version as free of a CVE the lookup still calls "check by hand".
- "Cisco Secure Firewall" leads with that product, not with its management center: a product whose own name is typed always stands first.
- The bar under the drawing keeps the version: "nginx 1.25.3" adds nginx with its version, by Enter, by a press and by a drag. A version the data refuses is named.
- "CVE-2021-44228/CVE-2020-1472" was read as a GitHub repo, and both CVEs were missing. CVE IDs with a slash between them are CVE IDs.
- The row of a repo that is a product no longer calls the CVEs of its packages its own: "Flask itself: 4 to check by hand. Give a tag, like 1.2.3. 81 CVEs in its packages."
- The tile of a repo and its row in "What you run" say the same as the list of the repos: a repo whose packages were checked says "No CVE found in what could be checked", and only a repo where no package had an exact version, or whose check failed, keeps "Could not be checked".
- A broken CVE number shows the whole word the person typed (up to 40 characters, then "..."), a box of plain lines is named ("Not recognised: phoenixframework. Type CVE IDs or repos as owner/name.", the first three and "and N more"), and the sentence under the headline stays out when no package of any repo was checked.
- A repo with package lists the page cannot read is no longer shown as checked in full: the row and the card name them ("Not read: mix.lock (Elixir)."); one that holds only such lists says "Not read: Package.resolved (Swift), so nothing could be checked."
- A saved view is ranked as soon as it is opened. Before, the CVEs only went into the box, and an older result stayed on the screen under them. A view with repos clears the old result and still asks nobody; Undo brings the old result back too.
- Systems that could not be checked are named: "2 systems are not checked: name their products." stands where "Nothing to fix yet." and "0 CVEs in your systems." stood.
- "2 CVEs move from P1 to P2" is said only when both make that move; when the moves differ it reads "2 CVEs move down a priority".
- A system pressed in the bar at the bottom of the drawing stands on the internet, as every other add; it counted as not reachable and lost one level of priority.
- Task 72, the second review of "I don't have PHP": the line counts the hidden CVEs and the attacked among them, not
  the products ("2 CVEs hidden: PHP. 2 of them attacked.", with the short form for the environment and the compare
  and the none-in-list form); the toast with Undo goes after twelve seconds and stays while the pointer or the focus
  is in it, so it never covers a phone for ever; the "Worldwide this week" of a blank drawing leaves the hidden
  products out with the same short line; the Undo of a hide on one's own system brings the system back with its
  links, its place and its version even after a change in between, leaving the later change alone (`restoreSystem`
  in `site/env/graph.js`); and the world list of the empty page follows the hidden list, its rows and its count
  filling again when the list changes.
- Task 74, the six small repairs of "Your environment": a pressed counter narrows
  the open card's list to that counter's CVEs of the system, the heading naming the
  counter ("Its CVEs, P2  1,922") and a system without any saying it in words
  ("None of its CVEs is P2."); the hollow sign of "not rated yet" takes the colour
  of the text, so a pressed counter never hides it; a counter whose label does not
  fit its phone column takes the whole row, so no label is cut at 320, 360 and
  390 px; "Not rated yet" stands on every screen that showed "Unscored" (the rows,
  the chips, the panel, the announcements, the screen reader line), the exports and
  the inner value staying `Unscored` and the search text "unscored" still finding
  the rows; "log4j 2" offers the hits of the text without the lone digit with no
  version set, the sentence asking for the version as for any system without one;
  and a row not rated yet wears the sign of its counter, never the dashed circle of
  "check by hand".
- Task 70, the notice about old data stays: it is a state, not a message. The first page's `onSuccess` no longer takes it away; a message (an error, "Ranking ...") may stand in front of it and when that message goes the notice stands again while `state.meta.stale` is true, and a new `boot()` with fresh data takes it away. `role="alert"` is read once per load and never again when the notice returns. The environment and the compare hide the banner by CSS, so their date line says the data is old in words ("Data from 22 Dec 2026, older than 48 hours."), no new box. The headline moves down once when the notice comes and never up again. The test servers get a build-date value (`dev.mjs --built-at=` / `CVEQUE_BUILT_AT`, which replaces only `built_at` in the served index), so no browser check depends on the day it runs. The pure words are in the new `site/stale.js`, and task 69's mock data is repaired: CVE-2022-0001 is out of both overviews (first_total 37 and 538), `exploit: true` stands on a year P1+ and P1 entry and a week P1+ entry, the flag 512 is added to the year's P1 row in the scores, and `data.json.gz` is repacked and rehashed.
- Task 62, the findings of the independent security review: a view's limits hold for that view only and Undo brings them back, "Copy as text" guards every cell, the page carries its own content policy and no referrer, a compose file with a long line of spaces or hash marks is read in one walk, saved drawings take only safe ids and kinds looked up without built-in members, a packed data file is unpacked piece by piece within the cap, the foot credits the data, no machine path stands in the repo, and the workflow actions are pinned by commit hash.
- The page repairs of task 45: "Start again" keeps its Undo and the first page
  comes back; the compare redraws on a new axis; the header holds one line from
  601 to 1440 with the logo whole, the date in the foot below 1100 and a fade
  where the links go on; the phone hides the whole drawing bar; saved systems
  stay on screen with no connection, in the environment, the queue and the
  compare, with the line and "Try again"; a file that is neither a saved view
  nor a list stays in the environment and says so; and a scan of `site/`
  watches for names called but never declared, imported or global.
- The legend under the layouts carries its signs again: the entries are flex
  boxes, so the diamond and the circle get their place and their colour.
- The phone header carries the icon below 480 px in every colour scheme, and
  the icon has a size of its own.
- The foot buttons of a layout keep their padding on both sides: they no
  longer shrink in the flex row.
- A package name that stands for more than one package carries its group in
  front, is cut in the middle when too long, and the whole name sits on the
  hover and on the focus.
- The fix queue (`#queue`): one row per system to patch, the most urgent
  first, with the update that repairs it, the deadline as text, the priority
  signs, the Done with its undo, the simulation line, and the Copy as text
  and CSV that stay in the browser.
- The Compare (`#compare`): one point per finding on two chosen axes, the
  priority signs on every point, the unknown values in a strip of their own,
  the deadline filter, the keyboard walk, and the detail on the click or the
  Enter. The plugin metrics of the axes come from GET /sources.
- The header order: Latest, Your environment, Fix queue, Compare, Your list,
  reachable at 390 without sideways page scroll.
- The dependencies view says "no package named" in quiet text for a flaw whose
  data names no package, instead of leaving the package column empty.
- No long dash is left in the page texts of `site/`; a test watches for it.

- The list beside the drawing shows the CVEs to check by hand: title "Check
  by hand", one line that says the version decides, rows whose quiet part
  names the system and "check by hand", and a button that asks for the
  version of the system ("Give PHP its version"). The card of one system puts
  its rows by priority first, then the certain before the ones to check.
- A github.com address that names an account (php, php/, www., http, ?query,
  #hash, orgs) says "php is an account, not one repo. Add one of its repos:
  php/name." instead of "This is no GitHub repo". A checked repo whose
  packages all lack an exact version says "Nothing could be checked: no
  package has an exact version" in the row and the card, not "No CVE found".
- Task 103, the twelve review repairs: "Why here" follows the priority, the "Next up" line names a public exploit when one row has it, the first page's lede starts "Worldwide:" in every layout and period and a year the page chose itself says why, the hand rows say "if it hits you: N days" and no deadline, the attacked CVEs to check by hand stand as "?" with the count in the menu and as a line under the first page's headline, the head of the CVE list counts CVEs, a submit without a chosen suggestion says what was made of the text, the line under the headline says "Still counting." while a system waits, the repo box and the results name the plain reason of a bad line and of a repo without a package list, and no "Not checked" stands where nothing was checked.