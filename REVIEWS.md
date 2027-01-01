# Reviews

Every feature gets a product, a security and a code review before release. Findings and results are kept here.
The reviews below were AI-assisted: independent first and final passes, then a maintainer check of each finding and fix.

## A likelihood that is not known yet, 2027-01-01

Checked by the lead, no separate reviewer. It goes with a change of the library: a CVE that CISA lists before NVD publishes it is in the data now.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | Medium | Such a CVE has no EPSS score yet, and the first page said "under 1% likely" | Fixed: "not known" in the lists, "Chance of attacks not known yet" in the panel |
| Security | None | No new input and no new request; CISA's description is shown as text, like NVD's | Checked |
| Code | Checked | The picture leaves such a CVE out, the list and the counts hold it | Tried with real data at 1440 and 390 px |

## The last 24 hours, a new logo and the day of the data, 2026-12-31

Checked by the lead, no separate reviewer. Asked for by the owner after using the page.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | Medium | "since 24 Dec" was read as the day of the last update | Fixed: the line begins with "Updated 31 Dec." |
| Product | Medium | With that day in front the line broke in two and pushed the last row off a 1440 x 900 screen | Fixed: shorter, one line again |
| Product | Medium | After a repo check the line asked for a tag "to see which of 27 CVEs apply", though all 27 do | Fixed, with a check; the count for php/php-src leaves out what is certain |
| Product | Low | The menu has too little room for the name between 701 and 960 px and below 346 px | There the sign stands alone |
| Security | None | The logo is a file of the page and the period a fixed word; nothing more is asked or sent | Checked |
| Code | Low | Four rules showed and four hid the pictures of the logo, and their order decided | Fixed: every rule only hides |
| Product | High | A repo added with "+ Add" waited for "Check", so its owner saw no CVEs and thought there were none | Fixed: adding checks at once, in the list and as a system; tried with two real repos, 27 CVEs without a second press |
| Product | Medium | php/php-src said "packages: not checked yet" after a check that found no package list | Fixed: "no package list found", with checks |
| Security | Low | Adding now asks GitHub and OSV, so every text that said "only when you press Check" was wrong | Fixed: list, footer, "How this works" and README. Typing, opening a file and adding from results still ask nobody, and the request proof holds that |
| Code | Medium | A repo added while a check ran would have been left out | Fixed: it comes right after; Stop drops the waiting ones too; with a test |
| Code | Low | A set of data without the new file would leave a choice that fails | The site build stops when one of the four periods is missing |

## 1.0.2: ask instead of guessing, 2026-12-30

Tried with the real data in every field: 11 unclear names ask, 21 typed names and all 173 products of ours still go in with one Enter.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "Hikvision" or "SCOM" and Enter added a product nobody chose, and its CVEs stood as the person's own | Fixed: the first Enter asks, the second adds the marked row |
| Product | High | On the first page the open list covered the question, and only a screen reader had it; in the dock nobody could see it | Fixed: above the rows, and beside the field; the checks now ask what is on top at that place |
| Product | Medium | Enter right after a paste did nothing | Fixed, with a check |
| Code | Medium | A quick Enter in the dock could still add an answer found by a tag, before the data had answered | Fixed: a guess waits for the whole answer |
| Security | None | The question holds fixed words and the typed text, set as text | Checked |

## 1.0.1: a model number is not a version, 2026-12-30

The page's twin of the same repair in the library. 1,049 unit tests with the real data, 1,382 browser checks; 834 random versions of 417 systems give the same answer as the library.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "FortiGate 60F" was read as FortiOS 60, and the page said "Nothing urgent" | Fixed: all to check by hand, "This version does not look like the ones in the data." |
| Code | Checked | The rows are read for the rule only when the text could be a model number, so other lookups cost the same | Nothing to do |
| Security | None | A pattern of fixed length, nothing more is asked or sent | Checked |

## 1.0.1: names copied from a command or a label, 2026-12-30

1,037 unit tests with the real data, 1,373 browser checks. The first answers for 871 names of our own list compared before and after: three changed, none lost its product.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "php7.4", "openssh-server", "VMware ESXi 7.0 U3" and "macOS Ventura 13.4" found nothing | Fixed: the marks of a tool fall away when the whole text finds nothing better |
| Product | High | "iPhone 13" was judged as iOS 13, with 73 attacked CVEs to fix first | Fixed: the number is the phone, the page asks for the version. The first version also took the 17.4 of "iphone 17.4" away, corrected in the review |
| Product | Medium | "nginx/1.18.0", the way a server names itself, was offered as a GitHub repo | Fixed where addresses are read: a name with a version in second place is no repo |
| Code | Low | The rule which answers stay stood in two places | Fixed: one function |
| Product | Low | "QNAP TS-453" became version 453 of another model | Fixed: only a number with a dot is taken off a name |
| Security | Low | A pasted text of 100,000 signs kept the page busy for 3.5 seconds | Fixed: names over 200 signs are not taken apart |

## 1.0.1: names that found nothing or a side product, 2026-12-30

Every product name of two public lists typed into the search. 1,029 unit tests with the real data, 1,364 browser checks; every product of ours at one to four versions gives the same CVEs as the library.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "nginx server", "ubuntu server 22.04 lts", "office professional plus 2019" and "windows 10 pro 22h2" found nothing | Fixed: small words behind a name fall away, the version stays |
| Product | High | "jenkins server", "gitlab server" and "apache tomcat server" took a small side product with a few CVEs | Fixed: the product itself comes first. Found in the review of the first version, whose tests held the side product as right |
| Product | Medium | "vault" took the general "Secrets vault", which has no CVEs | Fixed: HashiCorp Vault comes first |
| Code | Medium | The steps of the search stood in the page and again in two tests, so a test could pass while the page did something else | Fixed: one function, used by the page and the tests |
| Code | Low | A first try moved all our strong entries up: "cloud" and "directory" got worse | Narrowed before the commit, compared for 750 names |
| Security | None | Closed lists of words, nothing more is asked or sent to anybody | Checked |

## 1.0.1: the version of a package, and iOS, 2026-12-30

The page's twin of the same repair in the library. 1,016 unit tests with the real data, 1,359 browser checks, 213,008 random answers equal the library.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "2.4.52-1ubuntu4" was read as newer than 2.4.52, so three CVEs of level P1 vanished without a word | Fixed: they stand as "check by hand", because the package may carry the repair |
| Product | High | "ios 17.4" took Cisco IOS | Fixed: "ios" finds the iPhone, "cisco ios" still finds Cisco IOS |
| Code | High | The first rule would have misread dates (2024-10-05) and makers' own hyphens (13.1-51.15) | Corrected before the commit, in the library and here |
| Security | None | Only the comparison of two texts, nothing more is asked or sent | Checked |

## 1.0.1: a year, an edition or "LTS" behind a name, 2026-12-30

Found by a review of names and versions after 1.0.0. Tried with 58 texts on the real data and 24 more typed on the page.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "office 2019" took a product of its own with 294 CVEs to check; 505 CVEs that apply for certain were not shown. "sql server 2019" the same with 19 | Fixed: Microsoft Office or SQL Server with the year as version |
| Product | High | "ubuntu 22.04 lts" took a side product with 7 CVEs; "ubuntu 22.04" has 48, six attacked | Fixed: edition words behind a version fall away |
| Product | Medium | "windows 11 pro", "windows server 2022 datacenter" and "debian 12 bookworm" found nothing | Fixed the same way |
| Code | Medium | A test held the wrong answer for "sql server 2019" as the right one | Corrected |
| Security | None | A closed list of words, no new question to anybody | Checked |

## One file that does not load (29 December 2026)

Found on the public site: one script answered 503, and the visitor got an empty page without a word. Three reviews by the
maintainer; walked with the real data through eight failures (an imported script, the stylesheet quick and late, data files,
the worker, `start.js` itself), on a desktop and a phone width.

| Review | Severity | Finding | Result |
|---|---|---|---|
| Product | Medium | Without the stylesheet the message stood far below the logos of the header, then just above the screen | Fixed: first of all, and in view |
| Product | Low | The button did not look like the page's buttons | Fixed |
| Code | Medium | The tests let only `app.js` itself fail; on the site it was a script `app.js` imports | Fixed: tested with an imported script |
| Code | Medium | A stylesheet that fails after the page has started could make the page load itself again and again | Fixed: the one reload is forgotten only after the load event, and only when nothing failed |
| Security | None | The content policy is unchanged, nothing more is sent, one time is kept in the storage of the tab and only until the page has started | No change |

## 1.0.0: a system that cannot be checked says so, 2026-12-28

Found by the maintainer while trying Linux names with real data.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Amazon Linux, Alpine, Cloudflare and ten others have too few CVE records to be looked up, and the page said "Nothing to fix yet." with an empty card. An earlier review saw it and it was put off, because the list view does say so | Fixed: the headline, the line below it and the card say that it cannot be checked, and where to look |
| Product | High | "Cisco Secure Firewall" became its management center, found by typing the names of all 160 products of ours | Fixed: a product whose own name is typed stands first. All 160 lead with themselves, and each shows CVEs or says that it cannot be checked |
| Product | Low | "Linux distributions" on the limits page did not say that the public data names only a part of their flaws | Added |
| Security | None | Fixed texts, no new data and no new question to anybody | Checked |
| Code | Low | Two comments said the opposite of what they meant; one text stood in three wordings | Corrected; one constant |

## 1.0.0: exact versions belong to one product name, 2026-12-28

The page's twin of the same repair in the library.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Red Hat Enterprise Linux 7.9 was cleared of 781 CVEs, because the records also name a minor release of a long-support edition. That edition is another product name and says nothing about 7.9 | Fixed: every product name keeps its own exact versions, and joined names share them. RHEL 7.9 shows 1,820 CVEs to check by hand |
| Security | None | No new data, nothing new asked or stored | Checked |
| Code | None | 403 lookups over every product entry are equal to the library's, update advice included; the five that differed before were all Red Hat. Large lookups take the same time | Checked, 993 tests with real data |

## 1.0.0: a name with a single digit, 2026-12-28

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "rhel 7", "drupal 7" and "esxi 9" showed only side products with 1 to 3 CVEs, not the product. Found by the maintainer while trying Red Hat's records | Fixed: the product comes first, without a version, and the page asks for it. "windows 7" and "nexus 7" keep their own products |
| Security | None | No new data and no new question to anybody | Checked |
| Code | None | One rule for a version and for a single digit | Checked, 989 tests with real data |

## 1.0.0: the bar under the drawing keeps the version, 2026-12-28

Found by a second short independent review.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "nginx 1.25.3" in the bar under the drawing added nginx without its version, by Enter, by a press and by a drag, and nothing said so | Fixed: the version goes through the same check as in the other fields. Eight names tried with real data |
| Security | None | The version is written as text, and nothing new is stored or asked | Checked |
| Code | None | One check and one place for the words of a refused version; the new checks fail without the repair | Checked |

## 1.0.0: CVE IDs with a slash, and the packages of a product's repo, 2026-12-28

From the same review.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "CVE-2021-44228/CVE-2021-45046" was read as a repo, and both CVEs were lost | Fixed: a line that begins with a CVE ID is no repo. A full github.com address still is |
| Product | Medium | "Flask itself: 81 CVEs" counted the CVEs of Flask's packages too | Fixed: the CVEs of the product and those of its packages are named apart |
| Security | None | Nothing new is asked or stored | Checked |
| Code | None | Both rules stand in one place each, with tests | Checked |

## 1.0.0: maker and product typed together, and a name with its version, 2026-12-28

Found by the last short independent review; the second row by the check of its repair.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "oracle virtualbox" or "trend micro apex one" found nothing, so nothing was checked | Fixed, with the same rule as the library: a maker in front of the name is understood. 136 such names tried: 6 still find nothing and say so |
| Product | High | "ubuntu 24.04", "exchange server 2016" and ".net 8.0" showed only a side product with 1 to 9 CVEs, not the product itself. This was so before | Fixed: the product with the version comes first, the side product after it. Of 700 real names that end in a number 11 change their first answer |
| Product | None | 895 names of one word before and after: 8 begin with another product, each time of the same maker | Checked by hand |
| Security | None | No new data and no new question to anybody; names are written as text | Checked |
| Code | Low | The rule exists twice, in the library and here | The library writes its answers into the data, and a test here compares them |

## 1.0.0: four sentences that were not true, 2026-12-28

From the same independent review.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The tile of a repo said "could not be checked" although 44 of its 58 packages were checked | Fixed: tile, row and list read the same rule |
| Product | Medium | "CVE-2021-44OO28" (letters) was named as "CVE-2021-44" | Fixed: the whole word, up to 40 characters |
| Product | Medium | A box that holds only "phoenixframework" got "No CVE IDs found in the text." | Fixed: up to five such lines are named, with what to type |
| Product | Medium | "No CVE was found in the part that could be checked" stood where nothing was checked | Fixed: left out |
| Product | Low | A long pasted paragraph was repeated in full, a line of signs alone was named | Fixed before the commit |
| Security | None | Typed text stays text on the page; long words and lines are cut | Checked |
| Code | None | 2.8 million random texts, whole and in two pieces: no CVE ID is read differently than before | Checked |

## 1.0.0: a maker's products, the newest Windows, and 7.0.0 is 7.0, 2026-12-28

An independent review typed 20 products with versions and compared the answers with the makers' own pages.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | ESXi 7.0.2 did not show CVE-2024-22252 to 22255: their records name 7.0 and 7.0.0, and the page took the second as "named more precisely" | Fixed, with the same rule as the library: the same version in another writing says nothing more. 7.0.2 shows them as "check by hand" |
| Product | High | "mikrotik" and Enter took a plugin with 1 CVE. 181 makers with a product of 10 CVEs or more began with a small product of somebody else | Fixed: the maker's three biggest products come first. Now none of 2,996 makers begins so |
| Product | High | "windows 10" and Enter took the build of 2016 | Fixed: the newest release comes first |
| Product | None | 240 common names tried on the page before and after: none begins with a worse product | Checked by hand |
| Security | None | No new data and no new question to anybody; names are written as text | Checked |
| Code | Low | The order exists twice, in the library and here | The library writes its first ten hits for eleven makers into the data, and a test here compares them |

## 1.0.0: the repo check says only what it knows, 2026-12-28

An independent review checked twelve repos, `facebook/react` among them, and read the lock files itself.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "Harmful package: eslint-v7. Remove it." It is the real eslint under another name; a harmful package once had that name | Fixed: "Remove it" needs a record that names this version or ends after it. Else: check where it comes from. Tried with React: fsevents is still called harmful, the four others are to be checked |
| Product | High | The attacked CVEs of React come from a test folder, and nothing said so | The page says that GitHub's lists also count test and example folders. The list names no folder, so no package is hidden |
| Product | Medium | The first version still counted the harmless names in the short row | Fixed before the commit |
| Security | Low | A saved file could carry a wrong mark | Only `false` and `github` are taken; a file without a mark reads as before |
| Code | None | One rule for all places, with the range code that was there | Checked |

## 1.0.0: a visit counter for the public site, 2026-12-28

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The README and the footer promised that nobody else is asked | Both now name the counter; the footer says so only on a site that has one |
| Product | Medium | A counter in the code would count the visits of every fork | The address is no part of the repo: the build of the public site adds it from a repository variable, which a fork does not have |
| Product | Low | It counts that the page was opened, not the views or where people come from | On purpose |
| Security | High | A counter's script could read the lists and systems a person types | No script of others: one picture is asked, and the content policy opens for that one address and for pictures only. A second address of the same host was tried in the browser and blocked |
| Security | Low | GoatCounter sees the visitor's address while it answers | It says that it does not store it; a browser with Global Privacy Control or Do Not Track asks nothing |
| Code | Low | Our own checks of the live site would count as visits | Browsers driven by a script are left out |

## 1.0.0: the product with the typed name comes first, 2026-12-27

An independent review typed "opera" and was offered Linux. 240 common product names were tried on the page before and after.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "opera", "systemd", "flash", "git", "go" and "vault" offered something else first, and Enter took it | Fixed: a product with exactly this name and at least 10 CVEs stands before a weak match |
| Product | High | The first version put another vendor's "Kernel" before the Linux kernel, and plain products before our Java and Cisco IOS | Fixed before the commit: our own product keeps its place when its name holds the typed words, or when it stands for the same product |
| Product | None | Of the 240 names 21 now start with another product, all of them the better one | Checked by hand |
| Security | None | No new data and no new question to anybody; names are written as text | Checked |
| Code | Low | One order for every field, two small pure decisions | Unit tests, the real names, and a real Enter in the browser |

## 1.0.0: a repo check names what it cannot read, 2026-12-27

An independent review checked `phoenixframework/phoenix`: 10 CVEs from npm, and not a word about its Elixir packages.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A repo looked checked in full while one of its package lists was never read | Fixed: "Not read: mix.lock (Elixir)." in the row and on the card, for 13 languages |
| Product | High | The first version stayed silent when GitHub's hourly limit or a file list cut short stopped the look at the names | Fixed before the commit: the repo then says that other package lists may exist |
| Product | Low | Example and test folders do not count | On purpose, they are not what the repo runs |
| Security | Low | One more question to GitHub for each repo | The same host, only after the press, and after the packages of all repos are read, so the hourly limit never costs a repo its packages |
| Code | None | Ten real repos tried: phoenix, Signal-iOS and flutter/samples name their lists; express, juice-shop, jellyfin, spring-petclinic and Alamofire stay complete | Checked |

## 1.0.0: saved views and systems nobody could check, 2026-12-27

Found by the last review before 1.0. Tried on the page with real data: a view with five attacked CVEs over a list of two harmless ones, and docker-compose files with services of one's own, at 1440 and 390 px.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A saved view opened over an older result left that result standing: "No known attacks on any of the 2 CVEs" above a list with five attacked ones | Fixed: the view is ranked at once, one with repos clears the old result |
| Product | High | A file whose services have no known product read "Nothing to fix yet. 0 CVEs in your systems", though nothing was checked | Fixed: the page says how many systems are not checked and what to do |
| Security | None | The name of the opened file stands on the page | Checked: set as text; no new request, a view with repos still asks nobody |
| Code | Low | A view without a list, opened while a ranking ran, ended that ranking and left "Ranking ..." on an empty screen | Fixed in the review, with a browser check that fails without it |

## 1.0.0: versions with a patch, 2026-12-27

Tried on the page with real data: OpenSSH 9.7p1 and 10.6P2, NTP 4.2.8p15, sudo 1.9.5p1.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | OpenSSH, sudo and NTP carry a patch in their version; most of their CVEs were left to "check by hand" | Fixed: OpenSSH 9.7p1 now has 8 to check by hand, 10.6p2 has 9, NTP 4.2.8p15 has 23, the same as in the library |
| Product | Low | Older: "2 CVEs move from P1 to P2" beside one P1; only the most common move was named | Fixed: the levels are named only when every CVE makes the same move |
| Security | None | A patch below the one a CVE names must never read as safe | Checked: it stays "check by hand"; 176,381 fresh random answers equal the library's |
| Security | None | A very long version must not stop the page | Checked: at most 9 digits are read as a patch, no expression can backtrack |
| Code | Low | The kernel lookup may not get slower | Measured by the developer: 421 ms before, 425 ms after |
| Code | Low | Three recorded comparisons in the test fixtures were older than the rule (like "2.0b1" and "2.6") | Renewed from the library |

## 1.0.0: "Your list" says that a repo is a product, 2026-12-27

Tried with real data and the real answers of GitHub and OSV: `php/php-src` without a tag, `php-8.1.10`, nginx 1.24.0 and Juice Shop together, at 1440 and 390 px.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A repo with 30 known CVEs, 2 of them attacked, read "Not checked" and "0 checked, 1 not", without counts and without the filter | Fixed: one rule says when a repo is known; what happened to its packages is one quiet line |
| Product | High | "First: update nginx to 1.30.7, it clears 23" was worked out on the page from the fixed versions, while the library names 1.30.9 with 30 of 36 | Fixed: only the library's update, in the words of the environment page |
| Product | Medium | The CVEs to check by hand did not say which are attacked; the table said "Look for a newer release" where the repair is known | Fixed |
| Security | None | Our own data only, no new request; the names are set as text; Stop and a new text drop a late answer | Checked |
| Code | Low | The Linux kernel has 12,000 CVEs | Measured: 0.2 s for the whole way |

## 1.0.0: repairs from two independent reviews, 2026-12-27

Two reviewers read the code and used the live page with different questions. Eleven sentences or counts misled and are repaired. Trying
the repairs with real data and quick typing showed two older mistakes that no review and no check had found.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Enter right after the last key took the suggestion of the words before: "PHP" typed over "wordpres" added WordPress | Fixed on the first page and in the add field: the text as it stands is asked first; browser checks type fast |
| Product | High | "GitLab" or "git" typed on the first page did nothing: a code repository was taken for the line of a GitHub repo | Fixed, with a browser check |
| Product | Medium | "Why here" called every CVE severe and likely; "fix within 3 days" stood on CVEs to check by hand; attacked ones to check were silent on the other pages | Fixed |
| Product | Low | The menu name for screen readers lost "Your environment" beside the new "?5" | Fixed |
| Security | None | The typed text is shown as text; no new request | Checked |
| Code | Low | The Enter key of the browser checks never submitted a form, so no check pressed Enter in the first field | Fixed in the helper |

## 1.0.0: the environment page says that a repo is a product, 2026-12-27

Tried with real data: `php/php-src` without a tag names 5 attacked CVEs to check by hand and asks for a tag, `php-8.1.10` gives
63 CVEs, 9 of them to fix first; ten repos equal the same product, a fork says nothing about PHP.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The tile and the list of systems said "not checked yet" for a repo whose own CVEs were known, also with 9 to fix first | Fixed: the CVEs are said, "not checked yet" is only for the packages |
| Product | Medium | On the card a CVE to check by hand read "the project itself, no fixed version known" | Fixed: "check by hand" |
| Product | Low | The list on a phone wrote "Php-src" | Fixed: a name keeps its own spelling |
| Security | None | All texts are set as text; adding a repo and giving a tag ask nobody outside, checked in the browser | Checked |
| Code | Low | Opening the card of any repo moved the focus into its tag field | Fixed: only the button that asks for a tag does |

## 1.0.0: every added system stands on the internet, 2026-12-26

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A system pressed in the bar at the bottom had no line and counted as not reachable: 19 P1 of WordPress read P2, while "Show mine" gave P1 | Fixed: it stands on the internet until the person takes the line away; a browser check compares both ways |
| Security | None | No input, no request | Checked |
| Code | Low | The browser check of "PHP added from the bar" used the field, so it could not see this | Fixed: it presses the bar |

## 1.0.0: a repo that is a product, the model, 2026-12-26

A tester added `php/php-src` and read "No CVE found". Tried with real data: ten repos (PHP with and without a tag, nginx, OpenSSL,
OpenSSH, PostgreSQL, the Linux kernel, ImageMagick, Redis, Jenkins) give exactly the CVEs and priorities of the same product at the
same version, a fork gives none, and nobody outside is asked. The last 100 tags of 56 repos were read: no pre-release became a version.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | Medium | The Go module tags of Prometheus (`v0.306.0`) read as a version of Prometheus | Accepted: it shows too much, never too little |
| Security | None | Repo names are compared, never built into an address; no new request | Checked |
| Code | Low | A product without a name to look up stood as checked | Fixed: it stands as failed |

## 1.0.0: what waits for a version is said first, 2026-12-26

Found by a tester on the live page, not by our reviews: PHP without a version read "Nothing urgent", with one P4, while five
attacked CVEs waited for a check by hand. Tried again with real data: the list now leads with these five.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The list beside the drawing left the attacked CVEs of a system without a version out | Fixed: "Check by hand" with these CVEs and a button that asks for the version |
| Product | High | The card put a harmless certain CVE above the attacked ones to check by hand | Fixed: the priority comes first |
| Product | Medium | A repo whose packages have no exact version read "No CVE found in what could be checked" | Fixed: "Nothing could be checked: no package has an exact version" |
| Product | Medium | "This is no GitHub repo" for the address of an account | Fixed: it says that it is an account and asks for one of its repos |
| Product | Low | "depends on your version" also stood when the version was there and could not be compared | Fixed in review |
| Security | None | The account name reaches the page as text and passes the owner rule; no new request | Checked |
| Code | None | The choice of the rows is one pure module, `site/env-page/rows.js` | Checked |

## 1.0.0: "Next up" on the first page, 2026-12-26

Maintainer review from the three seats, tried with real data in light at 1440 px and dark at 390 px: in week, month and year the
40 rows, their order, the total and the line below are the ones of the data (206, 870 and 7,516 CVEs).

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "I don't have this" on a product that stands only in "Next up" said "0 CVEs" and "None of its CVEs is in this list" | Fixed: the toast and the line count both lists; four expected numbers of part 37 changed with it |
| Product | Medium | "40 of 206 shown" stood below five rows, and "Show all 40" promised all of 206 | Fixed: the button says "Show 40", the line comes with the 40 rows |
| Product | Medium | One CVE was listed as "Unifi" for "Unified Messaging" | Fixed in the library: names are read from whole words only |
| Product | Low | The number in the heading stayed when products were hidden, while the one of "Fix first" follows | Fixed where the data holds the whole list; else it stays the number of the period |
| Product | Low | "1 more are severe" | Fixed |
| Security | None | No new request; names of products reach the page as text, held by a browser check with HTML in a name | Checked |
| Code | Medium | Opening "Fix first" made the rows of "Next up" forget the pointer | Fixed: each list keeps its own rows; held by a browser check |

## 1.0.0: the button "+ Git repos" on every page, 2026-12-26

Maintainer review from the three seats of `site/repos/list.js`, tried with real data: four real repos added, checked, shown,
removed and brought back through the button, beside nginx 1.24.0. All 822 findings have the priority the library gives, "Show
their CVEs" lists the same 732 CVEs with the same priorities, and adding asked nobody. The top bar was measured at eleven widths
from 320 px to 1280 px.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A repo with a harmful package said only "No CVE found in what could be checked" in the list | Fixed: the harmful package comes first, in red |
| Product | High | "Undo" after a removal took back whatever was changed last, for example a repo added since | Fixed: only the removed repo comes back; held by a browser check |
| Product | Medium | A CVE of two packages counted twice in the row, not in the tile and the card | Fixed: one count everywhere |
| Product | Medium | While OSV was asked the button said "Checking 500 of 1,900": packages that read as repos | Fixed: "Checking…" |
| Product | Medium | Between 701 px and 840 px the new button cut "Your list" off the menu | Fixed |
| Product | Low | An empty field said "This is no GitHub repo:"; of several lines the good ones stayed in the field too | Fixed |
| Product | Low | A long reason squeezed the name of the repo into one letter per line on a small phone | Fixed: it stands below the name |
| Code | Medium | The rows are drawn again after each lookup, and the keyboard fell out of the list | Fixed; held by a browser check |
| Code | Medium | Undo of a replaced list also set the drawing back to what it was then | Fixed: only the list comes back |
| Security | None | The field goes through the one strict reader of addresses, rows are text nodes, nothing is asked before "Check"; the request proof covers the button | Held by checks |

## 1.0.0: repos on the page "Your environment", 2026-12-26

Maintainer review from the three seats, tried with real data at 1440 px and 390 px, light and dark: nginx 1.24.0 and four real
repos (Juice Shop, WebGoat, Flask 2.2.0, Rails 6.0.0). All 822 findings have the priority the library gives, none is out of
order, "Your list" names the same CVEs with the same priorities, removing one repo takes only its CVEs and Undo brings them back.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | An added repo stood beside the internet, not on it, so its CVEs got a lower priority than on "Your list" | Fixed: it stands on the internet like every added system; a test compares every priority |
| Product | High | While our own data had not answered yet, or gave no answer, the card said "No known CVEs." | Fixed; "Try again" stands on the card too |
| Code | High | A tag that cannot exist ("my tag") was saved, and the next visit could not read the saved drawing at all | Fixed at the drawing itself: it takes only an address its own reader gives back; the page says what is wrong |
| Product | Medium | Warnings without a CVE number did not stop "No known CVEs." on the card | Fixed |
| Product | Medium | The card said "0 packages" for every repo | Fixed |
| Product | Medium | In the lists the package was squeezed into a column of one word and written with a capital letter | Fixed: its own line, its own spelling |
| Product | Low | The list offered to rename a repo, which changed nothing; two repos called "flask" had the same name in the export | Fixed |
| Code | Medium | A change during a check could stay undrawn until the check ended | Fixed: only the progress is held back, four times a second at most |
| Code | Medium | "Add to your repos" loaded the saved drawing again each time, which loses changes when the storage is full | Fixed |
| Security | None | Names, tags and packages are text nodes; the link goes to github.com with encoded parts; opening, adding and changing a tag ask nobody | Held by browser checks and the request proof |

## 1.0.0: repos as systems of "Your environment", the model, 2026-12-26

Maintainer review from the three seats of `site/env/` and `site/env-page/clean.js`. Nothing of it is on the page yet; the page
is the next part, with its own review and a check with real repos.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The first update of a repo was chosen without the priorities, so the drawing could name another one than "Your list" | Fixed: chosen by priority in both; a test compares them |
| Product | High | Undo of another change took a checked repo back to "not checked yet", with its CVEs | Fixed: the answer of a check is kept in the undo steps too |
| Product | High | GitHub's hourly limit during a new check replaced a good result by nothing | Fixed: the older result stays and the reason is told |
| Product | Medium | "Not affected by the CVEs we know." could stand beside a repo that was never checked | Fixed |
| Code | Medium | When the data gave no answer the repo said "being looked up" for ever | Fixed: "could not be checked", and retry asks again |
| Security | Medium | A file from someone else with half a check (a status without a time, CVEs without a status) could make a repo look clean | Fixed: such a repo stays "not checked yet", with a note |
| Security | Low | Harmful packages, or CVEs beyond the limit, that stand only in a file did not withhold the green tick | Fixed |

## 1.0.0: the package of each CVE in the table and the exports, 2026-12-26

Maintainer review from the three seats, tried with four real repos (Juice Shop, WebGoat, Flask 2.2.0, Rails 6.0.0) and five typed
CVEs: 737 CVEs, a letter in the filter takes 3 ms at most.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The detail said "in 5 repos" and nothing on the page named them | Fixed: the detail names every repo |
| Product | Medium | A repo and its fork, both "flask", could not be told apart in table and exports | Fixed: "pallets/flask" beside a fork, "flask 2.2.0" beside another state |
| Product | Medium | A repo called "CVE-2021-44228" counted as a typed CVE | Fixed: repo lines are not read for CVE IDs |
| Product | Low | Without a known fix the row did not say which repo | Fixed |
| Security | None | Package names starting with `=` or `@` go through the guard of the CSV cell; the repo lines of an opened view are read by the same strict reader and nothing is asked | Held by tests |
| Code | None | Packages and search text are worked out once per answer | Checked with real data |

## 1.0.0: the results of a repo check, 2026-12-26

Maintainer review from the three seats of `site/repos/results.js` and the panel "Your repos", tried with real data and six real
repos at 1440 px and 390 px.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | curl at a tag has no package list, but 65 flaws of its own: the row said "Not checked" while the counts held all 65 | Fixed: such a repo is checked, the row says that these are flaws of the project itself |
| Product | High | The same row said that no fixed version is known; the data only does not name one | Fixed: "look for a newer release" |
| Product | Medium | A repo with packages without a version and no CVE said nothing about CVEs | Fixed: "No CVE found in what could be checked." |
| Product | Medium | Without any CVE the reasons stood twice, in a line and in the rows | Fixed: only in the rows |
| Code | High | "Check the rest" ran without progress, its Stop was on the hidden start screen, and the test pressed the hidden button | Fixed: both stand in the panel, the keyboard is on Stop; the test looks for what a person sees |
| Code | High | "Edit list" while the rest was asked: the late answer came into the edited list | Fixed: the ask ends; held by a browser check |
| Code | Low | A raw NUL character in a source file, so tools took it for a binary file | Fixed |
| Security | None | Names and versions are text, never markup; links go only to osv.dev with a checked id; pressing a row, the switch and the limits ask nobody | Held by browser checks |

## 1.0.0: the start screen of the repo check, 2026-12-26

Maintainer review from the three seats of `site/repos/page.js` and its place in "Your list", tried with real data and six real
repos at 1440 px and 390 px. The results with repos are the next part.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A repo with a warning that has no CVE number was called clean | Fixed: only a repo read in full, with a version for every package and no warning at all, is clean; a test for every state |
| Code | High | A list opened or a file dropped while a check was running: the CVEs of the old repos came into the new list later | Fixed: another text ends the check, held by a browser check |
| Security | High | The proof of what leaves the browser did not prove it: it looked before the asks were done, only at the three hosts, and the saved view in it never opened | Fixed: every ask of the page is compared, address and body, with a list of four; a real file with a saved view is opened |
| Product | Medium | A mistyped address or CVE ID beside the repos vanished without a word | Fixed: the page names the line |
| Product | Medium | A list with repos that came from another page stayed hidden behind the old results | Fixed: the start screen opens |
| Product | Medium | GitHub's hourly limit was given as a day | Fixed: the time of day |
| Code | Low | After the press the keyboard had no place; the old button text stayed after a file | Fixed: it goes to Stop and back; the text follows the box |

## 1.0.0: asking GitHub and OSV about repos, 2026-12-26

Maintainer review from the three seats of `site/repos/ask.js` and `site/repos/fix.js`, tried with ten public repos, some at old
tags. Nothing on the page uses it yet.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | With a tag or commit every flaw counted as one of the project itself, and OSV refused the whole question for all repos | Fixed: the commit is a question of its own; ten repos come back complete |
| Product | High | An update could be said to clear a flaw when the versions cannot be ordered | Fixed: it then "may still apply", held by a test |
| Code | High | An answer of another length, endless pages or a run that breaks halfway left packages unasked without a word | Fixed: a package counts as checked only when its last page and its advisories were read; the repo says how many were not |
| Code | Medium | One question OSV does not like spoiled 499 others | Fixed: the batch is split until only that one is left |
| Code | Medium | GitHub's hourly limit was only seen at the first question | Fixed: one place sees it, and the rest of the run stops asking |
| Security | Low | Names and ids from outside go into addresses | Every part is encoded, advisory ids must match a pattern, three fixed hosts, no cookies, no referrer |

## 1.0.0: reading GitHub addresses and package lists, 2026-12-26

Maintainer review from the three seats of `site/repos/`, checked with the files of 18 public repos against the lists GitHub
itself makes of them. Nothing on the page uses these readers yet.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Ten kinds of wrong names or versions with real files (scoped npm names, pnpm peers, gem platforms, Maven parents and others): such a package would be asked under a wrong name and look clean | Fixed, a test for each |
| Product | High | A second look found more: a quote left in 588 pnpm and yarn names, aliases, older pnpm files, a one-line list in `pyproject.toml`, a version read from a comment, a Maven version after the exclusions | Fixed, a test for each; no odd name is left in the 18 repos |
| Product | Medium | A wrong or cut file looked like a repo without packages | Fixed: it is "unreadable", held by a test |
| Security | Medium | A file made to be slow took seconds | Fixed: every reader takes one pass, odd files of 240 KB take about a millisecond |
| Code | Medium | A general TOML and YAML reader for six fields | Fixed: readers line by line, one table from file name to reader |

## 1.0.0: the drawing on a phone, 2026-12-26

Maintainer review from the three seats, tried with real data and a finger at 360 and 390 px, and at 844 x 390 for a
phone on its side.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A phone on its side got the wide drawing: it fills the screen and takes the finger, so the page could not be scrolled away from it | Fixed: a low touch screen counts as a phone; held by a browser check that drags a finger from a tile |
| Product | Medium | The findings around the first tile of a line were cut at the left edge | Fixed: a tile keeps room for its name and its findings at both sides, held by a unit test at five widths |
| Product | Low | "Pause motion" squeezed the counters, and four lines of them pushed the drawing down | Fixed: the counters keep the whole width, three in a line, and the pause stands under them |
| Code | Medium | On a wide window a layer of one system no longer kept clear of the floor label | Fixed before the commit, held by a unit test |
| Code | Medium | The motion went on drawing while the picture was scrolled out of sight, at the cost of the battery | Fixed: it rests until the picture is back, held by a browser check that counts the frames |
| Code | Medium | A second resize (a phone's address bar hiding is one) cut the label of a counter that had taken the whole row | Fixed: each counter is measured in its own column, held by a browser check |
| Security | None | No new data, no new request, nothing stored on a phone | Checked |

## 1.0.0: "Show less" for opened lists, 2026-12-26

Maintainer review from the three seats, tried on a phone width with real data (810 rows open).

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A list of 3,245 CVEs opened at once and could not be closed (found by the owner on a phone) | Fixed: a hundred rows at a time, and "Show less" floats while the list is on screen |
| Product | Low | An icon alone does not say what it does | Words with an arrow, 44 px high |
| Code | Medium | The page gets thousands of pixels shorter when a list closes, and the reader would land somewhere else | Fixed: the head of the list comes into view and the cursor stands on the button that opens it again; held by browser checks at 390 and 1440 px |
| Security | None | No new data, no new request, text only as text nodes | Checked |

## 1.0.0: the public site, built once a day, 2026-12-26

`.github/workflows/site.yml` and `tools/build-site.mjs`. Product pass by the maintainer; security and code by an
independent reviewer that read the change and the library, then a maintainer check of each finding and fix.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | Medium | After the daily change a browser could keep the old `index.json` for ten minutes, name files that are gone, and show an error | Fixed: the page asks for the index afresh each time, held by a unit test |
| Product | Low | The host sees visitors' addresses, and the README asked hosts for no log | Fixed: the README says that GitHub logs them, and names the own copy as the way out |
| Security | Medium | A source that is down on a run without earlier data went online silently: CVEs would look harmless | Fixed: such a set is refused; a source that keeps its last good data is named in the log |
| Security | Medium | A source cut short lowers priorities, and the library's guard needs an earlier day to compare with | Fixed: least counts for CVEs, EPSS and CISA's list, and an age limit for EPSS |
| Security | Low | The build tool of Python came without a checksum | Fixed: the locked one is used |
| Security | Low | The run uses the newest library, not a fixed version | Accepted: same owner; it holds no right to publish, the finished folder is checked first |
| Security | Low | GitHub Pages sends no ban on framing | Accepted and named in the README: the page has no login and nothing to click that gives something away |
| Code | Low | A refused set repeats each day when the smaller data is right | Accepted: the page says its data is old, the workflow says which caches to delete |
| Code | Low | The good path of the check runs on real data only | Accepted: it runs in every build, before anything is published |

The first automatic run on GitHub also showed three browser checks that read the counts after a fixed time and were
too early on a slow machine. Seen again here with late answers, with seven more; all of them now wait for the counts.
One more check failed under load and was right: a field clicked before the data was there never opened the common
stacks. Fixed in the page: its search waits for the data.

## 1.0.0: "How this works, and what it cannot tell you", task 79, 2026-12-25

Task 79, the how page: `#how` opens one column of plain text, static and readable before any data is there: the
order and its rule with the signs of every view, what the page does with your systems, what it cannot tell you,
the look back over the 60 flaws CISA listed after 25 June 2026, and where the data comes from. The ways in are
the first link of the foot in every view and the last line of both terms boxes; the focus goes to the heading,
the title names the page, and Back keeps the scroll place. The Export button is off there with its reason. The
CVE panel gains the CISA list link for an attacked CVE, the "How EPSS works" link after the chance of attack,
and the sentence "'No known attacks' does not mean safe." as a link to the page for P2, P3 and P4 the data does
not list. Developer self-review from the three seats; the maintainer's final pass is still to come.

### Product

| Severity | Finding | Result |
|---|---|---|
| None | The page must say how the order comes about and where it is blind, in the lead's words | Checked: every sentence of the task stands word for word; the e2e holds the h1, the six priorities with their signs, the six limits, the table of the look back and the five sources, and the whole text on a server with no data |
| Low | The ways in must stand in every view and Back must lead back to where one was | Checked: the foot link stands first in all four views, opens the page and Back returns with the scroll place the browser keeps (158 -> 158 in the e2e) |
| Low | The Export button must be off with the reason where there is no list | Fixed: the button is disabled and the reason stands as its title and aria-description. Named in the report: no such "off" behaviour existed in the code before this task |
| Low | The date of the data must stand in the page from the one source as the header, the loading words as there | Fixed: the span mirrors the header's slot, without its "Data from" prefix and its full stop, so the sentence reads "The data on this page is from 22 Dec 2026, older than 48 hours."; while the files come the slot holds the loading words and the span shows them |
| Low | Print must work: black on white, all text | Checked: the e2e emulates print in the dark theme and holds black ink, a white page and every word of the section, nothing hidden |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The new links could carry the reader's window or referrer out | Checked: every outside link of the panel and of the page carries `target="_blank" rel="noopener noreferrer"` and the page's no-referrer policy stays over them; the e2e holds href, rel and target of all five page links and of the panel's two |
| None | The page could add a network ask or follow a link itself | Checked: the section is static text and the page loads nothing new; the request proof passes and the tour's asks are all GETs of site files and names of the set; the README names every external link and says the page follows none of them |
| None | The reason sentence and the links could reach the page as markup | Checked: all text is set with `textContent` through `el()`; no innerHTML, no inline handler, no style attribute; the CSP is unchanged |

### Code

| Severity | Finding | Result |
|---|---|---|
| High | The drawing's class (`map-open`) leaked into every view: at a wide window any resize put the environment under the how page, hid the foot and made `#main` overflow:hidden | Fixed at its owner (`site/env-page/map.js`): the class stands only while the environment view is in front, and the view change re-runs `applyForm`, so leaving the environment takes it off; the e2e holds a resize keeps the how page alone, with its foot |
| Low | The page's plain `dl` rule laid the definition list out in columns of its own | Fixed: `.how-order` names its display (block); the pictures and the e2e hold one row per priority, with its sign |
| Low | The results table's row-header nowrap hit the table's group column and pushed the page sideways at 320, so Chrome zoomed the phone page out | Fixed: `.how-table tbody th` wraps again; the e2e holds no sideways scroll at 320, 390 and 1440, light and dark, measured against the layout viewport |
| Low | The chance row of the panel gained a link, and the old exact-text checks of part 01 held the text alone | Fixed: those two checks now hold the text plus the "How EPSS works" link the task adds |
| Low | `name.test.js` held the old name out of every site text, and the task's credit sentence names the project | Fixed: the credit sentence "CVE_Prioritizer by Mario Rojas Chinchilla" is allowed beside the credit line in the foot |

### Final review (maintainer)

| Severity | Finding | Result |
|---|---|---|
| Low | With no data loaded the page said "The data on this page is from ." | Fixed: the sentence is left out until a day is known; the e2e holds it |
| Low | Web addresses stood in brackets behind the links, and the links wore the browser's blue | Fixed: the links alone, in the page's colours; the addresses are added on paper only |
| Low | The heading wore a focus frame although it is no control; the page linked to itself in its own footer; its title was written unlike the other views | Fixed |

Tried with the real data at 1280 and 390 px: the link in the footer opens the page at its top, Back returns to the
same place in the list, an attacked and a P2 CVE show their links and the sentence.

### Checks

- npm test: 579 tests, 561 pass, 0 fail, 18 skipped (the export- and oracle-gated ones). Node 24, Windows.
- npm test with real data (`CVEQUE_EXPORT=…\work\export8`, `CVEQUE_ORACLE=…\work\oracle8`): 579 tests,
  579 pass, 0 fail.
- npm run e2e: run.mjs 707 checks, all passed ("e2e: all checks passed", 144.0 s); requests.mjs all passed
  ("requests: all checks passed"). Node 24, Windows, Chrome.
- The new part (39, 57 checks) holds: the address and its focus and title, the section standing alone with no
  menu entry current, the definition list with its six signs, the table, the Export button off with its reason,
  the date from the one source, a resize keeping the page alone with its foot, the foot link of all four views
  with Back and its scroll place, the text without data, no sideways scroll at 320, 390 and 1440 light and dark,
  print black on white, the five links with their addresses and noopener, the terms boxes' last line, and the
  panel's two links and sentence for an attacked and a P2 CVE.
- The pictures in the work folder's `shots79` (how-light-1440, how-dark-1440, how-light-390,
  how-dark-390) were taken one after the other and looked at: one column, the signs and the table whole, the
  foot link first, no sideways scroll.
- Not tested in Firefox or Safari.

## 1.0.0: the order inside P2, task 78, 2026-12-25

Task 78, the order inside P2: CISA's two answers, "the attack can be automated" and "total control", pick the P2
rows that are attacked later out better than EPSS does. Those come first inside P2, with the quiet label "Easy to
automate, full control" beside the id. The priority never changes. The rule lives in the one pure `leadsP2`
(`site/logic.js`); the score table holds the same rule next to `rankRows` (`leadsRow`, `site/local/scores.js`), at
the priority of the request's limits. `rankRows`, `sortResults`/`defaultChain` (Your list, and the tie break of
every column) and `compareResults` (`site/env/brain.js`, after the deadline, the triage and the attacked) put the
leading ones first. The label stands where the "Public exploit" label stands (Your list, the environment lists and
the card, Compare, the CVE panel), "Public exploit" second, and the CVE panel says the order in its own sentence.
The terms of the result screen name the label one entry after "Public exploit". The first page, which holds only
P1+ and P1, is unchanged, and the exports follow the list they export with the same columns and values. Developer
self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| None | No priority changes: the core of the task | Checked: `leadsP2` is order only; the unit tests hold the priority across every combination of the two answers and the two estimates; the e2e holds the leading row still P2 and the terms say "It does not change the priority." |
| None | A leading P2 must come above a P2 with a higher EPSS | Checked: `defaultChain` and `compareResults` put the lead before EPSS; the e2e ranks CVE-2023-22501 (epss 0.155) above CVE-2026-123634 (epss 0.183); the real-data `rankRows` over 10,000 rows keeps the lead before EPSS |
| Low | The deadline of the person's own systems must stay the stronger word inside P2 | Checked: `compareResults` weighs the deadline, the triage and the attacked above the lead; the unit holds a lead losing to a shorter deadline |
| Low | The label must stand everywhere the "Public exploit" label stands, and both may stand with "Public exploit" second | Checked: `leadsTag` stands first and `exploitTag` second in Your list, the environment lists and card and Compare; the unit and the e2e hold the order and the two standing together |
| Low | At 390 px no tag may push the id out and nothing may scroll sideways | Checked: the label reuses the `tag-exploit` class, so the wrapping of task 69 carries over; the e2e measures the id whole, the label inside the window and no sideways scroll, light and dark |
| Low | The Details name of a screen reader should carry the label, as the "Public exploit" name did (task 69) | Decided: the Your list Details button reads "Details for CVE-…, easy to automate, full control" when the row leads, in the order the tags stand. Named in the report as a small addition beyond the task's letter |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The new label, the sentence and the terms entry could reach the page as markup | Checked: every one is text set with `textContent` through `el()` (the repo rule); the pure `leadsP2` names and writes nothing; no `innerHTML`, no inline handlers, and the CSP is unchanged |
| None | The order could have added a network ask or leaked a list | Checked: `leadsP2` is pure and reads the facts the page already holds, and the worker already returns the facts with the score answer (`facts: true`), so no new request. `requests.mjs` still passes: every ask is a GET of a site file or a name of the set, no CVE list in any address or log |
| None | The lead could have persisted or logged anything | Checked: the `leads` boolean is worked out in memory (judged finding, compare point) or asked of the row's facts (Your list); nothing is written to storage and nothing is logged |

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | The rule could have lived in several places and drifted | Fixed: the one pure `leadsP2` (`site/logic.js`) and the one library mirror `leadsRow` (`site/local/scores.js`, next to `rankRows`, at the priority of the request's limits); every view and sort asks one of the two, and the unit tests hold both against every combination |
| Low | The lead had to follow the priority that stands, when the limits turn a P1 into a P2 and back | Fixed: `judgeOne` carries `leads: leadsP2({ priority, facts })` at the standing (lowered) priority, so the environment and the Compare follow the limits; the unit holds a P1 that becomes a P2 lead and back |
| Low | The two row shapes (a judged finding and a Your list row) carry the answer differently | Fixed: `hasLeadsTag` reads the worked-out `row.leads` when present (judged finding, compare point) and otherwise asks `leadsP2(row)` of the facts the Your list row carries; a row that carries neither shows nothing |
| Low | The world rows of the Lists form and of the Compare could have shown the label | Checked: world rows are P1+ and P1, so `leadsP2` is false for them and the label never stands; `comparePoints` and the world row carry `leads: false` so the one read serves both. Harmless, named here |

### Final review (maintainer)

| Severity | Finding | Result |
|---|---|---|
| High | The page and the library disagreed on the update advice of four systems with the new data (Cisco Finesse, Arista EOS). Not this task: the library read version texts from a set, so its answer changed from run to run | Fixed at its owner, the library, and mirrored in `site/local/repairs.js`: both read the texts in plain text order. A unit test gives the rows in both orders |
| Low | The sentence "it comes first inside P2" in the panel followed the priority of the data, not the one the reader's own systems give, so it could contradict the label | Fixed: it follows the priority the panel shows |
| Low | In Your list the labels touched the CVE id and each other | Fixed: a gap (`styles.css`) |

### Checks

- npm test: 578 tests, 560 pass, 0 fail, 18 skipped (the export- and oracle-gated ones). Node 24, Windows.
- npm test with real data (`CVEQUE_EXPORT=…\work\export8`, `CVEQUE_ORACLE=…\work\oracle8`), after the final review: 579
  tests, 579 pass, 0 fail.
- npm run e2e: run.mjs 650 checks, all passed ("e2e: all checks passed", 139.0 s); requests.mjs 23 checks, all
  passed ("requests: all checks passed"). Node 24, Windows, Chrome.
- The new part (38, 15 checks) holds: Your list with the leading P2 above the P2 with the higher EPSS, the label
  and the Details name, the CVE panel sentence, the terms entry one after "Public exploit", the environment card
  and list (light), and the 390 px phone light and dark with the id whole, the label inside the window, no
  sideways scroll and the ink colour.
- Not tested in Firefox or Safari.

## 1.0.0: "I don't have PHP", task 72, 2026-12-25

A list of the products a person does not have, kept in this browser only under its own localStorage key
(`cveque-not-mine`, `site/env/not-mine.js`). "I don't have PHP" stands beside "I run this" in the CVE panel of
every world row, and on a CVE of one's own system it takes the system off the drawing and puts its product on the
list. The rows of a hidden product are out of the levels picture, the ranked list, the layout boxes, the headline
number, "Could be yours", the world list of the empty page and the world rows of the compare; the big number of
all new CVEs and the cloud of points stay, and Your list keeps every row a person submitted. Wherever rows are left
out the page says how many and offers them back: a line with "Show again" (one "Show" per product, "Show all") and
a toast with Undo. The rules live in the one pure module; every view asks it.

### Product

| Severity | Finding | Result |
|---|---|---|
| None | "I run this" existed and its opposite did not; hiding must never lose a row silently | Checked: every place that leaves rows out shows the count and offers them back (the line with "Show again", the toast with Undo); Your list keeps every submitted row (e2e part 37) |
| Low | The product name on the button can be too long | Fixed: above 24 characters the whole button says "I don't have this" (`hideText`); unit holds both forms and the e2e holds both on the page |
| Low | Hiding must change no priority, and an attacked CVE of a hidden product is hidden too | Checked: `split` only divides rows; the toast counts the attacked among the hidden ("2 of them attacked"); the red headline number counts the shown rows (e2e: 538 to 536 on the year) |
| Low | A product on the list must come off when the person runs it, and a name must never hide a part of another name | Checked: "I run this", the search, a stack, a layout and a file all take the entry off (e2e for the first two, unit for the rule); "PHP" does not hide "phpMyAdmin" (unit) |
| Medium | Two tabs of one browser | Fixed in the final review: the module could follow the `storage` event, but the page never gave it the window, so a second tab kept the old rows until a reload. `app.js` passes it now; e2e part 37 changes the list from a second document of the same site |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The list must never leave the browser | Checked: its own localStorage key, never in a request and never in the address; `tests/e2e/requests.mjs` hides a product on its tour and holds that no ask carries the name, the id or the key |
| None | Names from the storage or the data could reach the page as markup | Checked: every name is set with `textContent` and `createElement`; no `innerHTML`, no inline handlers, and the CSP is unchanged |
| Low | Broken or foreign content in the storage | Fixed: `readList` answers an empty list for broken text, a non-array and foreign shapes; names are trimmed and cut at 100 characters and the list at 200 entries (unit) |

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | Every view could hold a rule of its own about what is hidden | Fixed: the one pure module (`read`, `write`, `add`, `remove`, `belongs(row)`, `split(rows)`) and the one small line module; the views only ask, and the ids of an entity product come from the environment data through one `idsOf` |
| Low | The focus after a row is taken away | Fixed: `focusNextAfter` in `site/cve-panel.js` reads the opener's place before the redraw and hands the focus to the row that stands there, or to the heading of the list when no row is left; the e2e holds the next-row case |
| Low | The toast had no way to offer an action | Fixed: `toast(text, action)` stays until the action runs or another toast comes, and a toast with a control is not hidden from the reader; the plain toast still goes after four seconds |
| Low | The keyboard check could not fail for the wrong reason | Fixed: the part sends Enter the way a keyboard sends it, with the carriage-return text; without it Chrome does not activate the button and the check would pass over a dead button |

### Checks

- npm test: 564 tests, 546 pass, 0 fail, 18 skipped. Node 24, Windows.
- npm run e2e: 623 checks, all passed ("e2e: all checks passed"); requests.mjs all passed. Node 24, Windows, Chrome.
- The new part (37) holds: the hide from the first page with a real mouse press (rows, the red number, the count,
  the line, the toast with the attacked count, the focus on the next row, the storage key), the reload, "Show again"
  with one "Show" per product and "Show all", the Undo; the own system of the example leaving the drawing with its
  links and version on the Undo, by the keyboard; the line and the count of the world list of the empty page;
  "I run this" and the search taking a product off; the compare world rows with the short line; Your list keeping
  its row; a keyboard hide; and the phone at 390 px.
- The view file ("Save") keeps its format; carrying the list would mean a field in the view file, a question like
  the limits question, and the view file's tests. Said in the report, as the task asks.
- Not tested in Firefox or Safari.

## 1.0.0: the second review of "I don't have PHP", task 72, 2026-12-25

The review of the first pass found seven things in the hidden-list feature: an Undo that could roll back a later
edit, an empty page that stopped following the list, a world list on a blank drawing that still showed the hidden
rows, a line that counted the products rather than the hidden CVEs, an Undo toast that stayed up for ever, a small
list with no focus handling and no way to close it with Escape or a press outside, and an `entityIds` that walked
every product on every row. All seven are fixed here, each with a check that can fail. The rules still live in the
one pure module; `restoreSystem` and `lineText` are pure and unit tested, and the memoized `entityIds` is measured.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | The Undo of a hide on one's own system rolled back the store's last change, so after anything touched the drawing in between (another system added) it took that away instead of bringing the hidden system back | Fixed: `hideOwnSystem` keeps the drawing before and after; the Undo takes the product off the list and, while the drawing is still the one after the hide, uses the store's undo, and after a change in between puts the system back into the present drawing with `restoreSystem`, leaving the later change alone. The e2e adds redis in between and holds that the Undo brings the system back with its version and leaves redis |
| Medium | The world list of the empty page was filled once and stopped following the hidden list: a hide, a Show, a Show all, an Undo or another tab left its rows and its count stale | Fixed: `fillWorld` in `empty.js` fills again when the hidden list changes (its JSON as the key), not on every render, and the count and "See all N" read the shown rows. The e2e hides from a row of that list and holds the count fall 37 to 36 and the row gone, and "Show all" brings both back |
| Medium | The "Worldwide this week" of a blank drawing showed the rows of a hidden product | Fixed: `map.js` gives the world list the shown rows only (`notMine.split(rows).shown`) and draws the short line from the split's counts; `cveList` gained a `line` option that carries the line node. The e2e holds the hidden row out of the blank drawing's list with the short line, "Show again" bringing it back and "I run this" on it taking the product off |
| Medium | The line counted the products hidden, not the CVEs: "1 hidden: PHP" where two CVEs were out | Fixed: the pure `lineText(entries, counts, short)` in `not-mine.js` counts the hidden CVEs and the attacked among them from the `split()` of exactly those rows: "2 CVEs hidden: PHP. 2 of them attacked.", the short form for the environment and the compare, and the none-in-list form ("Hidden: PHP. None of its CVEs is in this list."). The views pass the split's counts; the unit holds `lineText` and the e2e holds the year and the week |
| Low | The Undo toast stayed up for ever, covering the bottom of a phone | Fixed: the toast with an action goes after twelve seconds, stays while the pointer stands on it or the focus is in it, and goes four seconds after both leave; the plain toast still goes after four seconds, and the toast with a control is not hidden from the reader, so the Undo can be reached |
| Low | The small list of "Show again" had no focus handling and could not be closed with Escape or by a press outside | Fixed: `not-mine-line.js` puts the focus after a "Show" on the next "Show", else "Show again", else the heading of the list when the line is gone; Escape closes it and focuses "Show again"; a press outside closes it, read from a `pointerdown` flag because a redraw takes the clicked button away before the click reaches the document. The e2e holds the focus to the next "Show" and to the heading, Escape and the outside press |

Found by the final review and fixed by the maintainer:

| Severity | Finding | Result |
|---|---|---|
| Medium | "Show again" closed again at once when a screen reader sent the click, because an inside press was known only from a pointer or a key | Fixed: the click's own path says whether it was inside; e2e part 37 sends a click without a pointer |
| Low | The toast of a hide was not read out to a screen reader | Fixed: the page announces the same sentence in its live region |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The repairs could have added a surface: `restoreSystem` rebuilds links, and the line and the toast name products | Checked: `restoreSystem` is pure and works on the person's own drawing in the browser only; the line and the toast are text set with `textContent`; the list still never leaves the browser, and `requests.mjs` holds that no ask carries the name, the id or the key |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | `entityIds` walked every product and its cpes on every (entry, row) pair, so a split over a full list and a year of rows cost about 98 ms on every redraw | Fixed: `app.js` keeps one map of id to the cpe list, built once per environment object and kept until that object changes. Measured over 25 runs of the split of the 538 year rows and a full list of 200 entries: 2.76 ms median (2.64 to 3.61), against 97.7 ms before, about 35 times faster and well under the 10 ms the task names |

### Checks

- npm test: 570 tests, 552 pass, 0 fail, 18 skipped. Node 24, Windows.
- npm run e2e: run.mjs 635 checks, all passed ("e2e: all checks passed"); requests.mjs all passed ("requests: all
  checks passed"). Node 24, Windows, Chrome.
- The second review's checks: the unit holds `restoreSystem` (a no-op when the id stands, the links in both ways,
  the closed-up links taken out, alive-only links, no loop, the place and the version back) and `lineText` (the
  whole, the short and the none-in-list forms, the attacked sentence, the thousands); part 37 (43 checks) holds the
  change-in-between Undo, the empty page following the list, the blank drawing's world list filtered with the short
  line, the line counting the CVEs of one and of two products, the focus to the next "Show" and to the heading,
  Escape and the outside press, and the none-in-list line on the week.
- Not tested in Firefox or Safari.

## 1.0.0: the levels first page, task 76, 2026-12-25

The first page is now the levels view: three floors (Outside, How they get in, What they hit), a tile for every
way and place that holds a CVE, lines from the outside to the way and from the way to the place, the signs of the
CVEs around the tiles, and a spotlight that walks the ranks with a sentence under the picture. The rules live in a
pure `site/latest/levels-model.js` with unit tests; the picture in `site/latest/levels.js`. The old "Way in" tab is
gone (Levels says the same and more); an old `#latest/way/...` address opens Levels and `#latest/rank/...` still
opens the dot chart. Levels is the default tab and the default period is the week. Developer self-review from the
three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| None | The default moved from Ranked to Levels; old bookmarks must not break | Checked: `#latest` and `#latest/levels/...` open Levels; `#latest/rank/...` still opens the dot chart; `#latest/way/...` opens Levels. The e2e holds the default tab, the old addresses and the tab order |
| None | Every CVE must land on one way and one place, or the picture lies | Checked: the pure model maps every row; a unit test holds it against the three mock overviews and made-up kinds; the e2e holds the way and place badge sums equal the row count |
| Low | The spotlight must not scroll the page or the list for a row | Checked: `show` marks the row and writes the sentence without scrolling; the e2e hovers a row and holds the sentence on it |
| Low | A dragged tile should stay, and "Tidy up" should put it back, and a drag must never filter | Checked: the e2e drags by mouse, holds that the tile moved, a neighbour moved, no filter applied, "Tidy up" appears and returns it |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The new words (tile names, badges, the sentence) could reach the page as markup | Checked: every one is text set with `textContent` and `createElement` (the repo rule); the canvas draws only shapes; no `innerHTML`, no inline handlers, and the CSP is unchanged |
| None | The picture could add a network ask or leak a list | Checked: the levels view reads the overview the page already loads in its worker; no new request, and no CVE list is logged or sent |
| None | The drag could trap the pointer or run while hidden | Checked: pointer capture is released on up and cancel; the loop stops when the tab is hidden, the picture is out of sight or another view is open |

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | The spring and drag could have been duplicated from the environment | Decided: the pure `springStep` is shared from `scene.js`; the drag stays in `levels.js` because `drag.js` is bound to the environment's tiles, bin and hints and would not fit this picture. Said here, as the task asks |
| Low | Colours read per frame would be slow | Fixed: the palette is read once and again only when the colour scheme changes; the e2e measures 60 fps with the year |
| Low | A change of period could send dragged tiles home | Fixed: `render` keeps the tiles that keep their key with the place a drag left them; the e2e changes the period and holds the picture |
| Low | The frame loop could run while paused, hidden or out of sight | Fixed: the loop is gated on pause, `document.hidden`, the IntersectionObserver and the open view; the e2e counts 0 frames paused and at rest |

### Checks

- npm test: 548 tests, 530 pass, 0 fail, 18 skipped. Node 24, Windows.
- npm run e2e: 590 checks, all passed ("e2e: all checks passed"); requests.mjs all passed. Node 24, Windows, Chrome.
- The new part (35) holds the default tab, the old addresses, every row placed, press and filter, drag by mouse,
  Tidy up, Pause and reduced motion with no frames, hover, the panel, a change of period, the box check (no name
  overlaps another at 320, 360, 390, 600, 820, 1000, 1440 for the week in both themes and the month and year at the
  phone and the desktop in both themes), the frames per second with the year (60), and no console message.
- Not tested in Firefox or Safari.

### Lead review, with real data

| Severity | Finding | Result |
|---|---|---|
| High | A pressed tile stayed pressed after another view while the list held everything; a new period could keep a tile that holds nothing | Fixed: the page hands the filter to the picture with every new set of rows |
| High | After a drag by touch the next tap on that tile did nothing | Fixed |
| Medium | With a filter the lines not in it stayed dark or the lit ones turned pale | Fixed: the lines and tiles the CVEs of the filter use |
| Medium | Travelling and leading P1 signs were red diamonds | Fixed: orange circles, as everywhere |
| Medium | The walk stopped for good when the row under the pointer was redrawn | Fixed |
| Medium | Floors nearly invisible, lines cut at boxes behind the names, the last floor and the sentence below the fold | Fixed: own colour of the planes, rows like bricks, lines leave under the name, the whole picture stands on a 1440 x 900 screen |
| Medium | Two checks of the drag could not fail | Replaced: the tile stays where it was dropped, the neighbour is pulled and springs back, Tidy up, a press after a drag |
| Low | "Nothing urgent this week." for the month and the year too; the phone sizes were never switched on; names touched on phones | Fixed; the box check now covers names, tiles, the edge of the picture and four in a row, at 7 widths and 3 periods |

## 1.0.0: the browser tests in parts, task 75, 2026-12-25

The e2e run was one function of about 5,100 lines running the 546 checks one after another in about 6 minutes. Task 75 cuts it along its own comment heads into 33 parts under `tests/e2e/parts/`, each opening its own pages and relying on nothing an earlier part left behind, with the shared helpers in `tests/e2e/helpers.mjs`. The runner (`tests/e2e/run.mjs`) starts the shared servers once, then runs the parts in separate node processes, at most `E2E_JOBS` (default 4) at once and the longest first, and prints their lines together in part order. No product code changed.

### Product

| Severity | Finding | Result |
|---|---|---|
| None | The cut could lose or weaken a check, or make one wait less | Checked: the sorted list of the 546 check names before (git HEAD) and after is the same, duplicates counted; every check body moved verbatim into its part and no wait was shortened |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | Parts running side by side could share state, or leak the user's list | Checked: each part is its own process with its own Chrome and its own localStorage; the checks run on the mock set; no user list and no secret is logged |
| None | The free ports asked from the system could expose anything | Checked: they are local loopback ports for the dev servers and the Chrome debug ports; the page still runs under the dev server's strict CSP |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | Two Chrome at once on one random debug port answered for each other, and a part hung for the whole 3 minutes side by side | Fixed: `cdp.mjs` asks a free port from the system for each Chrome, the way the runner does for the servers |
| Low | A part that reads the dev server's CSP imported it at the wrong depth and could not load | Fixed: the import is at the right depth for `tests/e2e/parts/` |
| Low | A crashed or silent part could leave a browser or a server running | Fixed: the runner stops the part tree, the servers and the browsers at the end and at Ctrl+C; a part silent for 3 minutes or crashed is a failure with its name |

### Checks

- npm test: 537 tests, 519 pass, 0 fail, 18 skipped. Windows.
- Two full e2e runs at 4 jobs (101.7 s and 101.8 s) and one at 1 job (384.1 s): all "e2e: all checks passed", 546 PASS, 0 FAIL. requests.mjs all passed.

## 1.0.0: the six small repairs of "Your environment", task 74, 2026-12-25

The real data (export7) showed six small things on "Your environment": a pressed
counter left the open card's list as it was ("Its CVEs 7,037" stayed while
"4,285 not rated yet" was pressed); the sign of a pressed "not rated yet" stood ink
on ink; the phone cut "4,285 not rated …" and "467 check …"; "Unscored" still stood
on screens; "log4j 2" found nothing; and a row the data has not rated wore the
dashed circle of "check by hand". The card's "Its CVEs" list narrows with the
pressed counter now: the heading names the counter ("Its CVEs, P2" with its count,
"Its CVEs, not rated yet" with 4,285), pressing the counter again shows all, and a
system without any says it in words ("None of its CVEs is P2."). The Lists form
already narrowed with the pressed counter and was proved to. The hollow sign takes
the colour of the text (`currentColor`), so no pressed counter hides it. A counter
whose label does not fit its phone column takes the whole row, measured by the
label's own box, so no label is cut at any width or number. One pure function
(`priorityText` in `site/logic.js`) writes "Not rated yet" on every screen that
showed "Unscored": the rows of Your list, the chips of the Lists form, the CVE
panel, the announcements and the card rows' screen reader line; the exports (CSV,
JSON) and the inner value stay `Unscored`, and the search text "unscored" still
finds the rows, the priority having joined the search key. A lone digit at the end
of a text is no version and no part of a product name: when the whole text finds
nothing, the hits of the text without it are offered with no version set, and the
sentence asks for the version as for any system without one; "Windows 11" and
"Office 2019" find their whole text and never reach the path. One pure function
(`signFor` in `site/env-page/dom.js`) gives every row of the environment's lists
the sign of its counter: the hollow sign of "not rated yet", never the dashed
circle of "check by hand". Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | A pressed counter left the open card's list as it was: "Its CVEs 7,037" stayed while "4,285 not rated yet" was pressed | Fixed: the card's list narrows to the pressed counter's CVEs of the system, the heading names the counter ("Its CVEs, P2  1,922", "Its CVEs, not rated yet  4,285"), pressing again shows all, and a system without any says it in words ("None of its CVEs is P3."). The e2e presses the counters with a real mouse and holds the heading, the count and the rows; the real-data run narrows 7,037 to 4,285 and back |
| High | The sign of a pressed "not rated yet" was ink on ink (its stroke was the ink, and the pressed background is the ink), so nobody saw it | Fixed: the hollow sign takes the colour of the text (`currentColor`): 17.92:1 light and 15.09:1 dark on the real data. Every sign in every pressed counter was looked at in light and dark: the e2e holds them all at 2:1 or more (the filled signs keep their priority colour, 2.56:1 at the worst, dark P1) |
| Medium | The phone (390 px) cut "4,285 not rated …" and "467 check …" | Fixed: a counter whose label does not fit its column takes the whole row (`.counter-wide`), measured by the label's own box, so no label is cut at 320, 360 and 390 px and at any number length. The e2e loads the example with a real mouse press at the three widths and measures every label; the real-data run holds the 93 px and 105 px labels whole |
| Medium | "Unscored" still stood on screens: the rows of Your list, the chips of the Lists form, the CVE panel, the announcements and the card rows' screen reader line | Fixed: one pure function (`priorityText`) writes "Not rated yet" on every screen that showed it; the exports (CSV, JSON) and the inner value stay `Unscored`; the search text "unscored" still finds the rows (the priority joined the search key, so "p2" finds the P2 rows too). The e2e holds the row, the search and the announcement; the unit tests hold the function |
| Medium | "log4j 2" found nothing: the lone digit was neither a version nor a part of a product name | Fixed: the hits of the text without the digit are offered with no version set, and the press adds the system with no version, the sentence asking for it as for any system without one ("Log4j added to your systems. Give its version to see which of 11 CVEs apply."); "Windows 11" and "Office 2019" find their whole text and never reach the path. The e2e presses the offered hit with a real mouse; the check that held today's answer (part 33, part 3) holds the new one |
| Low | The sign of a row not rated yet was the dashed circle of "check by hand", the same sign | Fixed: one pure function (`signFor`) gives the row the sign of its counter, the hollow sign of "not rated yet"; a hand row with a real priority keeps its own sign. The unit tests hold the mapping and the hollow sign's stroke |
| Low | The empty sentence of "not rated yet" reads "None of its CVEs is not rated yet.", and the one of "check by hand" cannot read "is check by hand" | Fixed after the lead's review: "not rated yet" says "All of its CVEs are rated.", "check by hand" says "None of its CVEs needs a check by hand." |
| Low | The Compare view's chip still shows the inner "Unscored", and the hand rows that carry no rating wear the hollow sign | Not changed / decided: the task names the environment, Your list and the filter there, so the Compare chip stands as it is, recorded for the owner; an unrated hand row is a row not rated yet, and the hollow sign is the sign of that counter. The Your list keeps its own row sign (point 6 names the environment's lists) |
| Low | The lone-digit retry also serves the environment's "Add a system" field, where it offers the free "Add 'log4j 2' without a product" chip beside the hits | Decided: one search answers in every field (the repo's own rule), and the free chip is that field's own last group; "Windows 11" and "Office 2019" never reach the path in either field. Named in the report |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The new words (the headings, the sentences, "Not rated yet", the counter labels) could have reached the page as markup | Checked: every one is text set with `el()` and `textContent` (the repo rule); the pure functions (`priorityText`, `loneDigitTail`, `signFor`) name and write nothing |
| None | The lone-digit retry could have added a network ask or carried a typed word into an address | Checked: the retry is the same local product search the field makes for a typed word (the page reads its data in a worker from `/data/`); the request tour still shows every ask a GET of the site or of a name of the set, with no typed word in an address |
| None | The search text could have reached a priority it does not show | Checked: the priority joined the search key of `filterResults`, a value the row already shows; the match is a lower-cased text compare, never an execution, and the search stays in the browser |
| None | The counter fitting could have logged or sent anything | Checked: `fitCounters` measures label boxes in the page and toggles one class; the resize listener runs at most one `requestAnimationFrame` at a time; nothing is logged, and no CVE list stands in any output |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The card's list and the Lists form could have drifted in what a pressed counter shows | Checked: one filter reads the store in both (`ctx.currentFilter`, the store's own rows); the card narrows its own list and the Lists form narrows through `matchesFilter`, and the e2e holds both against the same counts |
| Low | The screen words could have lived in several lists and drifted | Fixed: one pure function (`priorityText` in `site/logic.js`) and one sign function (`signFor` in `site/env-page/dom.js`); the lists import them, the local `PRIORITY_GLYPH` tables of `map.js` and `fixes.js` are gone, and the module scan holds the imports |
| Low | `fitCounters` could have measured a hidden view or raced a resize | Fixed: it leaves a hidden wrap alone (`offsetParent === null`), the resize listener runs at most one `requestAnimationFrame` at a time, and the measure re-runs after every render, so a rotation never leaves a label cut |
| Low | The first run of the new checks failed on two counts of their own: the sentence check waited for findings while the added system's CVEs stand as "check by hand", and the card check counted findings while the card lists findings and hand rows | Fixed before the final run: the sentence check waits for the sentence itself, and the card check counts findings and hand rows together; the full run then passed (571 checks) |
| Low | A comment of a new unit test carried a long dash, which the page test does not watch outside `site/` | Fixed: reworded before the final run; the repo rule of no long dash stands in every new writing |
| Low | Part 33 grew a press and a lookup, and its import of `sleep` stood unused | Updated: the estimate names the new length (20 seconds) and the unused import is gone |

### Checks

- npm test: 542 tests, 524 pass, 0 fail, 18 skipped (the oracle- and export-gated
  ones). Node 24, Windows.
- npm run e2e: run.mjs 571 checks, all passed ("e2e: all checks passed");
  requests.mjs all passed ("requests: all checks passed"). Node 24, Windows, Chrome.
- The real-data run (export7 on the dev server): "linux kernel 6.12.100" through
  "Show mine" gives the counters 0 P1+, 2 P1, 1,922 P2, 361 P4, 4,285 not rated
  yet and 467 check by hand (1 attacked); the card "Its CVEs 7,037" narrows with a
  real mouse press to "Its CVEs, not rated yet  4,285" (every row Unscored) and
  back; at 360 and 390 px the 93 px and 105 px labels take the whole row, and no
  label is cut at 320, 360 and 390 px; the pressed hollow sign stands 17.92:1
  (light) and 15.09:1 (dark), and every sign in a pressed counter at 2.56:1 or
  more. The mock run of "log4j 2" offers "Log4j" without a version, and the press
  adds it with the sentence asking for the version. The probe scripts live outside
  the repo, in the machine's temp folder (explore74d.mjs, explore74e.mjs,
  phone-cmp.mjs); the two dev servers were stopped after the run.
- Not tested in Firefox or Safari.

## 1.0.0: the three things the new product data showed, task 73, 2026-12-25

The new product data (export7) showed three things on "Your environment": 4,285 of the
6,570 CVEs of Linux kernel 6.12.100 carry no severity and no counter named them; rows
whose name comes from product ids said "linux linux kernel" and "gnu glibc" while the
search said "Linux Kernel (Linux)"; and "linux kernel 6.12.100" said "Nothing found" in
both add fields. With the Office stack the headline counted CVEs while the counter
counted rows ("15,834" beside "16,029 check by hand"). This task adds the "not rated
yet" counter (`summary.unscored`, after P4 and before "check by hand", only above 0,
the hollow ink sign, pressed it lists exactly those CVEs); one function (`idName` in
`site/env-page/names.js`) writes the name of a product known only by its id, for the
search and for every row that has only ids; the version in one text in both add fields,
the whole text always first and a lone digit no version, the version through the version
field's own check; and every number a person sees counts a CVE once, while the lists keep
one row per system and the hand heading says both numbers when the counter says fewer.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | The sentence counted CVEs the counters never showed: 4,285 of 6,570 had no rating and no counter named them | Fixed: the "not rated yet" counter after P4 and before "check by hand", shown only above 0, the hollow ink sign (never a priority colour, never the dashed circle of the hand); pressed, it lists exactly those CVEs; the keyboard and the screen reader get it like the others (the button with its number and its words). The e2e and the real-data probe press it with a real mouse and with the keyboard |
| High | The headline counted CVEs while the counters and the hand counter counted rows (one CVE in two systems is two rows) | Fixed: the headline, the sentence, the counters, the red number at the menu and "due within 3 days" count a CVE once; a CVE certain in one system and to check in another counts as certain only; the lists keep one row per system; the hand heading says both numbers when the counter says fewer ("74 CVEs in 2 systems to check" over 148 rows). The e2e and the probe hold the numbers over two identical systems |
| Medium | Rows whose name comes from product ids said "linux linux kernel" and "gnu glibc", while the search said "Linux Kernel (Linux)": two functions, two names | Fixed: the search's own function (`idName`) now writes every row and chip that has only ids, in Your list, the dock and search chips, the environment and the panel; a name the data gives in words ("Linux Kernel", "Red Hat Polkit") stays as it is; the CSV and JSON exports keep vendor and product as they are; a filter text that matched before still matches (the search key makes space, "_" and "-" one) |
| Medium | "linux kernel 6.12.100" said "Nothing found" in the first page's field and in "Add a system" | Fixed: the whole text always comes first; when it finds nothing and its last word reads as a version, the text without it finds the product and every hit carries the version behind its name; "Windows 11", "log4j 2" and "Office 2019" stay what they are (a lone digit is no version); the version goes through the version field's own check, and one it refuses is left empty and named in the sentence. It holds for each part of a comma text, the split of task 71 |
| Low | The task's example writes "Glibc (Gnu)" | Decided: the search's own name table writes GNU, and one function means the search's output governs: "Glibc (GNU)". Named in the report |
| Low | The search's label for an id row changed ("Linux Kernel (Linux)" to "Linux Kernel") | Decided: one function, one name; the old bracket form repeated the vendor the product already carries. Named in the report, with every place the name changed |
| Low | The system card, the lists form and the phone were to be looked at for the unrated ones | Found and reported, not changed: the row signs of "What you run" leave the unscored CVEs out (p1x to P4 and the hand only); the list rows say "Unscored" but wear the dashed sign of the hand; the first list beside the drawing stands only over 940 px of map area. The phone holds: the counters wrap in two columns and nothing scrolls sideways at 390 px |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The names, the counter, the sentences and the version could have reached the page as markup | Checked: every one is text set with `textContent` or a text node (the repo rule); the id name and the version word are plain strings; no `innerHTML` in the change |
| None | The version a text carries could have been anything | Checked: it goes through the version field's own check (`normalizeVersion` and the version form of the product); one the form refuses is left empty and named; a lone digit or a malformed word is no version at all |
| None | The version path could have added a network ask | Checked: the text without its version is the same ask the field makes for a typed word (`getProducts`), and the lookup is the one the drawing already makes; no call to NVD, EPSS or KEV (the repo rule) |
| Low | The version field takes any text, while a saved file refuses a version over 64 characters, so an over-long version cannot be reopened | Noted, not changed: pre-existing (the field has no cap since task 64, and the option path follows the field by the task's own words); the file's cap is the file's own limit. Changing either is outside this task |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The counters and the sentence counted rows, so the same CVE on two systems was two CVEs in every number | Fixed in `site/env/store.js`: one walk over the findings keeps the most urgent row of each CVE (`byCve`), and the sentence, the counters, the hand and the deadlines read it; the triage and estimated counts stand beside them and still count rows. Unit tests hold the sum, the hand beside the counters, and a CVE certain in one system and to check in another |
| Low | The gate for "a row has only ids" could have followed the KEV flag or the product list | Decided: the gate is the text of the ids (both sides lowercase slugs), checked against export7: 96,451 id pairs against 785 pairs a human writes, and the two sets do not match exactly, so only the text tells them apart |
| Low | "log4j 2" and "apache tomcat 9" could have become a product with a version | Fixed: a lone digit is no version (`versionWord`), and the whole text always comes first; unit tests and the e2e hold both |
| Low | The unscored filter could have listed the hand rows beside its CVEs | Fixed: the hand group stands out of the unscored filter, so the counter lists exactly its CVEs; the map dims and titles the same set. Unit and browser checks |
| Low | The hand heading counted rows while the counter counts CVEs | Fixed: the heading reads the rows of its own list and says both numbers when the counter says fewer, so it agrees with what the list shows |
| Low | The e2e pages that read `window.__cpv` stood without `&debug`, the hook is debug-only | Fixed: the four pages open with `&debug`, as the pages that read the hook already did |
| Low | The e2e of task 54 held the old dock label "Moodle (Moodle)" for a product known by its id | Updated: the chip shows the one name now, "Moodle", with "Add Moodle, 638 CVEs"; the run holds the label, the aria and the drag of the chip |
| Low | The Enter key of the CDP harness does not press a native button | Noted: the probe presses the counter with the Space key (a button's key) after focusing it; a real browser presses a button with Enter as well, and the page adds no Enter handler of its own |

### Checks

- npm test: 537 tests, 519 pass, 0 fail, 18 skipped (the oracle- and export-gated ones). Node 24, Windows.
- npm run e2e, the two scripts as separate commands as the task describes: run.mjs
  546 checks, all passed ("e2e: all checks passed"); requests.mjs all passed
  ("requests: all checks passed"). Node 24, Windows, Chrome.
- The real-data probe (export7 on the dev server, port 5173): 22 checks, all passed:
  the counter's place, number, sign and words; a real mouse press and the keyboard
  press; its list exactly the 4,285 unrated CVEs and no hand rows; the phone at 390 px;
  two identical linux kernel systems: 13,428 rows over 6,714 CVEs, the red number 15
  over 30 urgent rows, "164 are due within 3 days" over 328 rows, and the hand heading
  "74 CVEs in 2 systems to check" over 148 rows. The two look-and-say findings above
  stand in its output. The probe and the data scans that decided its drawings live
  outside the repo, in the work folder of this machine: probe73f.mjs, namescan73.mjs,
  linscan73.mjs and draw60scan.mjs; the dev server the probe asked was stopped after
  the run.
- Not tested in Firefox or Safari.

## 1.0.0: "Show mine" offers common stacks, task 71, 2026-12-25

On a phone the hint of "Show mine" squeezed the first page to a strip: the narrow rule of the hero reset the headline,
the field, the lede and the line under it to the one column, but not the hint, so the hint opened a second column. It
is fixed where it belongs, in `site/styles.css`, and the other grids of the page were looked at for the same trap (the
columns of the first page, the flow of the Dependencies view, the environment head, the empty panel and its world
list, the two columns of the environment, the system rows, the fix rows and the CVE panel: every other grid either
resets its children in the narrow rule, spans both columns, hides the child for good or places every child with an
area). The common stacks of the task now stand in the new `site/env/stacks.js` (the table and the one function
`stacksFor`): the names come from the environment data, never typed twice, and a product the data does not know is
left out of its stack. The first page's field and the empty environment open their list with the group "Common
stacks" on focus, on the arrow down and on "Show mine"; typing offers the stacks a text matches, after the exact
product. Choosing a stack adds its systems in one step with one Undo, leaves the products already in the drawing
alone, joins the links through `connect()` (a refused link is left out) and says "WordPress site added, 5 systems.
Remove what you do not have and give the versions.". A text without CVE IDs at commas, semicolons or line ends joins
every first hit in one step with one Undo and names the parts without a hit ("Not found: foo, bar."); no hit at all
says today's note with all the parts; while typing, the list offers for the last part. The phone keeps the list
inside the window and the first screen of the environment shows the sentence and the counters.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | The hint of "Show mine" was missing from the narrow hero rule, so on a phone it opened a second column and squeezed the page to a strip | Fixed: the hint joins the narrow rule. The e2e presses "Show mine" with a real mouse at 360, 390, 600, 820, 1000 and 1440 px: the widths of the headline, the field and the tabs are the same before and after, and nothing scrolls sideways |
| Medium | A person on the empty page had no way to see the common stacks | Fixed: both fields open the "Common stacks" group (the seven stacks of the task, each with the systems it holds, named by the data); each joins by mouse and by keyboard in the e2e, in one step with one Undo |
| Low | The holds text reads the names of the data as they stand ("Apache HTTP, PHP, MySQL, WordPress, Ubuntu"), while the task's example said "Apache, ..." | The rule "names from the environment data, never typed twice" governs; the example in the task shows the shape, not the exact words |
| Low | The sentence of a stack over a drawing that already holds one of its systems counts every system of the stack ("JavaScript web app added, 6 systems." with nginx already there) | Decided: the sentence says the size the stack has in the drawing; the e2e holds that nginx stands once and the Undo keeps it |
| Low | The split path does not dedupe two parts that find the same product ("nginx, nginx" adds it twice) | Faithful to "each part takes the same first hit the field takes today for that word", and the field today adds a duplicate as well; noted, not changed |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The stack names, the holds text and the sentences could have reached the page as markup | Checked: every one is text set with `textContent` (the repo rule); the table and the function hold data and ids only |
| None | The stacks or the split could have added a network ask | Checked: the stacks resolve from the knowledge the page already holds and the split is pure; the lookup of a part is the same ask the field makes for a typed word, capped by the 20-part limit |
| None | A pasted list could have grown without bound | Checked: 2 to 20 parts, each at most 64 characters; outside them the text is one word, not a list (unit test) |
| None | Anything typed or pasted could have stood in an address or a log | Checked: the request tour of `requests.mjs` still passes; no CVE list is logged |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The stacks on focus raced the typing flows: the old list stayed in the hidden listbox, so a wait for "options" passed at once, and the search of the empty field could land after the first key and reopen the stacks | Fixed in `combobox.js`: the input closes the list and takes its options away, and an answer for a text that changed while it ran is dropped. The e2e keyboard-add checks of task 20 found it |
| Medium | The hint of "Show mine" was wiped the moment the stacks list landed | Fixed: the search leaves the note alone while the field is empty, so the hint stands beside the stacks it opened |
| Low | The effect tail put a second period after a change text that already ends a sentence ("Not found: foo..") | Fixed: the tail reads a text that ends a sentence as one and stands after it (unit test) |
| Low | `applyLayoutStart` dedupes by system id and pushes links without asking the drawing, so it does not fit a stack | Decided: the stack path reuses its pattern (the internet first, one change, one Undo) but dedupes by kind and joins every link through `connect()`, so a refused link is left out |
| Low | The keyboard step of task 20 pressed the arrow down and, with one product option, landed on the stack that stands after it | Updated: the check presses Enter on the highlighted exact product; the arrow walk stays covered by the keyboard check of task 20 and the new one of task 71 |

### Maintainer check with real data

| Severity | Finding | Result |
|---|---|---|
| High | Microsoft Office could never be checked: it names 17 products, the browser lookup took 10 (the library takes 40) | Fixed: the browser takes 40 too; a test holds every product of the data against the limit |
| High | One system the lookup refused left all systems of the drawing unchecked, and the page said "0 CVEs in your systems" | Fixed: after a refusal each system is asked alone, and "1 system could not be checked." stands in the sentence |
| Low | The list of the environment's fields closed and opened at every key | Fixed: only the stacks of the empty field close when the typing starts |
| Low | "Not found: foo.. Give its version" | Fixed: one period |

### Checks

- npm test: 527 tests, 509 pass, 0 fail, 18 skipped (the oracle- and export-gated ones). Node 24, Windows.
- npm run e2e: run.mjs 537 checks, all passed ("e2e: all checks passed"); requests.mjs all passed
  ("requests: all checks passed").
- The new browser checks: the hero keeps its widths at six widths under a real mouse press; each of the seven stacks
  joins by mouse and leaves by one Undo; Escape closes, the arrow reopens and Enter joins one stack; at 390 px the
  list is inside the window and scrolls in itself and the first screen shows the sentence and the counters; "nginx,
  postgres" joins in one step and one Undo; "nginx, zzzznope" names the part without a hit; "zzzz, yyyy" says the
  note of today; a drawing that already has nginx keeps it once under a stack.
- The first screen of the phone after choosing a stack, in the picture: the headline "Which of these 110 CVEs are
  yours?", the sentence "110 CVEs to check, version missing. 1 of them is attacked. Containers added, 5 systems.
  Remove what you do not have and give the versions." with its Undo, the counters (0 P1+ and 110 to check by hand,
  one of them attacked), and under them "What to fix first" with the nginx CVEs to check by hand.
- Not tested in Firefox or Safari.

## 1.0.0: the notice about old data stands, task 70, 2026-12-25

The old-data notice ("The data is from 22 Dec 2026 and is older than 48 hours.") was a message, not a state:
`hideBanner`, the `onSuccess` of the first page, took it away when the list landed, so a person with old data saw
the warning for a moment only and believed the data was new. It is fixed where it belongs: the notice is a state
now. `showStaleNotice`, `hideBanner` and `clearBanner` in `site/app.js` hold it, and the pure words are in the new
`site/stale.js` (`staleNotice`, `dateLine`). A message (an error, "Ranking ...") may stand in front of it; when
that message goes the notice stands again while `state.meta.stale` is true, and a new `boot()` with fresh data
takes it away. `role="alert"` is read once per load and never again when the notice returns. The environment and
the compare hide `#banner` by CSS, so the date line they already have (the header `#data-from`, the foot
`#data-from-foot`) says the data is old in words ("Data from 22 Dec 2026, older than 48 hours."), no new box. The
headline moves down once when the notice comes and never up again. The test servers get a build-date value
(`dev.mjs --built-at=` or `CVEQUE_BUILT_AT`, which replaces only `built_at` in the served index; a plain
`npm run dev` stays as it is), so no check depends on the day it runs: the ordinary servers build an hour ago, and
a new part builds 60 hours ago to hold the notice to the fire. Task 69's mock data had broken the overview
contract (a P2 row in `first`); it is repaired the way the task names: CVE-2022-0001 is out of both overviews
(first_total 37 and 538), `exploit: true` stands on one P1+ and one P1 of the year and on one P1+ of the week, and
the flag 512 is added to the year's P1 row in the scores. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | The notice about old data showed for a moment only: the first page's `onSuccess` took it away, so a person with old data believed the data was new | Fixed: the notice is a state. It stands after the list has loaded, after a change of period, after going to Your list and back, and after ranking a list; a message may stand in front of it and the notice returns when the message goes (the e2e holds each of these on a server built 60 hours ago) |
| Low | The environment and the compare hide `#banner` by CSS, so a person there could miss the warning | The date line they already have says it in words ("Data from 22 Dec 2026, older than 48 hours."), no new box; the e2e reads the date line in both views |
| Low | `role="alert"` could have been read again each time the notice returned, interrupting the person over and over | It is read once per load: the e2e sampler saw the notice with `role="alert"` exactly once while the notice stood and returned three times |
| Low | The headline could have bounced up and down as the notice came and went | It moves down once when the notice comes and keeps its place after the list, the period and the way back (72 px on a fresh page against 154 px with the notice, and the same 154 px at every step) |
| Low | Task 69's mock put a P2 row in the overview `first`, breaking its contract (P1+ and P1 only) | Repaired: CVE-2022-0001 is out of both overviews (first_total 37 and 538, the counts in the checks 37 again), and the exploit fact moved to a P1+ and a P1 of the year and a P1+ of the week, so the Latest label check uses the year: the P1 row has the label, the P1+ row has none |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The notice and the date line could have reached the page as markup | Checked: both are text set with `textContent` (the repo rule); the words are pure (`site/stale.js`), the day is handed in as a function, no HTML sink |
| None | The build-date value could have carried anything into the served data or changed a rule | Checked: `--built-at` / `CVEQUE_BUILT_AT` replaces only `built_at` in the served index and nothing else; a plain `npm run dev` serves the packed date as before; no secret and no CVE list is logged |
| None | The mock rebuild could have left the packed set inconsistent | Checked: the three changed files are rehashed (new sha256, new hashed name), `index.json` is rehashed to match, and a script over the packed set verified every named file's size and sha256 after the rebuild; the reader verifies the same |
| None | The notice could have added a network ask | Checked: it is read from the `meta` the page already loads; the e2e request tour still shows every ask a GET of the site or of a name of the set |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The notice was worked out in `app.js` words tied to the DOM, so the sentence could not be tested without a page | Fixed: the pure words are in the new `site/stale.js` (`staleNotice`, `dateLine`), and `app.js` hands in the day; the unit tests hold the sentences (old, fresh, no meta, no date) without a clock or DOM |
| Medium | `hideBanner` took the notice away, and its callers were not all looked at | Fixed: every caller of `showBanner` / `hideBanner` was read; `hideBanner` now restores the notice while the data is old, `clearBanner` (a new `boot()`) clears it completely, and `showStaleNotice` gives back whether the notice stands |
| Low | The alert flag could have been re-read on each return | Fixed: `staleAlertRead` is set on the first read of a load and reset only by `clearBanner` in a new `boot()`, so the alert is read once per load |
| Low | The test servers served the packed date, so the run depended on the day it happened | Fixed: `dev.mjs` takes `--built-at=` / `CVEQUE_BUILT_AT` and `withBuiltAt` replaces only `built_at` in the served index; the ordinary e2e servers build an hour ago and the old-data part 60 hours ago |
| Low | Task 69's mock broke the overview contract and the hashes | Fixed: CVE-2022-0001 is out of both overviews, the exploit fact is on P1+/P1 entries the year already holds and a P1+ of the week, flag 512 is added to the year's P1 row in the scores, and `data.json.gz` is repacked and rehashed (the loose files stay byte-identical to the packed copies) |

### Checks

- npm test: 515 tests, 497 pass, 0 fail, 18 skipped (the oracle- and export-gated ones). Node 24, Windows.
- npm run e2e: run.mjs 501 checks, all passed ("e2e: all checks passed"); requests.mjs 17 checks, all passed
  ("requests: all checks passed").
- The new browser checks, on a server built 60 hours ago: the notice stands after the list, after a change of
  period, after going to Your list and back and after ranking a list; the alert is read once per load (the sampler
  saw it once while the notice stood and returned); the headline keeps its place (154 px at every step, 72 px on a
  fresh page); the environment and the compare date lines say the data is old; a fresh load shows no notice. The
  ranked year labels its P1 exploit row (CVE-2026-43284) and no attacked row.
- The mock set after the rebuild: first_total 37 (week) and 538 (year); flag 512 on CVE-2021-44228, CVE-2022-0001,
  CVE-2023-22522 and CVE-2026-43284; `index.json` rehashed and the three files renamed (a script over the packed
  set verified all 269 named files after the rebuild).
- Not tested in Firefox or Safari.

## 1.0.0: the label "Public exploit", task 69, 2026-12-25

A severe CVE that nobody attacks yet is P2, also when anybody can download a working exploit (the task's example:
CVE-2026-145930, Dirty Wrap). The priority stays; the page shows the fact beside it. The data delivers the fact in
three places (the flags column of scores.bin has bit 512, `facts` gains the last key `exploit`, an overview `first`
entry may carry `exploit`); until the library task lands, the mock fixtures carry it on three CVEs. The label is one
function (`exploitTag` in `site/env-page/dom.js`, with the pure `hasExploitTag` beside it): a quiet
`<span class="tag-exploit">Public exploit</span>`, plain text, no icon, no title attribute, the normal text colour
and never red, shown on every row that is not P1+ (an attacked CVE has a stronger word already) and never on a row
whose exploit is not known ("no exploit" is never written). It stands in Latest (the ranked list and the lists of a
layout box), Your environment (the Lists form, the card's CVE rows, "Could be yours"), Compare (the world and the
own rows) and Your list (the table and its phone form); a row that is one button carries it in its text, and the
hand-written `aria-label` of the Details button gains ", public exploit". The CVE panel says the fact in its own
line ("Exploit: Public, says CISA or NVD"), always, P1+ too, and no line when it is null. The terms of Your list
gain one entry. The bit changes no priority, no order, no count and no deadline, and the CSV and JSON exports are
unchanged. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The label could have read as a rule or as urgency: red, an icon, or a word that moves the priority | Built as the task says: small text, thin border, the normal text colour (`var(--ink)`), no icon, no title, never red; the terms entry says "It does not change the priority." The contrast test holds `var(--ink)` against page and panel in both themes at 4.5:1 or more |
| Low | A P1+ row with a public exploit could have carried the label beside the attacked word | The task says no: the attacked word stands alone on P1+ rows, and the panel says the fact in its own line there too (the e2e opens the attacked Log4Shell row and reads "Exploit: Public, says CISA or NVD") |
| Low | A row whose exploit is not known could have said "no exploit" | It says nothing: the fact is `true` or `null`, never false, and the panel draws no line at null (the e2e opens CVE-2024-3094 and reads no Exploit line and no "no exploit" anywhere) |
| Low | The label could have stood only in some lists and left the others silent | All the places the task names carry it, each proven by a browser check: Latest ranked and layout list, the Lists form, the card's CVE rows, "Could be yours", Compare world and own, Your list table and phone form |
| Low | Old data files never hold the bit, so an older set shows no label anywhere | Correct by design: the bit stands only where the data puts it; the mock carries it on three CVEs so `npm run dev` shows it (a P2 of the sample list, the example's Confluence P2, and the attacked Log4Shell for the panel line) |
| Open | The drawing tiles and the search suggestions carry no label | Not named by the task; recorded for the owner. The rows and the panel are where the fact stands |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | The label could have reached the page as markup or carried a title | Checked: it is built with `el()` and `textContent` (the repo rule), plain text, no attribute; no CVE list, version or fact is logged or sent anywhere |
| None | The fact could have added a network ask | Checked: the bit rides in the flags column the scores already load, and the facts ride in the score and detail answers the page already makes; "every list needs it without extra downloads" holds. The request tour still shows every ask a GET of the site or of a name of the set, with no typed word in an address |
| None | The exports could have gained the fact and carried it into a shared file | Checked: the CSV reads its columns by name (unchanged), and the JSON file is written from a projection (`jsonRow` in `site/app.js`) that keeps the ten keys the file always held; the facts stay out of it |
| None | The mock fixture change could have carried anything else | Checked: the patch pokes bit 512 on three rows, appends one overview entry built from the set's own row, rehashes the three changed files in `index.json` (the reader verifies the sha256, and all 269 files verify after the patch) |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The worker now carries the facts in every score and detail answer (the lists need the fact without another download), and the JSON export had to keep the shape it always had | Fixed before the review: the JSON download writes a projection of the row (`jsonRow`) with the ten keys it always held, in the same order; the CSV was already explicit-column. A browser check reads the CSV of the filtered list; the JSON shape is structural (the same projection before and after) |
| Low | The e2e table checks read the CVE id out of the cell's text, and the label became part of that text | Fixed: the state helper reads the first text node of the cell (the id), so every order and filter check reads the id alone; a new check reads the label and the `aria-label` of the same rows |
| Low | The label rule could have lived in several lists and drifted | Fixed: one function (`exploitTag`) and one pure rule (`hasExploitTag`) in `site/env-page/dom.js`; every list imports them, and the unit tests hold the rule (P2 and the other rows carry it, P1+ and unknown carry nothing, the aria suffix) |
| Low | `estimated` could have grown an "exploit" name | Checked and pinned: the facts builder and the brain never name it, and a unit test asserts it in both |
| Low | The five week-count checks (37) and the terms check (four terms) follow the fixture: the week's `first` gained the P2 row the task asks for in Latest | Updated with the fixture (38, five terms); the year's `first` and the loose mock files stand in step with the packed set, and the plot-click check reads `first[8]`, untouched by the append |
| Low (pre-existing, not from this task) | "nothing moves while the line comes and goes" fails: the mock snapshot (built 2026-12-22) is now over 48 hours old, so the stale-data banner shows for a moment on every load and moves the headline (72 px to 154 px) | Corrected by task 70: this was not the data's age only. A detached worktree at HEAD shows the same flash, so the failure predates task 69, but the flash is a real bug in `site/app.js`: `hideBanner`, the `onSuccess` of the first page, took the old-data notice away, so it showed for a moment and the headline moved. The mock's age (over 48 hours) only exposed it. Task 70 fixed the bug (the notice is a state now: it stands, and the headline moves down once) and gave the test server a build-date value, so the check no longer depends on the day it runs |

### Checks

- npm test: 511 tests, 493 pass, 0 fail, 18 skipped (the oracle- and export-gated ones). Node 24, Windows.
- npm run e2e: run.mjs 489 checks, 488 pass, 1 fail (the pre-existing "nothing moves" above); requests.mjs all
  checks pass ("requests: all checks passed"). The task's checks all pass: the label in every named place, the P1+
  and unknown rows without it, the panel line for P1+ and P2 and its absence for the row without the bit, the aria
  name, the terms entry, and no sideways scroll at 390 px (the layout list and the table both hold their width).
- The mock set: bit 512 on CVE-2022-0001 (P2), CVE-2023-22522 (P2) and CVE-2021-44228 (P1+); the P2 row appended to
  the week's and the year's `first` (first_total 38 and 539); `index.json` rehashed and renamed (the reader
  verifies the sha256, and a script over the packed set verified all 269 files after the patch).
- Not tested in Firefox or Safari.

## 1.0.0: every CVE opens, and what could be yours stays in sight, 2026-12-23

From the owner's try-out: CVEs could not be opened, the environment began without any, and the CVEs of a layout vanished
on the way into the drawing. A design review of every screen followed, with one test: CVEs by priority first, and the
reader's information only narrows them.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | "I run something like this" dropped all CVEs of the layout: a box without a product was never looked up, so the drawing said 0 | Fixed: such a box keeps the CVEs of the world that could be about it, hollow, in a group "Could be yours" that is never counted with the certain ones. Naming the product narrows it |
| High | A CVE was plain text on most screens | Fixed: one panel for a CVE, opened from every list, dot and card: what attackers can do, why it stands there, severity, chance, attacks, and the link to NVD |
| Medium | The empty environment showed no CVE | Fixed: the world's list stands beside the question |
| Medium | There was no way to start empty, and a press outside did not unselect | Fixed: "Start empty"; a press on free ground or Esc unselects |
| Medium | "Reach" added a mode without an answer of its own | Removed; the red lines of the drawing say the same |
| Low | Compare said "stand out" where the other screens say "fix first", and set the CVE in another type | Fixed |
| Low | The line under the headline said the number of CVEs twice after a load | Fixed |
| Open | Latest does not mark which rows are the reader's | Later, for the owner to decide: one list with a switch for its scope |

### Security

| Severity | Finding | Result |
|---|---|---|
| None | Everything in the panel is set as text; the one link goes to nvd.nist.gov with the CVE encoded, `noopener` | Checked: no HTML sink in the new files |
| None | Opening a CVE of the reader's own list loads a block of 1,000 CVEs, as before; no new request | Checked |

### Code

| Severity | Finding | Result |
|---|---|---|
| High | Compare: hovering a row built the whole list again (3,649 times in two seconds), so a real press of the mouse reached nothing. The browser checks pressed by script and never saw it | Fixed: hovering and focus draw only the mark in the picture; rows are buttons, the arrow keys walk them. A check now moves, presses and lets go with a real pointer |
| Medium | "Start empty" could add a second Internet to a drawing that already had one | Fixed |
| Medium | A failed load of the world's list was silent: no rows, no word | Fixed: the banner says so, with Retry |
| Medium | Esc in the panel also closed the card of the system behind it | Fixed, with a check |
| Medium | After the panel closed, the focus was lost when its row had been drawn again meanwhile (Compare, Your list) | Fixed: the row's successor gets it, with checks |
| Low | A system with one product NVD does not know lost its version field | Fixed: only a system without any product asks for the product first |
| Low | On windows around 1,000 px the drawing kept room for a list that is not shown there | Fixed |
| Low | The panel used CSS.escape, which the rest of the page avoids | Fixed: the page's own helper |

A code review by a developer who had not written the change found six of these; following them up found the first.

502 unit tests with real data and 491 browser checks pass.

## 1.0.0: the CVE leads its row, and an image is what its own name says, 2026-12-23

The owner looked at the first page and asked why the product is bold and the CVE slim. The page counts and ranks CVEs, so
the CVE now stands first in bold and the product beside it. The run-through on real data found the second part.

| Severity | Finding | Result |
|---|---|---|
| High (accuracy) | A compose image was matched by any word in its name: `gitlab-runner` was taken for GitLab, `postgres-exporter` for PostgreSQL, everything under `docker.elastic.co` for Docker. Its CVE list belonged to another program, and could look clean | Fixed: only the last part of the image name counts, with a short list of suffixes that name the same program (server, ce, alpine, ...). Anything else asks for its product. About 90 real image names tried |
| Medium (product) | The rows led with the product, and one product can stand there many times | Fixed: CVE first and bold, product beside it; on a phone the product takes the second line |
| Low (code) | An image followed by a comment kept a space at its end after task 62 | Fixed, with a test |
| None (security) | The image name is still read as text and never fetched | Checked |

497 unit tests with real data and 484 browser checks pass.

## 1.0.0: files from other people, and a page that protects itself, task 62, 2026-12-23

The findings of an independent security review of the page, each fixed and proven. A saved view no longer changes the
limits for good: its limits hold for that view only, are never written to localStorage, the page says so in a line
with "Use mine", the question before replacing names them, an empty page asks when they change, and Undo brings them
back. "Copy as text" guards every cell like the CSV does. The page carries the content policy of the dev server (minus
frame-ancestors, which only works as a header) and a no-referrer meta of its own, and a test keeps the two the same.
The compose reader walks a line once with quotes respected, so a long line of spaces or hash marks cannot freeze the
page. Saved drawings take only [A-Za-z0-9_.:-] ids and kinds, and every kind lookup is a Map or a hasOwn, so a
built-in member name is plain text. A packed data file is unpacked piece by piece and stopped at the cap. The foot
carries "Data and credits", the font licence stands beside the mock font, no machine path stands in the repo, and the
workflow actions are pinned by commit hash.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The limits line stands where the limits are (the results screen), so a view opened on an empty page shows its line only once a list is ranked | Accepted as the task says: the line stands beside the fields. The question at open already names the limits, and the line is set while the page is empty, so it is there when the results come |
| Low | "Use mine" re-scores the ranked list, but opening a view does not rank it by itself | Recorded: a view fills the list and the person ranks it, as before; "Use mine" is a change of the limits in place, so it rescores like a field edit does |
| Low | Editing one field while a view's limits stand saves both numbers as the person's own | Recorded as an interpretation of "saved as before": the fields are what the person sees and changes, and both are saved as the person's own, which ends the view's limits |
| Low | The credits are one collapsed part at the foot | Accepted: the task allows a details. The NVD notice stands as the README's "Data sources" has it, word for word |
| Low | An unknown kind gets the quiet line "The kind of X is not known: k" | Useful, not noise: the system still opens, shows the plain box, and the page asks for its product ("choose the product") as it does for any system without one |

### Security

| Severity | Finding | Result |
|---|---|---|
| High | A saved view wrote its limits to localStorage for good: every later list looked calmer, Undo did not bring the old limits back, and an empty page did not even ask | Fixed: the view's limits hold for that view only and are never written. The line "This view uses its own limits: CVSS from 9.0, EPSS from 50%. Use mine" stands while they differ from the person's own. The question names them. An empty page asks when the file changes them. Undo brings systems, list and limits back. The bad-value revert writes only when the limits are the person's own again. The browser checks prove localStorage stays empty across open, Undo, "Use mine" and the question, and that a field edit still saves |
| Medium | A saved drawing could name a built-in member (`constructor`, `toString`, `__proto__`) as id or kind, and bare lookups (PRODUCT_LOGOS[kind]) reached Object members | Fixed: ids and kinds take only [A-Za-z0-9_.:-], 1 to 64 characters; `__proto__` stays refused as an id; the logo lookups are `Object.hasOwn` (iconKindFor, logoForName); knowledge, graph and store already looked kinds up in Maps. A drawing with an unknown kind opens with the plain box icon and a note. Unit-tested |
| Medium | A packed data file was unpacked whole before its size was checked: a gzip bomb could fill the memory first | Fixed: maybeGunzip reads the stream piece by piece, cancels at the cap and fails there, as readCapped does for a plain body. Unit-tested with an endless stand-in stream (stopped within 5 pieces) and a real 5 MB bomb at a 1 KB cap |
| Medium | The compose comment regex (/\s+#.*$/) tried a match at every position of a line: a million spaces froze the page | Fixed: one walk of the line with quotes respected, as the task says. Unit tests: a line of a million spaces and a line of a million hash marks, each under 200 ms. The other expressions of the readers were walked: the comment-only test, the first-not-space search, the service key and depends_on regexes, and the version regex (measured on a million-character tag: linear). None is quadratic |
| Low | The page had no policy of its own: served from any other static host it ran without the content policy | Fixed: the dev server's policy (without frame-ancestors) as a meta tag first in the head, and a no-referrer meta. A unit test keeps the meta and the server policy the same; the browser run shows the worker starts, everything loads, and no console error stands |
| Low | "Copy as text" had no guard: a cell starting with = + - @ could start a formula in a spreadsheet | Fixed: every cell goes through the same guard as the CSV cell, and tabs and line breaks inside a cell become a space. Unit-tested |
| Low | The repo carried machine-local paths in comments | Fixed: they read <export folder> now, and the Chrome finder builds its candidates from the system's program folders. A test looks for drive paths in every text file of the repo |
| Low | The workflow named its actions by mutable tag | Fixed: actions/checkout and actions/setup-node are pinned by the commit hash of v4.4.0, from the two git ls-remote calls the task names, with the version in a comment |

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | The walk treats ASCII whitespace only as the space before a hash: the old regex also cut after a non-breaking space | Accepted: compose files are ASCII, and the walk respects quotes, which the old regex did not (it cut a # inside "…" when whitespace stood before it). Recorded |
| Low | maybeGunzip now gives partial bytes back when the stream breaks, instead of letting a raw stream error out | Improvement: the size and checksum checks refuse them with the short sentence, as every wrong file does |
| Low | A view that brings one limit only keeps the person's own for the other | Recorded: viewLimitsOf merges the file's numbers with the person's own, so a partial file changes only what it holds |
| Low | fromFile grew an optional knowledge argument | Backwards compatible; the knowledge is passed where it is at hand (the saved drawing after the environment loads, a file opened in the environment, a view opened), and the page's own example passes none. The old calls and tests stand |
| Low | The drive-path test walks the working tree instead of asking git | Recorded: .git, node_modules and the picture and packed files are skipped, so every tracked text file is watched, and a stray text file too. The dev server attack fixture builds its drive path at runtime, so no literal stands in the repo |
| Low | The browser checks could have added production hooks | None: they reuse the ?debug export hook that was already there |

### Checks

- `npm test`: 496 tests, 478 pass, 0 fail, 18 skipped on Windows with Node 24. The skips are the oracle and export
  tests that need the real export folder named, as they always were.
- `npm run e2e`: all checks pass, run.mjs and requests.mjs alike, in headless Chrome: the view limits (question, line,
  "Use mine", Undo, empty page), the page policy (meta first, the same as the server, no referrer, the worker and the
  ranking still run, no console error), and the old tour.
- The two `git ls-remote` calls of the task, for actions/checkout and actions/setup-node: v4.4.0 in both, pinned by
  commit hash.
- Not tested in Firefox or Safari. Linux, macOS and Node 22 run in CI only and have not run yet.

## 1.0.0: the page shows what the new answers say, task 64, 2026-12-23

Task 63 gave `update` and `near` their `own` and `own_urgent` counts and the product search its joined `also`
names, but the page did not show them. Now it does. `ownText` in `site/version-text.js` is the one place the
quiet second sentence is worked out: "No known CVEs of its own.", "It has 34 known CVEs of its own." (one when
the count is one), "It has 13 known CVEs of its own, 10 of them urgent." with the urgent part in the P1 colour,
and "No later version is in the data yet: look at the vendor's page." when a "later than" has no later version;
an `own` field that is not there says nothing. `ownSentence` in `site/env-page/dom.js` puts it on the page, and
it stands where `repairsText` stands: the fix list head and the drawing card. The environment and the compare
CSV carry the two counts as their last two columns, "CVEs in that version" and "Urgent in that version". A
product search hit of a joined group shows its other names as a quiet "also …" note under the name, at most two
and then "and N more", and nothing when the words are the name; the system made from the hit keeps the id of the
hit. The version field takes what a person types, "Build 11305" and "version 1.2" alike, and the drawing keeps it
as typed. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The own sentence could have stood as markup or as a bare number | Built as a quiet sentence beside the update, the urgent part in the P1 colour (`own-urgent`), in the fix list and the drawing card; seen at 1440 and 390, light and dark, on the real data |
| Low | The joined `also` note: when is a name "the same as the name" and left out | The note reads each other name as "Vendor Product", one word when the vendor and the product are the same ("sudo:sudo" reads "Sudo"), and leaves out a name whose words are the hit's own name; the sudo group of the real data then reads "also Todd Miller Sudo". Noted as an interpretation of "the words are the same as the name" |
| Low | ServiceDesk Plus `Build 11305` has no update advice on the real data | Recorded, not hidden: its "11305" is the patch level of 11.3 in the data, so the build types to "check by hand" rows and the page names the CVEs without a named update; the field and the drawing still keep "Build 11305" as typed |
| Low | The own sentence stands only where the repair count stands | As the task says ("wherever `repairsText` is shown"): the fix list head and the drawing card; a system with no update says nothing, as today |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The own counts, the joined names and the build number could have added a network ask | Checked: all of it is local work over the data files and the drawing; the e2e request tour still shows every ask a GET of the site or of a name of the set, with no typed word in an address |
| Low | The own sentence and the "also …" note could have reached the page as markup | Checked: both are built with `textContent` and `el()` (the repo rule), the urgent part is a span, not markup; no CVE list and no version is logged or sent anywhere |
| Low | The two new CSV columns could have carried a user's data into a shared file | Checked: they carry the own counts of the advised version only; the CSV quoting is unchanged (RFC 4180), and the export note still warns to share a view only with people who may know the systems |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The own text and its renderer could have been two sources of the same words | Fixed before the review: `ownText` (pure, in `version-text.js`) is the one place the words are worked out and `ownSentence` (dom.js) only puts them on the page; the unit tests read `ownText` |
| Low | `ownSentence` splits the sentence at its first ", " to colour the urgent part | Safe because `ownText` keeps the base free of commas (only the urgent clause adds one); the comment in both files says so, and a unit test pins the sentences |
| Low | `prettyName` and the capitalisation table lived in `page.js` (DOM-bound), so the joined-name note could not be tested | Fixed: both moved to the new pure `site/env-page/names.js`; `page.js` imports them and the note has unit tests (`tests/names.test.js`) |
| Low | The combobox could have changed the shape of every option for the "also …" note | Checked: only a hit that carries `also` gets the two-line shape; every other option is built exactly as before, and the e2e adds and keyboard walks still pass |
| Low | The version field's `inputMode="decimal"` kept a phone from typing "Build 11305" | Fixed: the hint is gone, the field is a plain text input and the drawing keeps what was typed (`setVersion` takes text, the saved file round-trips it) |

### Checks

- npm test: 474 tests, 456 pass, 0 fail, 18 skipped (the oracle- and export-gated ones). Node 24, Windows.
- npm run e2e: "e2e: all checks passed" then "requests: all checks passed" (the last lines of the run).
- npm run shots: written to `docs/screens/`.
- The four visible-element checks on the real data (`work/export4`, a throwaway script over CDP, not in the
  suites): OpenSSL `1.0.1f` "It has 2 known CVEs of its own, 1 of them urgent."; PostgreSQL `13.4` "No known
  CVEs of its own."; BIND `9.20.0` "No later version is in the data yet: look at the vendor's page."; the
  "sudo" search "also Todd Miller Sudo". ServiceDesk Plus `Build 11305` keeps the build as typed and says the
  CVEs without a named update. The pages were looked at at 1440 px and 390 px, light and dark: no sideways
  scroll, the urgent part in the P1 colour in both themes.
- Not tested in Firefox or Safari.

### Maintainer check

- Added: two lasting browser checks, the sentence beside every advised update and the other names of a joined
  product (the developer had checked them in a script that is not kept). All 464 browser checks pass.
- Looked at on data built today: the example and nine systems of the accuracy review, light, dark and phone.

## 1.0.0: the Fix queue is out of the page, task 65, 2026-12-22

The owner wants the demo simple, so on main the Fix queue goes away completely: the menu link,
`#queue-view` in `site/index.html`, `site/queue/` and everything `site/app.js` holds for it (the
imports, the title, `queuePage`, the export branch, the render calls). Nothing is built in its
place. The pieces others still used moved to `site/words.js` (`specialReason`, read by the
compare and by the environment's fix list, and `OFFLINE_LINE`, read by the compare and the
environment), with their test in `tests/words-module.test.js`. An old `#queue` bookmark opens
Your environment (`parseHash` in `site/latest/model.js`), and a saved view file with the view
`queue` opens as Your environment and loses nothing it holds (`KNOWN_VIEWS` in
`site/viewfile.js` no longer knows it, and the reader falls back as it does for any unknown
view); both are proven in the unit tests and in the e2e run. The queue's styles are gone; the
`.q-choose*` rules stay, because `site/version-choice.js` builds them and the map card's "Fix"
opens that choice. The menu is now Latest, Your environment, Compare, Your list, and the phone
row holds the four. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | The queue's patch budget line ("I can patch N", the line between the rows) and the headline that answers it ("Patch N systems first", what is gone, what has no fix) had no home elsewhere | Per the task, nothing is built in its place. The environment still shows, per system, the advised update, what it repairs and the deadline ("What to fix first": `fix-head-update`, `fix-head-deadline`), and the map card's Fix sets the version; the e2e checks the repairs wording in the environment's lists (48-6) and the map card (its own check) |
| Low | The queue's "Check by hand" part (one row per system with a P1+ or P1 to check, with "Open") is gone | The same CVEs stay where the environment and the compare already show them: the environment's "Check by hand" group with its counts (60-1, 60-2, 60-7) and the compare's hollow rows and key entry (60-5, 60-6). The "Open" jump from a hand row to the system's row in the environment could only be done in the queue; it is listed in the report and not built |
| Low | The queue's own exports (the queue CSV, "Copy as text" of the queue) are gone | The environment's CSV and Copy as text carry the same rows, with the hand rows and their certain column (18, 60-1); the queue's export held nothing distinct beyond it, so nothing is lost |
| Low | The bar per row (the square root width), the Done with its undo in the row, the patched line and the phone-sticky handle were the queue's own | Gone with it, as the task says; the environment keeps its own undo for every change (the effect line with Undo, 20-1, 20-4) and its version fields in the lists, and the map card's Fix opens the version choice |
| Low | The description and the view titles spoke of the queue | The meta description now names the four views and no queue; the e2e 48-1 checks the title of each of the four views and that the description holds no "queue" |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The new module and the redirects could have added a network ask or an open redirect | Checked: `site/words.js` is pure text over one constant of `site/local/errors.js`; the `#queue` redirect maps to an internal view, never to a URL; the e2e request tour still shows every ask a GET of the site or of a name of the set, and the menu check shows no ask of a queue file |
| Low | An old queue view file could smuggle a view name the page does not know | Checked: `readViewFile` keeps its strict reads (size, mark, version); the view falls back to 'environment' and the environment, cves, options and counts are read as before under the same limits; the unit test proves nothing is lost |
| Low | Removing code could have left the CVE lists or the drawing logged or sent out | Checked: no logging is added, the repo rule holds (data reaches the page as text, nothing leaves the browser), and the request tour shows no typed word in an address |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | `site/env-page/fixes.js` held a byte-identical private copy of `specialReason` whose comment tied it to the queue; two sources of the same words would drift | Fixed: `fixes.js` imports `specialReason` from `site/words.js` and the copy is gone; the words have one source and one test |
| Low | `ctx.openRow` in `site/env-page/systems.js` had its only caller in the queue | Removed by the maintainer: nothing calls it. Unit tests with the real data 466 pass, 0 skipped; 462 browser checks pass |
| Low | The `.q-choose*` styles carry the queue's name but are built by `site/version-choice.js`, which the map card's "Fix" opens | Kept, with the comment corrected to name the map card. Every other `q-` class and `queue-` rule was searched in `site/` before removal and only the queue used it |
| Low | The e2e checks that used the queue as a place to look at shared things (titles, offline line, repairs wording, empty state, phone widths, logo x) could have been dropped with it | Moved, not dropped: the titles and the description in 48-1, the offline line stays in the environment and the compare (19-4), the repairs wording in the environment's lists (48-6), the empty state in the compare (48-7), the logo x and the outer margin over the four views (E13b, 16). The queue-only checks (rows, bar, line, Done, hand part, slider, handle) are removed and listed in the report |
| Low | The word "queue" stays in `site/env/brain.js`, `graph.js`, `files.js` and in `drawQueued` in `site/app.js` | Kept on purpose: the first are the algorithm's traversal queues and the last is the redraw batching flag; the task names them as the ordinary word of the algorithm |

### Checks

- npm test: 466 tests, 448 pass, 0 fail, 18 skipped (the oracle- and export-gated ones). Node 24, Windows.
- npm run e2e: run.mjs 445 checks, all passed ("e2e: all checks passed"); requests.mjs 17 checks, all
  passed ("requests: all checks passed").
- npm run shots: rewritten to `docs/screens/`; the six `queue-*.webp` are deleted with the view. The
  four views were looked at in light and dark at 1440 and 390 (the list at 1360 and its phone shot).
- Menu check (throwaway script, not in the suites): the four links in order; each opens by press and
  by keyboard Enter; Tab walks the row; no console errors; no ask of a queue file.
- `site/` searched for "queue": the hits left are the `#queue` redirect in `latest/model.js`, its note
  in `viewfile.js`, the `queue` variables of the algorithm in `env/brain.js`, `graph.js` and
  `files.js`, and `drawQueued` in `app.js`; each is explained in the report.

## 1.0.0: the browser answers like the library again, task 63, 2026-12-22

The browser had the library's old version rules, so it said "not affected" to people who were affected: a
version in another numbering (a build number such as ServiceDesk Plus `11305` against a small version, a year
against an old small one) read as a wrong "no". The new rules are ported from the Python reference into
`site/local/`: `compare_versions` letter case, `normalize_version` build and version words, `other_numbering`,
`answer_version`, `foreign_numbering`, `same_walk_line`, `fixed_in_line` and `judge` with `_limit`
(`versions.js`); the joined products of the environment file, the widening, the capped `see` and the group
names that are never unknown (`lookup.js`, `worker.js`); the update advice with `own` and `own_urgent` and the
leave-the-line step (`repairs.js`); the joined product-name search (`product-names.js`); and
`updateNearFromRows` follows the new rules. Every answer text goes through `answerVersion`. Proven against the
recorded library answers of the real export (`work/oracle3`, `work/export3`): all files agree field by field,
also the order. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| High | The page said "not affected" to affected people: ServiceDesk Plus build `11305` and Sudo (Todd Miller) `1.8.31` (the task's two examples) read a wrong "no" under the old rules | Fixed: `judge` keeps a version in another numbering a "maybe" (reason `version`), never a wrong "no", unless the row's update is exactly the text typed. Both cases stand in `lookup-review.json` (the ServiceDesk `11305` system and three sudo `1.8.31` systems) and agree with the library field by field |
| Low | The review oracle holds 69 systems, the task text says 80 | Reported: the file `work/oracle3/lookup-review.json` holds 69 systems in 69 parts, counted from the file; the task's "80" is the text, the file is the record. The walk file holds the 522 systems the task names |
| Low | A version in another numbering used to be a "no" even when the data cannot decide it | Fixed: `other_numbering` in `judge` and in `_limit`; a year typed against an old small one stays a "no" (years follow small numbers), a build number typed against the version it is a build of becomes a "maybe". Hand-written rows prove both directions |
| Low | The joined products were not read, so a `same` group's rows and a `see` group's capped "maybe" were missing | Fixed: the groups of `environment.joined` widen the products before anything is judged, the limit counts the ones asked for, a `see` row only makes a "maybe" for a CVE the other products do not name, and a group name with no rows is skipped, not unknown. A malformed file is an error with a sentence |
| Low | `update` and `near` carried no `own` and `own_urgent`, and the advice never left an attacked line | Fixed: the repair pipeline walks the answer to the newest version of its line, counts the products' own CVEs at it, and with a score table leaves the line when the advice is attacked there (`own_urgent` above 0); without a table `own_urgent` is null and the step is skipped, as the library does |
| Low | The answer texts carried the compared version forms | Fixed: `update`, `near`, `fixed_in`, `last_affected` and `version_example` go through `answerVersion`; `updateNearFromRows` keeps the raw stored texts, as `cases.json` records them |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The new rules could have added a network ask | Checked: all of it is local work over the data files; the e2e request tour still shows all 89 asks are GETs of the site or of names of the set, with no typed word in any address |
| Low | A malformed or hostile `joined` file could steer the answer | Checked: `parseJoined` validates strictly (a group without an id, an id used twice, a `same` that is not a list, a `cves` that is not a number, and eight more shapes are refused with a sentence); a set without `joined` reads as today |
| Low | The joined `also` names and the version texts could reach the page as markup | Checked: every answer is built as text and set with textContent (the repo rule); the new code adds no markup and no logging, and no CVE list is written anywhere |
| Low | The product search could be abused with a huge query now that groups merge | Checked: the worker's 2 to 64 character guard on the query is kept (the API's, tested in `local-worker.test.js`); the joined merge does not widen it |
| Low | The repair pipeline could run away on a large product | Checked: the candidates come from the rows of the products; measured on the largest product (`linux:linux_kernel` 5.15) the answer runs in 449.6 ms first and 390.5 ms second, under the 3 s target, and the 13 systems in 237.9 ms, under 1 s |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The first `otherNumbering` test had the direction backwards (it asserted `otherNumbering('0.77', '2023.1')` false) | Fixed: re-reading the Python code showed a small version typed against a year numbering is in it (true) and a year typed against an old small one is not (false); the test now asserts both, and the code was right |
| Medium | The old `judge` applied the "just past" (`above`) adjustment to `fixed_in` and `last_affected` | Fixed: the library reads these two from the text and the end only (the `past` reading moves the range limits alone) and drops them when the verdict is no; the adjustment only differed when a past candidate landed exactly on an inclusive end, and that case is always outside, so it was unobservable; removed to match the code |
| Low | `better` looks asymmetric enough that a clean port would "fix" it | Kept: when a maybe reason decides, the winner keeps its own fix; otherwise the smaller `fixed_in` wins, so `better(a, b).fixed_in` can be b's while the verdict and the reason are a's. Ported as the library has it; the oracle agrees |
| Low | `openAt` (the fast count) had to stay exact under the new rules its shortcuts know nothing of | Fixed: a candidate in another numbering than the limit is judged one by one; a random test compares `openAt` with judging every candidate by hand, with odd versions, other numberings and mixed letter case among them |
| Low | The rejected CVEs are skipped before judging, the library judges them and leaves them out of the answer | Checked equivalent: a rejected CVE never stands in any list and the per-CVE judging is independent, so the answer is the same; `allRows` and `allTexts` keep the rejected rows, as the library's texts do |
| Low | `ownScorer` skips a CVE with no row in the score table | Checked: the library builds an unscored result for it, which is never P1+ or P1; both never count it as urgent, and the oracle `own_urgent` counts agree field by field |
| Low | The `same_version_line` guard inside `_named_more_precisely` looked redundant | Checked: `begins_whole(field, other)` already puts the two in the same line (the same tokenizer, and the line width never passes the field's token count), so the guard never changes the result; kept as the library has it |
| Low | `repairs.js` ended in a CRLF against `.gitattributes` `eol=lf` | Fixed: normalized to LF (whitespace only, no behaviour) |

### Checks

- npm test without the variables: 489 tests, 471 pass, 0 fail, 18 skipped (the oracle- and export-gated
  ones). Node 24, Windows.
- npm test with `CVEQUE_ORACLE` and `CVEQUE_EXPORT` set to `work/oracle3` and `work/export3`: 489 tests,
  489 pass, 0 fail, 0 skipped. The agreement, field by field with the order: score-default.json 4,952 rows,
  score-custom.json 1,500 rows, lookup.json 363 systems, lookup-custom.json 103 systems and 10,104 results,
  lookup-multi.json 400 systems, lookup-review.json 69 systems, lookup-review-custom.json, lookup-walk.json
  522 systems, versions.json (every pair and text), fuzz-judge.json (every real row) and products.json (the
  search with the order). No mismatch.
- npm run e2e: "e2e: all checks passed" then "requests: all checks passed" (the last line of the run); the
  tour made 89 asks, 27 of them of the data, all GETs, no typed word in an address, no console errors.
- Three rules broken on purpose, one after the other, in a copy of the repo: (1) `judge`'s exact
  `other_numbering` branch removed, 2 version tests and 7 of the 8 oracle-lookup tests fail; (2) `openAt`'s
  other-numbering scan removed, the hand-written openAt test fails (`[1, 0, 0, 0]` against `[1, 1, 0, 0]`);
  (3) the `see` cap removed, the hand-written see test and the two oracle review files fail. The copy was
  removed after.
- Speed (node, the real export3, the same script before and after): the table below; both targets met.

| Measurement | Before, first / second | After, first / second | Target |
|---|---|---|---|
| Tomcat 9.0.80 (one system) | 60.3 / 7.6 ms | 67.0 / 9.4 ms | - |
| Chrome 114.0.5735.110 (one system) | 54.2 / 27.9 ms | 73.7 / 49.1 ms | - |
| linux:linux_kernel 5.15 (largest product) | 319.2 / 204.5 ms | 449.6 / 390.5 ms | under 3000 ms first: met |
| 13 systems at once (the mock example) | 191.6 / 30.6 ms | 237.9 / 58.8 ms | under 1000 ms first: met |

The new rules do more work (the other-numbering scan in the judge and in `openAt`), so the answers are a
little slower, but every target is met with room. The kernel's "maybe" count went from 685 to 686: the new
rule moves one kernel CVE from a wrong "no" to a "maybe", the fix for the largest product.

- Not tested in Firefox or Safari.

### Maintainer check

- 1,300 new random systems (another seed, joined and unrelated products, altered versions, other thresholds) were
  asked of the library and of the browser: every field of every system and the ranked results agree, 260,288 CVE
  verdicts, no difference. The slowest request (6 large systems at once) took 1.5 seconds.
- npm test with the real data: 489 pass, 0 fail, 0 skipped. npm run e2e: all checks passed.

## 1.0.0: no CVE is lost, and small untruths, task 61, 2026-12-22

An independent review tried the page with real use and found seven things; all are fixed. The CVE ID scan now
reads every dash form (U+2010 to U+2015, the minus sign, the small em dash, the small hyphen, the fullwidth
hyphen), drops the soft hyphen and the zero width space, and reads a space, an underscore or a line break for
the dash alike ("CVE-2021-45046", "CVE 2021 45046", "CVE_2021_45046", "CVE-2021-" with a line break before the
digits), so no CVE a user gives is lost. Everything that starts with "CVE" and has a digit near it but is no
valid id goes into "not recognised", so the numbers add up; the scan is one pass with bounded separators, and
10 MB of text is read in about a tenth of a second. A file without IDs now shows its message and clears the
old result (the task's first choice), and a package list (a lock file, a CycloneDX or SPDX SBOM, told by its
name or its marks) gets its own answer on both the list page and the environment. The Compare CSV builds its
rows from the same store findings as the environment export, through one pure module (`site/export.js`), and
both files are equal row by row for the same drawing. The number sentences follow the number ("1 CVE can wait
longer", "1 is not rated yet", "1 new CVE"), the saved file names carry the reader's local day, and the note
belongs to the last change only: `setDrawing` clears the note banner and the note-bearing call sites set the
drawing before they show a note. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | Item 2 gives two choices ("show the message and clear the old result" or name the old one); the task says choose the first | The first is built: `noIdsAnswer` clears the rows, summary, invalid and source label, re-renders and shows the message on the start screen; the e2e check 61-2 reads the old headline gone and the row count 0 after a plain file is dropped |
| Low | Item 6 says "Save" (the environment) and "Save view" write "the same name", then names two different names; the two buttons save different things | Interpretation, noted as a departure: the environment's Save writes the saved environment file (`cveque-environment-<local day>.json`, the new `saveEnvironment`), "Save view" keeps the view file (`cveque-view-<local day>.json`); both carry the local day |
| Low | Item 5: "1 of 2 attacked CVEs are gone" and "N of the M are in libraries" stay plural at 1 | Kept: the counted group reads as plural (notional agreement), and the constructions are pinned by the queue-model and latest-model tests; the task's own examples ("1 CVE are gone", "added to your systems..") are fixed |
| Low | The range rule of "CVE-2021-44228/45046": what counts as "the rest" | The digit run that follows a valid id behind an immediate "-" or "/" is listed as not recognised ("45046"); a space after the id breaks the link, so table columns do not raise false "not recognised" |
| Low | The package check must not pre-empt a file that holds IDs | Fixed before the review: the package answer stands only when the scan finds no CVE IDs; a list with IDs is always ranked, and the e2e request tour's `scan.txt` still ranks |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The new scan and the package check could have added a network ask or a quadratic pass | Checked: both are local work, one pass with bounded separators and a lookahead start regex; the e2e request tour still shows all 89 asks are GETs of the site or of names of the set, with no typed word in any address |
| Low | The file answers and the package note could have carried file content as markup | Checked: every answer is a constant or built with textContent, the package note is one constant string (`PACKAGE_LIST_NOTE`), and the package check reads only the first 8192 characters; no file text reaches innerHTML |
| Low | The saved file names could have carried user data | Checked: the name is a constant prefix and the reader's local date parts only; no file content and no system name goes into it |
| Low | `noIdsAnswer` could have left the old result standing beside the message | Checked: the rows, summary, invalid and source label are cleared before `renderAll`, and the e2e check reads the headline and the row count after the drop |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The first implementation looked for "C" and "c" with `indexOf` per chunk: O(n^2) on long runs, and a 10 MB perf test hung (the process was killed) | Fixed: `CVE_START_RE` (`/C(?=[Vv][Ee])/g`) finds the starts natively; measured after the fix: 10 MB of "CVE-" runs in about 100 ms, 10 M en dashes in about 426 ms, 10 MB of ids in about 101 ms, malformed text in about 116 ms |
| Medium | The malformed hold-back first used the trimmed end of the run, so a "CVE 2021 " at a chunk end was dropped instead of held (the next chunk completes it into an id) | Fixed: the hold-back uses the untrimmed run end; the unit test pins the case ("CVE-21-12" + "34 done") |
| Low | `findingsTable` lived in `app.js` (DOM-bound), so the item 4 row-equality test could not import it | Fixed: `FINDINGS_HEADER`, `deadlineReason`, `certainText` and `findingsTable` moved to the new pure `site/export.js`; `tests/export-rows.test.js` compares both exports row by row for the same drawing, and the hand rows stay out and the priority filter holds, as before |
| Low | The note banner was set before `store.change` at four call sites, so an old note could stand after a new change (item 7) | Fixed: `setDrawing` clears the note banner; compose, the saved environment, the example and start again set the drawing first, then show the note and render; `env-undo` clears it too; the e2e check 61-7 reads the old note gone after a saved file is opened |
| Low | `noIdsAnswer` kept an unused `file` parameter after the package check moved into `scanReportFile` | Fixed: removed; the callers pass the note and the malformed list only |

### Checks

- npm test: 461 tests, 447 pass, 0 fail, 14 skipped (the export- and oracle-gated ones) without the
  environment; the 14 need data from another repo and were not run. Node 24, Windows.
- npm run e2e: "e2e: all checks passed" then "requests: all checks passed" (the last line of the run).
- The scan speed was measured on 10 MB inputs, as the task asks (the numbers are in the Code table).
- Not tested in Firefox or Safari.

### Maintainer check

- Fixed (Medium): "CVE:2021-44228" and an id with fullwidth digits were in no list at all, and "CVE2021-44228"
  was only "not recognised". All three are read as ids now; "CVE202144228" stays in "not recognised".
- Fixed (Medium): the Compare draws the rows to check by hand, but its CSV left them out without a word. The
  file now holds every row the picture shows, with the reason in the "Certain" column, as in the environment.
- 35 spellings tried by hand. npm test with the real data: 462 pass, 0 fail, 0 skipped. npm run e2e: 493 checks
  pass, and the request proof.

## 1.0.0: a CVE to check by hand keeps its priority, task 60, 2026-12-22

A maybe (a CVE whose affected status the data cannot settle) used to lose everything at the "check by hand" list:
"Unscored", "fix within 14 days", even when it is attacked and due in 3 days, and a system whose CVEs are all
maybes said "Not affected by the CVEs we know." Now a maybe keeps the result of the lookup, its real priority,
deadline and attacked state, everywhere: the headline ("Check 8 attacked CVEs by hand" when the certain ones do
not lead), the line under it ("74 CVEs to check. 8 of them are attacked."), the counters (the "check by hand"
chip with the P1+ sign and its number of attacked ones), the drawing (the "?" badge in the P1+ colour, the true
name for screen readers), the lists (ten rows and "Show N more", the system's name, the real sign and deadline),
the fix queue (a "Check by hand" part under the rows, one row per system with a P1+ or P1 to check, and the
headline "Check 1 system by hand." when no certain row stands), the compare (hollow points, "check by hand" in
the key and the list) and the exports (the queue CSV and text carry the hand rows with "check by hand" in the
certain column; the environment export keeps the columns it has carried). The store keeps `state.unsure` in the
same order as the findings with its `why`, the summary counts the hand by priority and the systems, and
`whatWouldHelp` counts the certain CVEs only. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The task's example says 77 CVEs to check for Ivanti Connect Secure 22.7R2.3; the current export gives 74, eight of them attacked | Checked offline: the lookup judges the 133 CVEs of the product with judge/better, 0 affected, 74 maybe, CVE-2025-0282 among them; the page shows exactly those. The task's number is from an earlier data build, not from the code |
| Low | A tile with both a certain P1+ and attacked ones to check names only the certain ones ("3 to fix first"); the attacked ones are not in the tile name | Kept: the certain leads the name, and the attacked ones stand on the "?" badge, the chip, the line, the hand list and the card, so they are never silent on the page |
| Low | The queue "Check by hand" part shows only the systems with a P1+ or P1 to check (task item 7), so its title counts those systems' CVEs (10 for the example) while the environment says 26 to check | Per the task: the other hand CVEs stand on systems without a P1+ or P1 to check and have no queue row; the environment list and the exports carry all of them |
| Low | The queue subline runs the system name into the sentence ("6 attacked CVEs have no fix yetExchange Server.") | Pre-existing at HEAD: the noFix link rendering is unchanged by this task; noted, out of scope |
| Low | Windows Server 2022 without a version has 33 certain CVEs (rows with no version constraint), so its line uses the "N CVEs in your systems" form, not the "version missing" form | The form follows the rule: the "version missing" clause stands when nothing is certain; every hand row says "Depends on your exact version" |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The hand rows carry the system name and version into the exports, as the certain rows always did | Checked: no new leak; the export note still warns to share the view only with people who may know the systems |
| Low | The hand parts could have added a network ask | Checked: they are computed from the data files in the browser; the e2e request tour still shows every ask is a GET of the site or of a name of the set, with no typed word in any address |
| Low | The hand rows could have reached the page as markup | Checked: every hand text goes through textContent; the CSV cells go through the same quoting (RFC 4180, a leading apostrophe for a cell that starts with = + - @ tab or CR) |
| Low | The "check by hand" and the reason words could have carried user data | Checked: they are constants in the code; the why words are "platform", "update" and "version" |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The store threw the maybe result away (`unknownFinding(system, cve, null)`), so a maybe lost its priority and facts | Fixed: `findingOf` uses the result's real priority and facts, `unknownFinding` stays for a result that is really not there; unit tests cover a maybe with a result, without one, attacked and mixed |
| Medium | The line's CVE count and the counters' sum could differ (the task's "5,121 against 5,123") | Fixed: `summary.cves` counts the findings per system and the line reads the same number; the example shows 866 = 14 + 25 + 395 + 1 + 431 |
| Medium | "Not affected by the CVEs we know." could fire while a system waits, failed or is unknown | Fixed: it stands only when nothing is to check by hand and no system is waiting, failed, too_many, unknown_product or no_product (the task names waiting, failed or unknown; the other two are "not checked" too, a departure noted in the report) |
| Low | The longer effect line pushed the Undo button to a second line and grew the head, breaking "at 1366x768 the whole dock is in the window" and the tile-name overlap check | Fixed: the line keeps the text and the Undo on one line (`flex-wrap: nowrap`, the button does not shrink); the head stays 114 px and the dock fits at 1366x768 |
| Low | The hand list showed every row (more than a thousand) | Fixed: ten rows and then "Show N more", with the system's name and the real sign in each row |
| Low | The queue CSV e2e check read a field the export does not return (`rows`) | Fixed: the check counts the CSV lines against the count |
| Low | The environment export's certain column carries the reason word ("update") for the hand rows, not "check by hand" | Kept: it has carried the reason since the earlier task (its e2e comment "certain is the reason"); the task says to look at what is there and keep the columns; the queue export (new here) carries "check by hand" literally. Noted as a departure |

### Checks

- npm test: 433 tests, 419 pass, 0 fail, 14 skipped (the export- and oracle-gated ones) without the
  environment; 433 tests, 433 pass, 0 fail, 0 skipped with `CVEQUE_EXPORT` and `CVEQUE_ORACLE` set. Node 24,
  Windows.
- npm run e2e: "e2e: all checks passed" then "requests: all checks passed" (the last line of the run).
- npm run shots: written to docs/screens/.
- The four full-data runs (Ivanti Connect Secure 22.7R2.3, Exchange Server 2019, Windows Server 2022 without a
  version, the example) recorded: headline, line, counters, queue and compare of each, and the pages looked at
  at 1440 px and 390 px, light and dark, from shots in a temp folder.
- Not tested in Firefox or Safari.

### Maintainer check

Tried on the full data with Ivanti Connect Secure 22.7R2.3 (77 to check, 8 attacked), Exchange Server 2019, Jenkins 2.588 and the example. Found and fixed:

| Severity | Finding | Result |
|---|---|---|
| High | The fix queue said "all N attacked CVEs are gone" when nothing was attacked, only severe and likely | Fixed: "attacked" is said for P1+ only, else "urgent" |
| Medium | The compare said "77 to check by hand stand out" with 8 urgent ones among them | Fixed: it counts the urgent ones |
| Medium | "Patch these 0 systems first.", "0 attacked CVEs may apply.", "Patch 1 system no named update repairs ..." | Fixed: "Nothing to patch.", the urgent ones are named, "No named update repairs the attacked CVEs yet." |
| Medium | The example said "866 CVEs in your systems" and "865 CVEs are new" beside it | Fixed: the words about a change count a CVE on each system, as the counters do |
| Low | The handle of the queue was cut off at the right edge with one system; the longer chip pushed the view buttons to a second row at 1440 px | Fixed |
| Low | "1 are due", "1 CVEs", "1 attacked ones", a missing space before the systems without a fix | Fixed |

Again after this: 434 unit tests with real data, all 482 browser checks.

## 1.0.0: the words say what is true now, task 53, 2026-12-22

The page works everything out in the browser and loads only public data
files, but many texts still said things are sent to a server. The footer's one
sentence is now "Your list, your systems and your searches stay in this
browser. The page only loads public data files." (`site/privacy.js`), the two
start-screen lines say "Your systems stay in this browser." and "Reports are
read in your browser and stay there." (`site/index.html`), and the "How it
ranks" help adds the honest rest: "The host of this page sees which of 256
product files and which blocks of 1,000 CVEs are loaded, never which product,
version or CVE." The README is rebuilt for someone new (try it, run it for
real with the measured sizes, the dev modes, the tests, the layout), the
contract file says at its top that it describes the local module
`site/local.js`, SECURITY.md names the worker, the reading of the files and
the dev server as in scope, and `tests/words.test.js` watches the old
sentences ("sent to the server", "are sent", "/api/v1") out of `site/` and
`README.md`. Comments that carried the old model were rewritten; comments
that explain history were removed. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The honest rest sits only in the "How it ranks" panel of the start screen; the results screen explains the ranking too but has no such title | Named: the task says "the 'How it ranks' help or the footer's details, whichever is there"; the start screen is where the page explains itself before use, and the footer carries the one sentence everywhere |
| Low | "No account, no API key." on the start screen holds the word "API" | Kept: it is true now (the page needs no account and no key at all), and the sweep asks for what is true, not for the word gone |
| Low | The boot branch for `health.refreshing` ("The first data download is running.") can never fire: the local worker always answers `refreshing: false` | Named: it is the contract shape of the answer and costs nothing; removing it is a code change, not a word, and stays out of this task |
| Low | The footer sentence wraps to three lines at 390 px | Checked in the shots at 1440 and 390, light and dark: it reads, no overlap, no sideways scroll |

### Security

| Severity | Finding | Result |
|---|---|---|
| Medium | The honest rest promises the host never sees which product, version or CVE; a wrong promise is worse than none | Checked: the worker asks only for index.json and names from it (the reader refuses paths, queries and fragments), and the request proof of the e2e run shows the 88 asks of its tour are all GETs of the site or of names of the set, with no typed word in any address; the 256 product files (`p/`) and the blocks of 1,000 CVEs (`c/`, 452 of them in the full set) were counted in the export, so the sentence is exact |
| Low | The words test could miss a text file (a svg, the license text) or pass a binary | Checked: it walks every `.js`, `.html`, `.css`, `.txt` and `.svg` under `site/` plus `README.md`; the binaries (png, woff2) hold no text; it passed on the rewritten tree and its phrases are the five places the sweep found in the old tree |
| Low | SECURITY.md still put "the API server itself" out of scope and the page's leak clause pointed at an API that is gone | Fixed: in scope is now the worker and the reading of the files, the page and the dev server; out of scope is the library that makes the data (CVEQue-lib) |
| Low | The new help line is static text; it could have been read as carrying data | Checked: one constant string in `index.html`, set as text, no data of the reader in it |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The README numbers could have been copied from the old text instead of measured | Fixed: measured, not copied. The packed 4.0 MB is the gzip sum of `scores.bin`, `names.bin`, `names.txt`, `weakness.bin` and `kev.json` (4,017,411 bytes); the unpacked size of those five files is 14,754,380 bytes (about 14.1 MiB) in the full export (451,456 CVEs); the mock set is 1,528 CVEs, read from `mock/data.json.gz`; the CSP policy is copied from `dev.mjs` |
| Medium | The comment of `site/latest/model.js` said the server cuts descriptions at 330 characters; the files do not (the mock holds up to 1,000, cut mid-word) | Fixed: the comment now says the data can hold a description cut in the middle of a word and that the page ends a long one at a word with an ellipsis |
| Low | Rewritten comments could have drifted from the code they name | Checked: every one names what the code does today (the worker, the data address, the contract), and the unit tests of the local module pass unchanged |
| Low | The new test could fail on a false positive (a word inside another word) | Checked: the phrases are three exact strings; a sweep of `site/` with the case-insensitive form found no variant beyond the five rewritten places |

### Checks

- npm test: 422 tests, 408 pass, 0 fail, 14 skipped (the export- and oracle-gated ones) without the environment; 422 tests, 422 pass, 0 fail, 0 skipped with `CVEQUE_EXPORT` and `CVEQUE_ORACLE` set. Node 24, Windows.
- npm run e2e: run twice, both times "e2e: all checks passed" then "requests: all checks passed" (the last line of the run).
- npm run shots: written to docs/screens/.
- The footer, the "How it ranks" help and the start pages were looked at at 1440 and 390, light and dark, from shots of my own in a temp folder (the repo's shots take the start screen at 1360): the one sentence, the honest rest and the two start lines read in both themes and widths, no overlap and no sideways scroll; the environment empty page at 390 shows "Your systems stay in this browser." and the footer.
- Not tested in Firefox or Safari.

### Maintainer check

The table above describes the state the developer handed over; these points were changed after it.

| Severity | Finding | Result |
|---|---|---|
| High | The README told people to put `data/` in the wrong place, so a hosted copy would have loaded nothing | Fixed: serve the content of `site/`, with the data at `/data/` beside `index.html` |
| Medium | "never which product, version or CVE" promised too much: the 256 product files and the blocks of 1,000 CVEs hint at what someone looks at (security review of the beta) | Fixed: the help says that the host can see these files and that this is a hint, and that the list, the versions and the searches never reach it. The README gives advice on logs for whoever hosts it |
| Low | The README named only some of the keys kept in the browser's storage, and opened with an old picture | Fixed: all four keys, the five views and a picture of the first page |

Unit tests with real data after these changes: 422 passed. The browser checks: all 450 passed.

## 1.0.0: the one load shows itself, task 55, 2026-12-22

The first list or the first lookup of a visit loads a few large files from
`/data/`, and on a slow line the page stood still without a word. Now the
worker adds up the files it loads at this moment and tells the sum at most
every 100 ms (`site/local/worker.js`), the page client hands those messages to
the listeners of `onProgress` (`site/local.js`), and one small module
(`site/load-bar.js`) shows the one load: a 3 px line at the lower edge of the
header that fills from left to right, the words "Loading the CVE table, once
per visit" in the date slot, and a `role="status"` line that says it once and
"Loaded." once. Nothing shows for a load shorter than 500 ms; the line goes
away 200 ms after the last file and at once when a load fails. The sentence of
a failed load is now the one constant "The data files could not be loaded. Try
again." (`site/local/errors.js`), named by the worker's wire, the page client
and the offline line of the environment, the queue and the compare. Developer
self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | On a quick server the line never shows, so a visitor on a fast line sees no sign of the load | Named: the task's word, "nothing shows for loads shorter than 500 ms"; the end-to-end check watches a quick server through the first visit and the first list and the line never shows |
| Low | The offline line now repeats the "Try again" of the button under it | Accepted: the task names the one sentence for every failed load of the data, and the privacy word ("Your systems are safe in this browser.") is left alone for the next task; the redundancy is the price of the one constant |
| Low | While the index loads, which the index does not name, the line stands at 0 % with no size to show | Named: the wait runs from the first load of the visit and the index is a file of it; on a slow line the pieces of the big files follow and the fill moves, as the slow-mock check shows (0 then 100) |
| Low | A load shorter than 500 ms says nothing to a screen reader either | Named: nothing shows for a short load, the task's word; the load is imperceptible, and the status line speaks for every load the line stands for |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The progress rides the worker's message channel, next to the answers of the asks | Checked: the progress messages carry no id and the listener branch goes before the waiting-call lookup; the unit test shows an answer is not disturbed, even when a progress message carries the id of a waiting call; the listener is the page's own and it takes itself away |
| Low | The numbers the bar paints come from the worker | Checked: the module drops a shape it cannot read (not finite, below zero) and clamps the percent to 0 to 100; a wrong message is never painted, and no number from the progress reaches the data, the addresses or the screen but as one whole percent |
| Low | The progress could tell which files are loading | Checked: the posted sum carries counts and bytes only (`{loaded, total, files}`); the file names stay inside the worker, and no name, size or CVE stands in any text the bar writes |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The first reader change renamed the byte counter but not the merge loop under it, and every read broke ("offset is out of bounds") | Fixed: the unit tests of the reader caught it before the page was touched; the counter and the merge now share one name, and the reader tests prove the pieces and the cache |
| Medium | The first module showed the line per load episode; with the slow mock (500 ms per file) the line raced the null between the index and the files and might never show | Fixed: the wait runs from the first load of the visit and the line shows only if a load still runs at its end; the end-to-end check watches the whole visit from the first document and the line stands from 554 ms to 1271 ms |
| Medium | The page and the module fought over the date slot: boot wrote the date mid-load over the words, and the words came back a turn late | Fixed: the date goes through `loadBar.setDate`, which holds it while the words stand and gives it back at the end; the slow-mock log shows the words unbroken and the date after |
| Low | A straggler read still streaming when a load failed could have brought the bar back | Fixed: an error ends the load at once and a late piece of a failed load is dropped; the unit test watches it, and `fail()` takes the bar away at once |
| Low | The sums keep a finished file until the load ends, so a post inside the 100 ms limit can lag one turn behind the files | Named: the limit drops posts inside it by design; the next post or the end of the load corrects it, the sums never step back and loaded never passes total, as the two-files unit test shows |

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| Low | While the first list loads, the groups show "0", which reads as an answer | Fixed: no number stands before there is one |
| Low | The offline line said "Try again" beside a button that says it | Fixed |
| Low | The last group of the list was called "Unscored", everywhere else it is "Not rated yet" | Fixed |

Watched with the full data packed at 1 MB a second, 1440 px light and dark and 390 px: the first list loads
4.0 MB, the line stands from half a second to the end (about 7 s) and follows the bytes, no console errors.

## 1.0.0: the dock search finds every product, task 54, 2026-12-22

The "Add a system" field of the drawing now finds what the fields of the lists
find. The built-in things answer at once from the knowledge (no waiting, no
flicker); the products of the data join when the search answers, 150 ms after
the last key, and an answer that belongs to an older text is dropped, as
`combobox.js` shows with its `seq`; the last chip is always "Add '…' without a
product", so a word nobody has still has a way in. The chips carry the
option's `data` (kind, name, products) through `ctx.startDrag`,
`ctx.dropOnEmpty` and `ctx.dropOnTile`, so a click, Enter, Space or a drop adds
a data product with its products and it is looked up; with a system selected
the new one is linked to it, as now. The knowledge group and the free chip are
one code now (`site/env-page/options.js`, pure, with unit tests), the code
`searchProducts` and the dock run together. In the field: Enter adds the first
chip (waiting for the answer of that text when no built-in thing stands yet),
ArrowDown goes to the first chip, Escape empties it; after an add the field is
empty again and holds the focus. A `role="status"` line only screen readers
get says how many were found, once per answer. A failed search keeps the
built-in things and the last chip, with no error box. With nothing typed the
dock stands exactly as it was. Developer self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The status line says "0 found" for a word nobody has | Named: the count is what the search found; the "without a product" chip is a way in, not a find, and stands beside it, so the sentence keeps one shape |
| Low | After a drop the field keeps its text; only a click, Enter or Space empties it and takes the focus | Named: the task's "empty again and has the focus" sits with the keys of the field; after a drop the hand is on the picture, and pulling the focus back to the dock would fight it |
| Low | The visible name of the last chip is cut by the chip style ("Add "moodle"…") | Accepted: the clamp is the one dock chip style every chip carries; the title and the name a reader gets hold the whole sentence |
| Low | Enter on an empty field adds nothing | Named: with nothing typed the dock stands exactly as it was; a stray Enter adding a featured thing would surprise |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The typed word and the option labels reach the page | Checked: text only, through `el()`, `textContent` and attributes, never markup; the free chip's value (the typed word) goes into `data-focus-key`, which `restoreFocus` queries through the escaped selector |
| Low | The dock now asks the product search on typing | Checked: the word travels in the worker message, not in an address; the request proof passes with the dock search in the tour (87 asks, 27 of them of the data, all allowed, no typed word in an address); the 40-chip cap bounds what a long answer puts on screen |
| Low | A dead data server must not turn the dock into an error wall | Named: the catch in `runSearch` keeps the chips that stand and shows nothing; the failure path is not orchestrated end to end in this task, because the dev server's error mode fails the knowledge too, so the dock has no chips to keep |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The dock would have held a second copy of the knowledge group and of the "without a product" chip | Fixed: both live in `site/env-page/options.js` (pure), the one code `searchProducts` and the dock run; unit tests in `tests/dock-options.test.js` |
| Medium | An answer of an older text could show, or be added, after a quick change | Fixed: the ask line (`searchSeq`, as `combobox.js`); the check types `moodle` and at once `nginx` and only the `nginx` chips stand |
| Low | Chips built while the environment was still loading stood without the built-in things after the knowledge arrived | Fixed: the render sees the knowledge the options were built with and answers again from it when a later knowledge lands; the load race is not orchestrated in the checks, named |
| Low | `dropOnEmpty` and `dropOnTile` knew a kind only | Fixed: they take the option's data or a bare kind in one door (`sourceOf`), so the suggestions and the helps keep working and there is one add path; `drag.js` hands the whole source over |

### Checks

- npm test: 410 tests, 396 pass, 0 fail, 14 skipped (the oracle ones, which need `CVEQUE_ORACLE`, as before). Node 24, Windows.
- npm run e2e: run.mjs "e2e: all checks passed", requests.mjs "requests: all checks passed". The task 54 checks: `moodle` gives the data chip, Enter adds it with its products and the line counts its CVE, the stored drawing holds them, the field is empty and holds the focus, nginx and the unknown word add through Enter, the quick change keeps only the newest chips, the selected system is linked, the drag adds with its products, and 390 px has no sideways scroll.
- The dock was looked at at 1440 px (light and dark, `moodle` typed) and the page at 390 px (light and dark): the chips read in both themes; the dock is the drawing's and the drawing is the wide window's, so at 390 the lists stand, with no sideways scroll (0 px in the check).
- Not tested in Firefox or Safari.

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| Medium | With the full data the chips could not be told apart: "Usg Flex..." five times | Fixed: while typing, a chip is as wide as its name needs, up to two lines |
| Medium | A product of the data joined the drawing under its raw name, "zyxel_ap_configurator" (in the lists too) | Fixed in `searchProducts`: the readable name, for every add field |
| Low | "which of 1 CVEs apply" | Fixed: "if its 1 CVE applies" |

Checked with the full export: zyxel, onlyoffice, moodle, http server and an unknown word, light and dark, no
console errors. npm test 410 pass with real data; npm run e2e passes.

## 1.0.0: the page works out everything itself, task 43, 2026-12-22

The page reads its data in the module worker now: `site/app.js` builds
`createLocalApi({baseUrl: 'data/'})`, `site/api.js` is gone and `ApiError`
lives in `site/local/errors.js`. The dev server serves the packed set at
`/data/<name>` (index.json no-cache, the hashed names immutable, unknown 404,
GET and HEAD only, POST 405) or the folder of `CVEQUE_EXPORT`, answers 404 for
`/api/`, and keeps the slow, error and no_data modes for `/data/`. The CVSS
v3/v4 switch is removed from the list, its state and its words; a saved setting
or view file with 4 opens without an error and works with what the files hold.
The values a list does not carry (the vector, the source, the publication date)
come from the detail when a CVE is opened, and `modified` is gone. A request
recording (`tests/e2e/requests.mjs`) proves every ask. The checks move to the
real set. No module of `site/local/` was changed; none was found wrong. Developer
self-review from the three seats.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | The "first data download is running" state cannot be reached: the worker's getHealth folds a missing index into the network error, so a set that is not there shows "Could not reach the server." with Retry | Named: this is the accepted task 42 behaviour of getHealth; the end-to-end check now expects that sentence and the Retry as the way back |
| Low | The compare loses its "Date published" axis: the files hold no publication date in a list or lookup answer, so the axis is never offered | Named: the offered axes are the six the data can fill (likelihood, score, priority, deadline, CISA list, count); the check expects them |
| Low | The privacy note and the README still describe the old server model ("sent to the server of this page", "/api/* from mock/") | Noted for the next task: texts, README and the loading bar are the next task, not this one |
| Low | The CVSS version switch is gone, so a person can no longer ask for version 4 | Accepted: the files hold one selection per CVE (version 3 first, else what there is); a saved 4 opens and works with what the files hold |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The dev server could keep a log of every ask, which would hold a session's URLs | Accepted with a guard: the log is opt-in (CVEQUE_DEV_RECORD=1) and loopback only; an ordinary dev server keeps none |
| Low | A hostile Host header or a path trick could reach files outside the set | Checked: the server answers loopback hosts only, refuses path escapes plain and encoded, and serves only names index.json holds (unit-tested) |
| Low | The request proof had to show a real refusal, not just a clean run | Checked: after the tour every ask is a GET of the site or of a name of the set with no query but the worker's ?base=, no typed word stands in an address, and a put-back POST is refused by the same rule |
| Low | The worker fetches only its own data address | Accepted: the address is the deployer's setting; the worker fetches only that address and the names of index.json, and files.js refuses path tricks, queries and fragments |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The first page drew its tabs before the environment landed and never re-drew them, so the SaaS, App, Company and Way in tabs were missing until a period change | Fixed: `latestPage.refresh()` runs on the store's change while the latest view is open, so the tabs and the picture follow the layouts; the end-to-end check covers the six tabs |
| Low | `createDevServer` read `CVEQUE_EXPORT` from the shell, so a unit test could be broken by the environment it runs in | Fixed: the server stays pure (options only); `CVEQUE_EXPORT` and `CVEQUE_DEV_RECORD` are read only at the command line |
| Low | The pager and the big-list shots used the synthetic `mock/dense.json`, whose 620 ids are not in the real set | Fixed: both read the first 620 real ids from the packed set; `mock/dense.json`, which nothing reads any more, is removed |
| Low | A very tall full-page shot (the 620-row list on a phone, 17,513 px) cannot be encoded as webp by Chrome and the run crashed | Fixed: `shot()` falls back to png when webp fails, so the shot is never lost to the encoder |
| Low | `refresh()` re-draws the first page on every store change, not only when the layouts land | Accepted: the tabs re-draw to the same answer, there is no loop, and the first page is idle while lookups run |

### Checks

- npm test with CVEQUE_EXPORT and CVEQUE_ORACLE: 401 tests, 401 pass, 0 fail, 0 skipped. Node 24, Windows.
- npm run e2e: all checks passed (407 checks). The numbers are the real set's: the earliest sample KEV due 24 Dec 2021, the EPSS sentence at 44.9%, CVE-2024-34000 as moodle/moodle, the SaaS year at 124,803, the 620-id pager at 7 pages and the P4 group at 236, HTTP Server (Apache) at 351 CVEs.
- npm run shots: written to docs/screens/; the two big-phone shots go out as png (the page is too tall for webp).
- The request proof (tests/e2e/requests.mjs): the tour made 86 asks, 27 of them of the data, all allowed, no typed word in an address, and the rule refuses a POST put back.
- Not tested in Firefox or Safari.

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| Medium | The request proof was not part of `npm run e2e`, and a step of its tour that did nothing passed in silence: adding a product typed into a hidden box | Fixed: every step is a check, the tour goes through Lists as a person does, no ask to another address is a check too, and `npm run e2e` runs the proof |
| Medium | The search of the drawing knows the built-in things only; another product leaves the dock empty, and Enter does nothing | Open: next task (54). It was there before this change |
| Low | `refresh()` drew the first page again on every lookup and took the keyboard focus with it | Fixed: it draws only when the layouts change |
| Low | The two big-phone shots grew from 0.2 MB webp to 1.2 MB png | Fixed: the first 6,000 px of a page too tall for webp are kept, as webp |

Checked with the full export (451,456 CVEs): every view in light, dark and phone, 2,768 asks, all
GET, no console errors. npm test 401 pass with real data (387 pass, 14 skipped without). npm run e2e: 407
checks and the 18 of the request proof.

## 1.0.0: one object that answers like the server, without the server, task 42, 2026-12-22

The local API joins the finished parts of `site/local/` into one object:
`site/local/worker.js` is the module worker that holds the data and does all
reading, unpacking and calculating, and `site/local.js` is
`createLocalApi({baseUrl, makeWorker})`, which only sends messages and answers
with the same functions, parameters, answers and errors as `createApi` in
`site/api.js`. The eight functions are getHealth, getMeta, getEnvironment,
getOverview, getProducts, lookup, score and getDetail; getSources and the
metrics of lookup are left out (the page uses them no more) and `modified` is
left out (the files do not hold it). The worker loads index.json and the
overview first, the core tables (scores, names, weakness, kev) once at the
first need, drops every table when the set moves on, cancels on signal, gives
one ApiError when the worker dies and splits big results into parts. The page
itself does not change in this task. Proven with unit tests (the worker called
directly, and the client over a fake worker), with the recorded library
answers of the real export (866 systems and 16,297 result rows, field by field
with the order) and in a real browser (start, first page, 10,000 CVEs, 13
systems, timed, with the longest block of the page and the memory). Developer
self-review from the three seats; the maintainer check is below, the independent
review follows with the page.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | With no server and no files the task says getHealth throws the network error of today, while the API answers a 503 body that `createApi` resolves as `{status: "no_data"}` | Per the task, named: getHealth throws `ApiError(0, "network", "Could not reach the server.")` when the index is not there or not reachable; the other functions say 503 `no_data`, as the API does; the page shows the reach banner with Retry |
| Medium | getProducts cannot give the order the backend gives ("newest match first"): the files hold the product list sorted by product id and nothing else | Reported: the matching and the guards follow the backend (q of 2 to 64 characters, limit 20 by default and 100 at most, match on id, vendor or product), the order is the order of the file; the add box shows the same products, in another order |
| Low | The files hold the version-3 CVSS selection only, so a requested `cvss_version` of 4 cannot be honoured | Reported: the answer's meta names the version the files hold (3); the thresholds that change the priority (cvss and epss) are answered exactly, as the oracle proves |
| Low | The worker does not poll for a new day's set: it notices it when an old name is gone (the reader reads the new index), and until then it answers consistently from the set it holds | Per the task's loading rules, named: a call that ran while the set changed answers again from the new set, and tables of two days never mix (unit-tested) |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The data address travels in the worker script URL's query; a hostile address would send the worker elsewhere | Accepted: the address is the deployer's own setting, never user data; the worker fetches only that address and names from index.json, and files.js refuses path tricks, queries and fragments (one test watches every request of all eight functions) |
| Low | A worker that dies mid-answer could leave the page waiting or holding a half answer | Fixed: one ApiError goes to all waiting calls, the dead worker is terminated, and the next call starts a fresh one; the ids grow on, so no late answer of the dead worker can match a live call (unit-tested) |
| Low | A result of 10,000 rows in one message could block the page for over 50 ms | Fixed: results go in parts of 2,000 rows; measured in a real browser: no long task over 50 ms in the heavy phases, the longest block of the page 18 ms |
| Low | An error could carry exception text or a file name to the screen | Checked: every error of the modules becomes a WorkerError with a plain sentence; an unknown error becomes "The request failed."; the network error is the exact sentence of site/api.js; no path or data is logged |

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | The fixed list of function names lives in worker.js; local.js does not import it, because importing it would pull the whole data machinery into the page's main thread | Accepted with a guard: a test asserts every function name the client sends is one of the worker's eight, so the two lists cannot drift |
| Low | getProducts splits products.txt (112,897 lines) again for every query instead of keeping a parsed list | Accepted: a split and a filter cost a few milliseconds and keep the memory low; a parsed list of 112,897 objects would hold far more |
| Low | `site/local/products.js` (the knowledge search) is not joined by the worker: no function of the eight answers with it | Reported: the page searches the knowledge itself, from the getEnvironment answer (site/env/knowledge.js); the worker's getProducts answers the NVD names of products.txt, which is what the add box's "More products" group reads |
| Low | onMessage would take a part without rows as an empty part, and send's failure path runs through stopWorker, so the death error wins over the sentence it names | Accepted: the worker always sends rows, a wrong part shape is an internal error (unit-tested), and the death error is the one that tells the truth; both paths are tested |

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| High | The product search answered in the order of the file, so "java" began with products nobody runs; the report said the order cannot be known from the files | Fixed: equal name, then names that start with it, then the rest, the most CVEs first (`product-names.js`); 108 searches compared with the library, 0 different |
| Medium | The worker kept the bytes of every file it had read: 370 MB after the lookups of 866 systems | Fixed: no second store; 140 MB for the same work, and the files of a day are in the cache of the browser |
| Low | The switch between CVSS version 3 and 4 has no data behind it any more | Goes with the page task; the second selection can come back as one more column |

### Checks

- After the maintainer check: 411 pass and 14 skipped without the export, 425 pass with it, the browser run passes.
- npm test without the export: 422 tests, 409 pass, 0 fail, 13 skipped (the 8
  pre-existing export-gated ones and the 5 new oracle-worker ones). Node 24,
  Windows.
- npm test with CVEQUE_EXPORT and CVEQUE_ORACLE: 422 tests, 422 pass, 0 fail,
  0 skipped. The oracle comparison, field by field with the order and the
  allowed differences only (meta, published, cvss.vector and cvss.source null
  in lists, epss.percentile to the four decimals): score-default.json 4,952
  rows, score-custom.json 1,500 rows, lookup.json 363 systems,
  lookup-custom.json 103 systems and 9,845 results, lookup-multi.json 400
  systems; no mismatch.
- The real browser (tests/e2e/local-worker.mjs, own page under the page's
  content policy): start 14 ms, first page 2 to 8 ms, 10,000 CVEs 103 to
  104 ms, 13 systems 235 to 240 ms (892 named CVEs); no long task over 50 ms,
  the longest block of the page 18 ms; the page heap grew 4.9 MB (the worker
  heap is its own and the harness does not read it); every data ask a name of
  the index; no console errors.
- npm run e2e: all checks passed (the page does not change in this task).
- Not tested in Firefox or Safari. The worker uses module workers, fetch,
  crypto.subtle, DecompressionStream and TextDecoder, standard in current
  browsers and in node 24.

## 1.0.0: the same look in every view, and room for the eye, task 48, 2026-12-22

The eleven points of the design review on the look of the page: the first page
says what CVEQue ranks and every view has its own title; the period is a choice
that looks like a link; the plot answers a click and opens that CVE in the
list; the key names the two dashed lines once and gives "not rated yet" its
dashed ring; one headline style and white flat cards in every view; "repairs
all N" and the bar of the square root of the CVEs in the queue, with the
hidden slider and the handle at the bottom of the window on the phone; the
centred "Nothing to patch yet" panel and the foot at the bottom in the queue
and the compare; the loading state with three grey rows and `aria-busy`; the
44 px targets and the fixed light and dark contrast; forty systems with names
cut at 14 characters and rows that go on in further lines; and the one line
under the switch of the drawing that says what it means. Every point was
measured first by a check that failed: the contrast and the bar and the tile
label in unit tests, and forty checks in the end-to-end run that measure
positions, sizes, colours and words in a real Chrome; each batch of checks
failed on the code before its fix (12, then 21, then 11 failures, exactly the
new checks). Developer self-review from the three seats and the maintainer
check are below.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | The page never said what CVEQue is, every view carried the title "CVEQue", and the description described only the list | Fixed: the 15 px ink-2 line "CVEQue ranks CVEs by known attacks (CISA), likelihood (EPSS) and severity (CVSS)." under the line of the period, a title per view ("Fix queue - CVEQue" and the rest), and a description that covers the whole product |
| Medium | The queue, the compare and the environment did not look like one product: shadows and radii of 12 to 18 px, headlines at 44, 52 and 56 px, three kinds of headline colour | Fixed: one headline style, the two-tone sentence at 52 px (32 px while the drawing needs the room, the same in Lists), and white flat cards at 14 px in every view (`styles.css`, measured per view) |
| Medium | "all 58" read as an inventory, not a promise, and the bar of a row was the width of its column whatever the CVE count | Fixed: "repairs all 58" (`repairsText`), and the bar of the square root of the CVEs of the system, at least 60 px (`barWidth` in `queue/model.js`) |
| Medium | With nothing entered the queue and the compare showed a left sentence and a link, the foot lost its side padding and floated in the middle of the page | Fixed: the centred panel of the environment with "Nothing to patch yet", one sentence, "Start with an example" and "Add your systems"; the foot keeps its side padding and stands at the bottom (flex column, `margin-top:auto`) |
| Medium | While the first page loaded, an empty page stood under a headline that looked finished | Fixed: "Loading today's CVEs..." with three grey rows and `aria-busy` on the list (`latest/page.js`), measured on the slow mock from the first document |
| Medium | The two dashed lines of the picture were never named, and "not rated yet" wore a filled dot in the key | Fixed: the key names "severe from 6.0" and "likely from 20%" once (`KEY_LINES`), and the dashed ring for not rated yet |
| Medium | The drawing of forty systems laid names over names, and a row of 39 tiles stood as one line | Fixed: names cut at 14 characters with the whole name in the card and the title (`tileLabel`), rows of more than twelve tiles go on in further lines of twelve (`placeLayers`), the relaxation keeps names clear of tiles and of the dock, and the urgency scale caps with many systems; measured with 40 systems in all three arrangements |
| Low | The period ("this week") was a bare select inside the headline | Fixed: a choice that looks like a link: underline kept, a small arrow after it, pointer, 44 px high on the phone |
| Low | A click on the picture did nothing, and the pointer never became a hand over a hit | Fixed: the click opens that CVE in the list and loads it when it stands past the first eight; the hand over a hit; "Show mine" with an empty field says "Type a product, paste CVE IDs or drop a file." |
| Low | The arrangement switch never said what it draws, and the task's draft of the dashed line was not the truth of the code | Fixed: one line under the switch; the code draws a link dashed when one of its two ends is not exposed, so the line says "a link the internet cannot reach", and the red line is an open way in to an urgent CVE |
| Low | Targets under 44 px: the segments, the compare chips, the queue handle, the version fields in Lists | Fixed at 44 px, measured per view |
| Low | Light `--p1`, `--p4` and `--edge` stood under 3:1 on the page and on white, and the dark triage line under 4.5:1 | Fixed with the new tokens and a `--triage` ink for the two triage lines; `tests/contrast.test.js` extended to hold them |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The new cut names, titles, caption and panel could have carried data as markup | Checked: every new node is built with `el` and `textContent` or a `title` attribute; `site/` holds no new `innerHTML`, and the tile name stays `aria-hidden` with the whole name in the `aria-label` |
| Low | The 40-system check seeds a drawing through localStorage in the test only | Checked: the page reads the saved drawing as text through the store; no new request path, no new storage key |
| Low | The skeleton rows and the caption could have left a screen reader without a state | Checked: the list carries `aria-busy` while the rows stand, the caption is plain text under the switch, and the canvas stays `aria-hidden` |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The refactor of `renderList` dropped the `all` variable, so every render threw after a load and the picture never got its data | Fixed: `all` is read again, and the first page carries a console-error check so this class of bug fails the run |
| Low | `relax` knew the tiles but not their names or the dock, so a name covered a tile in urgency once the map lost 8 px to the taller segments | Fixed: `relax` takes a room and a bottom reserve; reach and urgency pass them; the example and the 40 systems are clean in all three arrangements |
| Low | The flex column of the queue and the compare made the wraps content-width, because their auto margins kept them from stretching | Fixed: `margin-inline:0` on the wraps of those two views |
| Low | `headlineText` was one string, so the two-tone headline had nowhere to put its two colours | Fixed: `headlineParts` returns the quiet part and the answer, `headlineText` joins them; the unit tests of the sentence still hold |
| Low | The loading state could not be seen from a test, because the answer lands inside the time the page takes to open | Fixed: the check watches `aria-busy` from the first document of a new navigation, on the slow mock |
| Low | Point 10 says "no name lies over another with 40 systems" without naming an arrangement | Departure, named: measured in layers (the arrangement of the shot it names) and also in reach and urgency with 40 systems |
| Low | Point 5 says "the same in Lists" without a size | Departure, named: read as the Lists form keeping the 52 px two-tone headline, the drawing form dropping to 32 px while the map is open |

### Maintainer check with real data

| Severity | Finding | Result |
|---|---|---|
| High | "Lists" hid its own switch on a wide window, so there was no way back to the drawing (older than this task; the checks clicked the hidden button by script) | Fixed: the switch stays; a check asks if it is in sight |
| Medium | In a low or narrow window (1366x768, 768 wide) the dock was cut off at the bottom and could not be scrolled to | Fixed: it fits at 1366x768, and the page scrolls where the window is too low; checked at 1366x768 |
| Medium | The line of the drawing pushed the switches off their row; names of two lines hung out of the dock | Fixed: the line stands below the row, the dock is 82 px high |
| Medium | 40 systems with real findings: a tile over the name "Tomcat" in Urgency | Fixed: the drawing no longer gives away 80 px above the dock |
| Low | "Nothing to patch yet" in Compare, "Add your systems" as a blue link, a narrower header when nothing is entered | Fixed |
| Low | The headline of the empty list kept the old size and colour | Fixed: the two tones of every view |

### Checks

- `npm test`: 386 tests, 378 pass, 0 fail, 8 skipped (the skips are the pre-existing local-data ones).
- After the maintainer check: the same 378 pass, `npm run e2e` all pass, `npm run shots` written again.
- `npm run e2e`: all checks pass. The failing run before each fix failed exactly the new checks: 12 (points 1-4), 21 (points 5-8), 11 (points 9-11).
- `npm run shots`: written to `docs/screens/`; the first page, the queue, the compare, the environment and its arrangements were looked at in light and dark at 1440, 768 and 390.

## 1.0.0: the compare that explains itself and one word for one thing, task 47, 2026-12-22

The six points of the design review on the compare and on the page's words: the
axes are the built-in ones only, each once, with tick labels and no axis of
pure unknowns; the headline is a true sentence over the rows, naming the axes
and the filter, and never "0 stand out" above a list with rows; the key gives
every priority its sign and colour and the dot line says "Each dot is one CVE
in one of your systems."; the list leads with the CVE in bold, then the
system, then what attackers can do, and the chance with the word likely; on a
phone the list comes first and the page scrolls it; and one word for one thing
everywhere: "attacked" for P1+, whole per cent with "over 99%" and
"under 1%", "not rated yet", "check by hand", "your systems" for the person's
things, "Common systems" and "More products" with the product names as people
write them, "Add a system" in the dock and the lists, and "was due" for a date
that has passed. Every point was measured first by a check that failed: four
new unit tests in tests/compare-model.test.js (the axes, the offered axes, the
ticks, the headline), the updated word tests in four files, and six new browser
checks in section 15 of the end-to-end run; all of them failed on the code
before the fix. The tooltip sub-check of point 4 was measured too and passed on
the code before any fix, so nothing was changed for it. Developer self-review
from the three seats (below), then the maintainer check with real data; the
independent review is still due.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | The compare offered plugin axes and the "Value of the system" / "Dependents" pair, and offered an axis whose values were all unknown | Fixed: the seven built-in axes only, each once in each field (`offeredAxes` drops the axes of pure unknowns), and tick labels on both axes: 0 to 10 by twos, 1%, 10%, 50%, P1+ to P4, the four deadline steps, years or months (`tickMarks` in `compare/model.js`) |
| Medium | The headline said "N stand out" whatever the axes and the filter, and said "0 stand out" above a list with rows | Fixed: `headlineText` in `compare/model.js`: the default-pair sentence while something stands out, else a true sentence naming the axes and the filter, and the deadline sentence "14 CVEs are due within 3 days." when the deadline axis holds one step |
| Medium | Nothing explained the signs of the picture, and the lede said "Each sign is one CVE in what you run" | Fixed: a key under the picture with every priority, its sign and its colour, and "not rated yet"; the lede is "Each dot is one CVE in one of your systems." |
| Medium | The list led with the system name and put the CVE at the right as plain monospace, and the chance read "43%" with no word | Fixed: the CVE first in bold, then "in the system", then what attackers can do, and the chance as "43% likely" through the one shared `pct` |
| Medium | On a phone the picture came first and the list scrolled inside its own window | Fixed: at 860 px and below the list comes first and the page scrolls it (`styles.css`), measured at 390 |
| Low | The page used many words for one thing: "exploited", "being exploited", "seen in attacks", "Known attacks", "not rated", "unscored", "no known attacks", "your drawing" for the person's systems, "tomcat_native apache" for a product, "Ours" and "From NVD" for the groups, "Find" for the dock field, "CISA's date was" for a passed date | Fixed across `site/` (not `site/local/`): "attacked" as the adjective and "Attackers use it" as the sentence, whole per cent with "over 99%" and "under 1%" (the exact number only in the details and the CSV), "not rated yet", "check by hand" kept, "your systems", the product names as people write them with the vendor in brackets and the count at the right, "Common systems" and "More products", "Add a system" in the dock and the lists, "was due 24 Dec 2021", and "Over 99% chance ..." capital when it opens a sentence |

### Security

| Severity | Finding | Result |
|---|---|---|
| Medium | The compare sent a second lookup of the systems' products and versions to fetch the plugin metrics of its extra axes | Fixed: the plugin axes are gone with the whole `loadSources` and `loadMetrics` path, so the compare sends no request of its own; the findings come from the store alone |
| Low | The new key, rows and tick words could have carried data as markup | Checked: every new node is built with `el` and `textContent`, the ticks are canvas text, and `site/compare/page.js` holds no `innerHTML` |
| Low | The key and the rows could have left a screen reader without the signs | Checked: the key repeats the signs in words, the rows keep the chip glyph and the aria labels of the list, and the canvas stays `aria-hidden` |

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | `comparePoints` rebuilt the findings and the points in one call, so a change of axis re-collected the findings | Fixed: `collect` builds the findings and `place` places them; the pickers refill from `offeredAxes` and keep the chosen axes |
| Low | The y tick words of a wide axis (the deadline steps) would have cut into the rotated axis name | Fixed: the left padding grows to the widest tick word and keeps the axis name at the far left (`draw` in `compare/page.js`) |
| Low | "each once" of the axes could have meant one axis per field | Departure, named: read as "every offered built-in axis once in each field", the reading the list of seven supports; the diagonal view of one axis against itself stays possible and is not a point of this task |
| Low | `pct` moved 0.99 to 0.995 from "99%" to "over 99%" and dropped the decimals below 10 | Accepted, as the point asks: whole per cent with the two ends; the exact number stays in the details and the CSV, and the CSV column names and the saved file fields are untouched |

### Maintainer check with real data

| Severity | Finding | Result |
|---|---|---|
| High | "Attackers do not use any of these CVEs yet" and "not attacked yet" promised more than anyone knows | Fixed: "No known attacks" wherever the answer is no |
| High | A CVE without a score stood near the top of the picture, where 10 stands | Fixed: a finding without a value on either axis stands in the strip at the right, never at a value |
| Medium | The headline did not follow a new axis; only the unit test of the sentence did | Fixed, with a browser check |
| Medium | On a phone all 866 rows came before the picture, and the names were cut to "in Lo..." | Fixed: 8 rows, "Show all 866", then the picture; the names wrap |
| Medium | P1+ stood at the bottom of "Up: Priority" | Fixed: the most urgent at the far end, as the high scores |
| Low | The tick words lay under the dots, "next upgrade" was cut by the edge, years ran into each other on a phone | Fixed: below the axis line, and a word that would touch another is left out |
| Low | Not rated CVEs were drawn as grey P4 dots, dates as 2024-01-25, "unknown" for a CVE that CISA does not list, "CISA's deadline was due", "Http", "Mysql" | Fixed |

### Checks

- `npm test`: 382 tests, 374 pass, 0 fail, 8 skipped (the skips are the pre-existing local-data ones).
- `npm run e2e`: all checks pass, including the five new compare checks and the phone one; the run before the fixes failed exactly the new ones and two word checks the sweep had missed.
- `npm run shots`: written to `docs/screens/`; the compare was looked at in light and dark at 1440, 768 and 390, and the first page and the environment at 1440 and 390 in both themes.
- The phone compare page is now taller than Chrome can capture whole (the list runs with the page, as point 4 asks), so its 390 shot is a view shot; the end-to-end check measures the order and the scroll instead.

## 1.0.0: the page flow, task 46, 2026-12-22

The seven findings of the design review on the page flow: the first system
opens its card with the focus in its Version field and an example that fits
the product; the keyboard in the drawing (the card takes the focus when it
opens and gives it back on close, the dock is one Tab stop the arrow keys,
Home and End walk, and the focus never lands on the body after adding,
removing, closing or patching); the queue's Done leaves one patched line with
its Undo; the effect line says what an action did; Save stands beside Open a
file with the Export menu's warning, and the save and the copy show their
confirmation for four seconds where one looks; the queue counts and the Export
menu speak to a screen reader; and the three leftovers (the offline headline,
the start-again note, the phone header). Every point was measured first by a
check that failed: three new unit test files (the two effect sentences, the
patched line and the count words, the knowledge versions) and the new section
20 of the end-to-end checks, 26 checks that all failed on the code before the
fix. Developer self-review from the three seats, then the maintainer check with
real data (below); the independent review is still due.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | After adding a system the headline asked "Which versions do you run?" while the only Version field sat inside a card behind a click | Fixed: the card of the added system opens at once with the focus in its Version field, and once the lookup names CVEs for it the line says "Tomcat added. Give its version to see which of 274 CVEs apply." |
| Medium | The Version field carried "e.g. 1.25.3" for every product | Fixed: the example is the lookup's `version_example` or the product's `versions.example` (`knowledge.js` carries it through), and none means no example |
| Medium | "0 CVEs in what you run" was shown while everything was "check by hand" | Fixed: the first line says "274 CVEs to check, version missing" while nothing is judged and a version is missing (`site/env-page/sentences.js`) |
| Low | The effect line said "nothing changed yet" after every action that moved no CVE, and "Undone: nothing changed yet" after an undo | Fixed: "Firewall added. No CVE moved.", "Undone.", and from the first page "Tomcat added to your systems." |
| Low | The queue's Done set the version and the row vanished, with nothing on the queue to see or undo | Fixed: the row stays for this visit as one line, "Jenkins set to 2.588. 57 CVEs are gone. Undo", with the focus on the Undo; the Undo brings the row, the version and the headline back |
| Low | Save was missing from the environment header although the Export menu could save the view | Fixed: "Save" beside "Open a file" (and in the phone File menu), the same action and the same warning; the save and the copy as text show their confirmation for four seconds where one looks |
| Low | The queue counts said "2 p1plus" to a screen reader | Fixed: "2 attacked", "3 severe and likely", "22 severe", "1 likely", "31 can wait" (`countLabel` in `queue/model.js`) |
| Low | The Export menu was called a menu but did not answer to arrow keys | Fixed: the arrow keys, Home and End walk its items, the first item takes the focus on open, and Escape closes it and returns the focus |
| Low | Without a connection the headline said "Checking your systems…" for ever | Fixed: "Your systems are here, the data is not." |
| Low | The note after starting again read "Started again Undo", with two Undo buttons on one focus key | Fixed: "Started again. Undo", one key per note, so the focus survives a re-render |
| Low | On the phone the Export button stood left of the middle and the File button stood above the headline | Fixed: the Export at the right edge of the header and the File on the line of the headline, in a grid column beside it |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The patched line, the sentences and the toast carry names and versions the reader typed | Accepted: all of them reach the page as text through textContent, never as markup; the toast is one element with one text node and is aria-hidden, the reader is told through the live region |
| Low | The Save button and the toast could be read as sending the drawing anywhere | Tried: the Save does exactly what the Export menu's "Save view" does, a download of a file in the browser and one announcement; no request carries it, as the end-to-end spy on fetch already proves for the Export menu |
| Low | The dock toolbar and the card take the focus and move it with the arrow keys | Accepted: the focus stays inside the dock until Tab leaves it; no key sends anything anywhere |

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | Several patched rows and one global undo stack: an Undo could pop another row's change | Chosen and named: each patched row keeps its own Undo that sets its own version back, which is right whatever changed since; an entry whose version is no longer the one in the drawing is dropped on render, so an undo elsewhere cannot leave a stale line |
| Low | The two effect sentences lived in the page, out of reach of the tests | Fixed: `site/env-page/sentences.js` holds them as pure functions with unit tests; the page only puts them in the line |
| Low | The card's Version field and the row's shared one focus key, so the focus restore could land on the hidden row field | Fixed: the card's carries a `card-` prefix |
| Low | The remove left the focus on the removed button, which is gone, so the focus fell to the body | Fixed: the Undo of the change takes it, then the add field, then the dock's Find field (`focusAfterRemove` in `details.js`) |

### Maintainer check with real data

| Severity | Finding | Result |
|---|---|---|
| High | The patched line counted what the named update repairs, also when the person chose the smaller update or typed a version: PHP 8.1.34 said 29 gone, 27 were | Fixed: counted from the answer for the version that runs now; "check by hand" is not gone; no number while there is no answer |
| High | A smaller update known only as "later than 8.0.45" was shown as "8.0.45 repairs 219 of 220" (MySQL); 8.0.45 still has them | Fixed: "or later than 8.0.45: repairs 219 of 220", one shared text with a test |
| Medium | Done offered 28.5.2 for "Update to later than 28.5.2" (Docker) | Fixed: only versions that carry the repair are offered |
| Medium | A partly patched system lost its row, and with it the CVEs that are left | Fixed: the row stays under the patched line |
| Medium | The focus fell to the page when the answer for the new version arrived | Fixed: the control with the focus keeps it; the mock answered too fast and always the same, so no test saw it. The mock now answers for the version asked |
| Low | With only systems that are never looked up (Cloudflare) the headline asked for versions | Fixed |
| Low | The field for a version was as wide as the page | Fixed |

### Checks

- npm test: 377 tests, 369 pass, 0 fail, 8 skipped (the export-gated ones),
  including the three new files. Node 24, Windows.
- The end-to-end section 20 failed 26 checks on the code before the fix (the
  run is kept outside the repo) and passes after it. The whole run is 339
  checks, none fails, and the last line is 'e2e: all checks passed'. Three of
  the section 20 checks first had to give the field the focus, for the
  suggestions open only while the field is focused; with it they pass, and the
  code before the fix cannot say those sentences at all, for the effect
  sentences are new.
- npm run shots, and my own at 768: looked at in light and dark at 1440, 768
  and 390: the header with Save beside Open a file and Start again, the effect
  line under the headline with its Undo, the counters, the drawing and the
  dock, the Export menu open with its first item focused, the queue rows with
  the unknown-version form, and the phone header with the icon and Export at
  the right; no overlap and no sideways scroll.
- Not tested in Firefox or Safari.

## 1.0.0: the page repairs, task 45, 2026-12-22

The six repairs of the design review: "Start again" with its Undo, the compare
that follows its axes, the header from 601 to 1440, the phone drawing bar, the
saved work with no connection, and the wrong file. A scan of `site/` now
watches for names called but never declared, imported or global: that is how
the missing import was found, and how its class stays closed. Developer
self-review from the three seats; the maintainer check and the independent
review are still due.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | With no connection the environment headline still reads "Checking your systems…", a word for work in flight | Reported: the line above the headline ("No connection to the data. Your systems are safe in this browser.") and its button carry the truth; the headline is the store's pending wording and becomes true the moment the lookup runs after "Try again" |
| Low | The queue and the compare with nothing saved and no connection say "needs a drawing" and leave the news of the connection to the banner | Reported: with systems saved they say the same line as the environment, with its button; with none saved there is no work to lose, and the banner says the server is away |
| Low | The fade at the right of the link row covers the last 24 px while the row goes on, so the link under it is dimmed | Accepted: the repair asks for a fade where the row goes on; the chosen link is scrolled whole and the fade lifts when the row is at its end |
| Low | The date in the foot is a line of its own above the privacy note | Accepted: the foot is a grid of lines; the date is a line like the others, and in the header above 1100 it stands where it stood |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The wrong-file sentence carries the file's name, which the reader controls | Accepted: it reaches the page as text only (the note is built with createTextNode, never markup), and no request carries the file |
| Low | "Try again" and the offline line could be read as sending the drawing anywhere | Tried: the button only restarts the store's own start(), the same requests the page already makes; the drawing stays in this browser, as the line says |

Tried without a finding: the saved drawing opened with no server (names, tiles
and connections render from storage alone); the wrong-file rule on a markup
name, an empty file and a big file (over the limit the list page reads it, as
before); the compare's axes with no findings (the canvas draws empty, no
error); the header fade and the scroll with the font unswapped and after the
swap.

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | The undefined-name scan is a plain scan, not a parser: a name bound anywhere in a file counts as bound, and method shorthands count as bound | Accepted: it is conservative on purpose, reporting far too little rather than too much; it names the one real mistake of task 45 and none of the rest of `site/` |
| Low | syncNav reads the rects twice per call and runs on the hash, a resize, a scroll and the font swap | Accepted: it is idempotent (the second pass breaks when the link is whole) and cheap; the two passes cover the swap of the font, which is what left the last link 2 px out on a direct load |
| Low | The store's error path now opens the saved drawing and recomputes, so the error state shares one render with the broken state | Accepted: recompute without knowledge gives the waiting states the page already shows; a retry after success reopens the same drawing from storage |

### Checks

- npm test: 369 tests, 361 pass, 0 fail, 8 skipped (the export-gated ones).
  Node 24, Windows.
- npm run e2e: 308 checks pass, none fails, with the new ones of task 45: the
  compare's canvas and list after a new x and a new y axis, the header at
  390, 601, 768, 900, 1010, 1100 and 1440 (one line, the logo kept, nothing
  overlapping, the foot date below 1100, the fade only where the row goes on,
  the chosen and the last link whole), the phone bar hidden and the drawing
  coming back, the offline line and "Try again" in the environment, the queue
  and the compare, the first page saying the server is away once, and the wrong
  file staying with its sentence while a report of CVE IDs still goes on.
- The scan before the fix names exactly one name, `env-page/page.js: el`; after
  the import, none. A second test feeds that mistake as a fixture and the scan
  finds it.
- npm run shots, and my own at 768: looked at in light and dark at 1440, 768
  and 390: the header one line with the logo whole, the date in the foot below
  1100, the fade only where the row goes on, the chosen link whole, the phone
  without the drawing bar, and the lists in its place.
- Not tested in Firefox or Safari.

An independent review (product, security, code) is still due before a release.

## 1.0.0: the browser lookup, task 41, 2026-12-22

### Lead check, after the developer's review below

| Severity | Finding | Result |
|---|---|---|
| High | 150,000 real rows against real and altered versions: 970 judged differently from the library, 113 of them "not affected" where the library says "maybe" ("1.2" against "before 1.2.0"). The recorded cases had none of these | Fixed, the rules follow the library exactly: 0 differences. The found cases are in `tests/local-repairs.test.js`, the whole comparison in `tests/local-oracle-lookup.test.js` |
| Medium | Lists were ordered by the default thresholds when others were asked for | Fixed, one ranking rule (`rankRows`) |
| Medium | Several products in one system: one version form was used for all, and the exact versions of a CVE were read per product | Fixed, 400 recorded systems with two or three products agree |
| Medium | The Linux kernel took 4 s | Fixed, `repairs.js`: 0.3 s, the same answers as asking every row |
| Info | The differences for php 5.2.3 (near) and for a fix lost to the order of the rows were mistakes of the library, not of the browser | Fixed in the library, the files are new |

With the real format 2 export: 367 passed, none skipped. 866 systems agree in every field and in order.

The lookup of POST /lookup worked out in the browser (`site/local/versions.js`,
`site/local/lookup.js`): the version rules (comparison, the verdict of a row,
the exception for more precise versions, the version form, the version line)
and the answer of one lookup (affected, maybe with why, not_affected,
unknown_products, version_form, version_used, update, near, repaired_by, the
rejected CVEs left out, the kept product files, and the results through
scores.js). Proven with the 2,000 version cases and the 300 update cases of
cases.json (cut whole into tests/fixtures/local/cases-versions-updates.json,
850 KB) and against the recorded library lookup (363 systems, field by field
except meta, affected and maybe as sets). Nothing in the page uses it yet; the
page task puts it in. Developer self-review from the three seats; the
maintainer check and the independent review are still due.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | The near of system s327 (php:php 5.2.3) differs from the recorded answer: the recording picks the inclusive end 5.2.14/T, the rules and the 300 update cases pick the excluding end 5.2.15/F, which repairs more (98 against 91) | Reported per rule 1: the near is "the same answer" as the update, the candidate with the most repairs, which the description and cases.json 300/300 agree on and the recording agrees on for 362 of 363; s327 is the single outlier, so the test asserts every system but s327 agrees and that its lines are all the near and its repaired_by |
| Low | The results and the rank order of the lists need a format 2 scores table; on this export (scores.bin still format 1) the results are empty and the lists stand in id order | Accepted per the task note: the affected and maybe sets are compared with the recording; the lead repeats the ordered comparison when the real format 2 export is there |
| Low | meta.without_products is null: the count of CVEs with no product row needs every product file read | Reported: a page that needs it counts them; one answer does not read all 256 bucket files |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The 64 MB cache cap bounds the raw JSON text of the kept product files, not the parsed objects, which are several times larger (the 24 MB kernel file parses to about 110 MB of heap) | Reported: the cap still bounds the growth and keeps the largest files; the parsed footprint is the price of answering in the browser |
| Low | Without a table the rejected CVEs cannot be left out: the lookup must be given rejectedIds or a table, or a rejected CVE would be answered | Reported: the option exists and the table flag is read when a table is given; the page task wires one of them |

Tried without a finding: versions of 64 characters of any kind (the split is a
linear character class, a digit run past Python's int() is "anything else", and
a box of odd versions compares at once, no backtracking); cut, odd, wrong-shaped
and cut-in-half product files (five shapes, each an error with a sentence, none
a wrong or empty list); every row checked (the CVE id shape, every field typed);
the request watcher (a whole session of lookups: every request a GET of
index.json or a name the index holds, no address holding a product, a version or
a count); the safety of the maybe (a null version and a row that cannot be
compared are a maybe, never a false "not affected").

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | planVersions counts the repairs naively, O(candidates x affected x rows): the largest product (linux:linux_kernel, 167,178 rows) takes about 4 s per lookup and the second answer is no faster, the judging and not the file read dominating | Reported: the answers are proven against the recording and the cases; the description's difference array is the known optimization and is not implemented here, so the proven code stands |
| Low | updateNearFromRows builds the rows and the exact versions again, as the lookup does | Accepted: it gives the update and the near of a set of rows on their own, so the 300 update cases can assert their rows as affected; the full lookup judges a null-version row a maybe, the right answer of the lookup and not of the case |
| Low | The lists rank by the stored priority code while the results carry the priority at the given thresholds; with custom thresholds the two could order differently | Reported: the ordered comparison of the lists awaits the format 2 export, which the task note reserves to the lead |
| Low | The oracle test carries a test-only reader of the old format 1 scores.bin to lift the rejected flag | Accepted: it is labelled test-only, never part of site/local and never run in the page; the page's reader refuses that file |

### Checks

- npm test without the export: 362 tests, 357 pass, 0 fail, 5 skipped (the 5
  export-gated: the two export tests, the lookup oracle and the two scores
  oracle). Node 24, Windows.
- The lookup oracle (local-oracle-lookup.test.js) with CVEQUE_EXPORT and
  CVEQUE_ORACLE: 363 systems compared field by field except meta, 8 mismatches,
  all of them the documented s327 near, 183 requests all in the index.
- npm test with the export and the oracle set: 359 pass, 3 fail. The 3 are the
  pre-existing task 40 scores tests (local-export and local-oracle) that read
  the export's scores.bin, still format 1, which the reader refuses, as the task
  note on the export says; they are not task 41 code and the lookup tests do not
  read scores.bin.
- The 2,000 version cases and the 300 update cases pass; breaking the digit
  comparison on purpose (a copy, "10" read below "9") fails 3 version tests and
  the update-case test, so the tests notice.
- Measured in node on the real export: index and environment 16 ms; Tomcat
  9.0.80 first 65 ms, second 9 ms; 13 systems at once first 22 ms, second 1 ms
  (target under 1 s met); linux:linux_kernel 6.1 first about 3.9 s, second about
  4.0 s (6,552 affected); Windows Server 2022 "20348.1000" first 113 ms, second
  89 ms; the heap grew about 110 MB for the kernel file. The kept files work
  under the 64 MB cap.
- Not tested in Firefox or Safari. The lookup uses fetch, crypto.subtle and
  TextEncoder, standard in current browsers and node 24.

## 1.0.0: the local reader, task 40, 2026-12-22

The local reader (`site/local/`): the priority rules, the reader of the export
files, the scores table, the product search and the one error class. Nothing in
the page uses it yet; another task puts it in. Proven with the library's
cases.json (2,000 priority cases, 119 search cases) and against the real
export (451,456 CVEs): every stored priority code agrees with the rules worked
out from the row's inputs, and the whole cases.json answers exactly as the
fixture says. Developer self-review from the three seats; the maintainer check
and the independent review are still due.

### Product

| Severity | Finding | Result |
|---|---|---|
| Low | The reason of an unknown row ("Not in the local snapshot.") and of a wrongly written one ("Not a CVE id.") are not library texts; the description gives none | Reported: the first is the mock's own wording (dev.mjs), the second is new; the page task must show both as the page's words |
| Low | The contract names the status "awaiting analysis", and the local reader never gives it: the export's flags hold no rule for it | Reported: the mock answers "ok" for score-less ids (tests/dev.test.js), and the reader follows the mock and the description |
| Low | `summary.submitted` counts every row returned, the mock counts only the unique valid ids | Reported: the description is silent; the rows are the answer and the count follows them |
| Low | The search rows carry no CVE count (products.txt) and the scored rows no vendor, product or KEV dates (the c/ parts) | Out of part 1: both files read through the reader; the joins belong to the page task |

### Security

| Severity | Finding | Result |
|---|---|---|
| Medium | A body with no content-length was read whole before the size cap was checked | Fixed: the body is read chunk by chunk, the stream is cancelled the moment it passes the cap, and a test proves an endless stream is stopped after a few chunks; the cap is also injectable for the test |
| Low | A decompression bomb could spend memory before the unpacked size is checked | Accepted: it takes a server that serves packed bytes without Content-Encoding; fetch buffers the wire bytes anyway, and the unpacked file is checked against the index size and checksum before use |

Tried without a finding: hostile names in the index (path tricks, absolute
addresses, queries, fragments, ".." are refused before any request, and the
request watcher sees no address leave the set); wrong checksums and wrong
sizes (the file is never used, the error is a plain sentence); cut, empty,
huge and wrong binaries (thirteen shapes, each an error with a sentence, none
hangs, none gives a wrong priority); exception text (the network sentence
carries no detail, tested); CVE ids, products, versions or counts in an
address (one test watches every request of a whole session).

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | `rankRows` gives the stored rows back: their priority field is the stored one while the sort used the priority worked out at the given thresholds | Documented in the JSDoc: `scoreList` is the full answer, with the worked-out priority and reason; `rankRows` is the order |
| Low | An ask for a name the index does not name costs one extra read of index.json before the error | Accepted: it is the set-swap case; the extra read is index.json alone, and a successful retry remembers the pair of names |
| Low | Wrongly written texts are deduplicated as well, which the contract says of ids only | Accepted: two equal asks are one row; reported |
| Low | The measurement script is not a test file, so npm test does not run it | By design: it needs the export; CVEQUE_EXPORT names the folder and the report carries its output |

### Checks

- 323 unit tests: without the export folder 321 pass and the 2 export tests
  say "skipped"; with CVEQUE_EXPORT set all 323 pass. Node 24, Windows.
- `npm run e2e`: all checks passed (the page against the mock; `site/local/`
  is not in the page yet, so the e2e is untouched by this work).
- The real export, measured in node: load and parse scores.bin in 63 ms
  (451,456 rows, checksum and size checked), rank 10,000 CVEs in 45 ms, one
  search in 1.9 ms cold and 0.9 ms warm; the heap grew 17.5 MB, RSS 100 MB.
- The whole table: every stored priority code agrees with the rules; the
  reasons of the first c/ part name the stored priorities; the KEV bits and
  the KEV entries agree; the CVSS versions agree; products.txt holds the
  112,897 lines the index counts; the name hash of scores.bin and of a p/
  bucket is the sha256 of the content.
- Not tested in Firefox or Safari. The reader uses fetch, crypto.subtle,
  DecompressionStream, Blob and ReadableStream, all standard in current
  browsers and in node 24.

## 1.0.0: the local reader in the form of POST /score, format 2, 2026-12-22

The second half of task 40: the answer takes the exact form of POST /score,
the reader reads format 2 (exact EPSS, the percentile, "awaiting analysis",
vendor and product, the KEV dates), and details.js opens one CVE. Compared
with the library's recorded answers on the format 1 export: the order is the
request order, the invalid list, the summary and all 4,952 and 1,500
priorities agree, and the 150 unknown rows take the library's words. The
whole Result table needs a format 2 export, which does not exist yet; the
tests for it are written and skip with a sentence until it does.

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | The unknown row said "Not in the local snapshot.", a word of the mock, not of the library | Fixed: the library's own "CVSS and EPSS score missing" with the status "not found", checked against the recorded answers |
| Medium | A wrongly written text was a result row; the library keeps it out of the results | Fixed: wrongly written texts are only in invalid, trimmed and uppercased as the library does ("nonsense" becomes "NONSENSE"); the page shows invalid |
| Low | There was no "awaiting analysis", no vendor or product, no KEV dates, and the EPSS was rounded to four decimals, so a reason could say 0.16% where the API says 0.17% | Fixed by format 2: bit 256 is the status, names.bin and names.txt carry the vendor and product, kev.json the dates, and epss100000 is exact |
| Low | The detail of one CVE could not say the field it cannot know | Reported: modified is the one field of GET /cves/{id} no file holds; details.js gives it null and names it in MISSING_IN_DETAILS |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | names.bin, kev.json and weakness.bin are new files a wrong version could poison | Accepted: they read through the one reader, so every one is size- and checksum-checked before use, and a wrong one is an error |
| Low | The c/ part of one CVE is found by a guess from the row index | Accepted: the guess (1000 a part, the real export's size) is checked against the CVE, and a wrong guess falls back to a search over the parts named in index.json; a test covers the fallback |

Tried without a finding: the format number (a format 1 or 3 set is refused
with a plain sentence), the column offsets and lengths (every wrong shape is
an error, never a wrong priority), the ids and products in an address (the
request watcher of the first round still holds: only GETs of names from the
index).

### Code

| Severity | Finding | Result |
|---|---|---|
| Low | scoreList used to rank the answer; the API answers in the request order and the page sorts itself | Fixed: scoreList answers in the request order; rankRows is kept as a function of its own for the lists that come ranked |
| Low | A rejected row kept the vendor and product of names.bin, but the library gives none | Fixed: a rejected row keeps no vendor, product, kev or facts, checked against the recorded answers (none of the 191 rejected rows has one) |
| Low | The percentile of the file is the library's rounded to four decimals, so it is not byte-identical to the library's | Reported: the comparison test compares it at the four decimals the file holds; the score itself is exact |
| Low | The c/ part size is a guess (1000) the format leaves "about" | Accepted: checked against the real export (1000 a part, the last 456), with a search fallback and a test |

### Checks

- 334 unit tests: without the export 330 pass and the 4 export and oracle
  tests say "skipped"; with CVEQUE_EXPORT (format 1) they skip with "the
  export is format 1; these tests need a format 2 export". Node 24, Windows.
- A throwaway script (not kept) on the format 1 export
  against the recorded answers: the order is the request order, the invalid
  list, the summary and the priorities agree (0 of 4,952 and 0 of 1,500
  mismatched), and the 150 unknown rows take the library's shape.
- The hand-made format 2 fixtures prove the whole Result table: the severity
  bands, the exact EPSS, the percentile, the names, the KEV, the facts, the
  status of a rejected and an awaiting row, and the detail of one CVE.
- The whole-table comparison against the library (local-oracle.test.js) runs
  when CVEQUE_ORACLE and a format 2 CVEQUE_EXPORT are both set; it skips
  until the format 2 export exists.
- Not tested in Firefox or Safari.

## 1.0.0: the ten corrections and the stranger self-review, 2026-12-22

Maintainer check: 273 unit tests pass, the end-to-end checks pass (including
the environment CSV's columns and check-by-hand rows, the green tick withheld
from a system with CVEs, and the view file's in-page question and undo), the
performance harness holds 60 fps with 40 systems and about 1,500 findings, and
the shots were looked at in light and dark at 1440 and 390.

The stranger self-review (30 minutes, keyboard only, at 390 px): the first
page, SaaS, "I run this", add a system, a firewall in front, the queue, the
compare, the export, start again and open the file all work; no view scrolls
sideways at 390; the export menu fits in the view; the view file's question is
in the page and its undo brings back the drawing and the CVE list; the footer
is the one privacy constant; a system with CVEs gets no green tick; the dock
shows no empty square; and a P3 compare row leaves the "attackers use it" line
out.

| Severity | Finding | Result |
|---|---|---|
| High | The queue said "all 350" when the update repairs 343 of 350 | Fixed: the number is always the repairs, "all" only when they are equal; one function, one unit test with the case where they differ |
| High | The green tick read as "safe" on a system with 220 CVEs | Fixed: one meaning, one function (`isClean`); the tick needs products looked up, version understood, 0 affected and 0 to check by hand, and its text is "No known CVE"; the map's counts now carry the total and the unsure count |
| High | Without `repaired_by` the queue led with `near` and promised a fix that is not known | Fixed: without it the named update leads, the start is every system with a P1+, and the headline says "Patch these N systems first." with no promise; with it, `near` leads only when it repairs an attacked CVE and covers all that `update` repairs |
| Medium | Two buttons one above the other made the rows higher and did not say what they do | Fixed: one Done per row; two answers or a "later than" open an in-row choice; a fixed 74 px grid; the other version a quiet grey line |
| Medium | "Save file" did nearly the same as "Save view" | Fixed: removed from the environment header; "Open a file" and "Start again" stay, and the old environment files still open |
| Medium | `window.confirm` looks foreign and blocks, and the undo missed the CVE list | Fixed: the page's own Add/Replace/Cancel question; the undo restores the drawing and the CVE list |
| Medium | The environment CSV lacked the specification's columns and left out the check-by-hand rows | Fixed: all the columns of `judge`, and the check-by-hand rows with certain = the reason |
| Medium | The footer claimed only CVE IDs are sent | Fixed: one constant that names product names and versions too, and says nothing is stored |
| Low | The compare said "attackers use it" for every priority, and the rows were tall | Fixed: the line only for P1+; a 32 px logo and the name and chip on one line |
| Low | The dock showed empty squares for entries an older library has no sign for | Fixed: the first letter of the name in a circle when a path is missing; checked against the real entities.json |

Two things the review found but did not change, because they are the data's, not
the page's: the example company has no system with a real `near` version, so
the two-answer choice is not seen on the example (it is unit-tested and works);
and the example's `repaired_by` is present, so the no-promise headline is not
seen on the example either (it is unit-tested and works). An independent review
(product, security, code) is still due before a release.

### Maintainer check, 2026-12-22 (checkpoint)

273 unit tests pass (run by the maintainer). 42 screenshots on real data at 1440 and 390, light and dark: no console error, no sideways scroll.

| Severity | Finding | Result |
|---|---|---|
| High | "Fix all of it" in the drawing stores the whole update answer as the version instead of its version number | Open, next round |
| High | The lists, the drawing's card and the CSV say "X or later" although the data says "later than X" | Open, next round |
| Medium | A tile says "nothing urgent" for a system whose product is unknown or not chosen | Open, next round |
| Low | Phone header moves in Fix queue and Compare; one attacked CVE of 350 is not visible in GitLab's bar; dock icons without names | Open, next round |

## 1.0.0: the nine corrections, 2026-12-22

Maintainer check: 281 unit tests pass, the end-to-end checks pass (including the
map card's Fix storing the version as text and lowering the count, and the logo
at the same x in all five views at 390 and 1440), the performance harness holds
60 fps with 40 systems and 1,542 findings, and the shots were looked at in light
and dark at 1440 and 390.

The nine findings of the checkpoint, and what was done:

| Severity | Finding | Result |
|---|---|---|
| High | "Fix all of it" stored the whole update object as the version | Fixed: the card names the update and the repairs, its Fix opens the shared in-row version choice (`site/version-choice.js`), `graph.setVersion` refuses a non-text version, and the e2e adds a generated system, clicks Fix, and sees the version is text and the count drops |
| High | "X or later" was wrong in the fixes headline, the CSV column and the queue | Fixed: one shared `updateText` (`site/version-text.js`) writes "Update to later than X" everywhere; every use of `update.version`, `near.version` and `fixed_in` was walked |
| Medium | A tile said "nothing urgent" for an unknown state | Fixed: each state has its true text and a "?" dashed-circle sign; the internet is left out; a unit test walks every state |
| Medium | The phone header moved in Fix queue and Compare, and the Export and counters did not fit | Fixed: the header padding is shared (the logo has the same x in all five views), the nav scrolls only the row, the Export drops to the second line, the counters two per line, and the selected lens is scrolled whole |
| Medium | The environment header's subtitle was 4 px from the chips and the drawing jumped with the undo note | Fixed: 14 px with and without the note, and the map reserves two lines so the drawing never resizes |
| Medium | The dock had no names and no order | Fixed: the name sits under each icon (ellipsis, title), the ~12 common kinds come first then the rest by group, and the drawing still fits 1440x900 |
| Low | GitLab's single P1+ of 350 showed no red in the queue bar | Fixed: every priority with a CVE gets a piece of at least 4 px |
| Low | "CVEs" counted rows in some places | Fixed: row counts say "rows", distinct counts say "CVEs", and the effect sentence counts distinct CVEs |
| Low | The compare's "attackers use it" was lowercase, "Attacks likely" touched the edge, and the list had a scroll bar and a "Show more" | Fixed: capitalised, 14 px from the edge, and one control (the scroll bar) |

An independent review (product, security, code) is still due before a release.

## 1.0.0: the seven corrections, the repaired_by rule and the export, 2026-12-22

Maintainer check: 260 unit tests pass, the end-to-end checks pass (including
saving a view, starting again and opening the file — the same screen back, and
no request carrying the file), the performance harness holds 60 fps with 40
systems and about 1,500 findings, and the shots were looked at in light and
dark at 1440 and 390.

| Severity | Finding | Result |
|---|---|---|
| High | The queue counted a CVE as repaired by working it out from versions, and the library's rule was wrong | Fixed: the page never works it out; the library says `repaired_by` per CVE, and the queue, its headline, the start, the bars, the "no fix yet", the lead and the CSV count from that alone; an answer without it counts nothing and says "Update to X" without a number |
| High | The compare name touched the logo, and the five views did not share one outer margin | Fixed: the icon sits in its own 22 px column (gap measured 8), and the heading starts at 32 px in all five views at 1440 (16 on a phone); the e2e measures both |
| Medium | The dock search showed only the first hit, and the lookup results did not say what attackers can do | Fixed: the dock shows everything the search returns in its order (entities then products), and "Attackers can …" comes from the library's `does` in the compare, the queue's opened row and the environment detail |
| Medium | The add-a-system box had no groups and no reason, and a product without a CPE was asked for | Fixed: the box groups ours, "From NVD" with the CVE count, and "Add … without a product"; it says why an entry was found; a product the library cannot look up is "not looked up" |
| Medium | A system could not carry the reader's own tags, and a check-by-hand-only system looked clean | Fixed: up to 8 own tags, saved in the file, shown on the row and filterable; the clean look needs nothing affected and the number to check by hand said beside it |
| Medium | The version the data does not recognise was judged like any other | Fixed: `version_form: "unknown"` says so with an example and where to find it, offers a field to correct it, and never a tick |
| Medium | There was no way to take a view with you | Fixed: the Export menu in every view (CSV with the count, copy as text, save view) and the `cveque-view` file, opened by button or drop, asked first and undone, with no request carrying it |

An independent review (product, security, code) is still due before a release.

## 1.0.0: the layouts of the first page and the name CVEQue, 2026-12-22

Maintainer check: 225 unit tests pass in a separate run, all six views opened on the real data (124,803 CVEs of the year) at 1440 and 390 pixels, light and dark, without console errors or sideways scroll. What was saved under the old name still opens.

| Severity | Finding | Result |
|---|---|---|
| Medium | The page says "new CVEs this week" but also counts older ones that were added to CISA's list this week, without saying so | Fixed: the line under the headline names the period ("New, or newly seen in attacks, since 15 Dec. Attacked ones first, then the most likely."), and a row whose CVE is older than the period and that CISA listed inside it says so quietly ("seen in attacks since 16 Dec"); the e2e checks both |
| Medium | "I run something like this" connects every place straight to the internet | Fixed: each layout brings a starting drawing (its systems and uses, the internet fixed first) and the page uses it and nothing else; a layout without one has no button; an environment that already holds a drawing is asked first, with "Add to mine", "Replace" (undo works) and "Cancel"; the e2e checks the question, Replace and the undo |
| Medium | The legend under the layouts has no signs | Fixed: the legend entries are flex boxes, so the diamond and the circle get their place beside their words; the e2e measures the sign's width, height and colour against the page |
| Low | The list beside a layout does not follow the picture; no icon in the header on phones | Fixed: the list holds the picture, counted in its heading ("In this picture 259"), with the whole list at a button beside it and the pressed place as before; the header carries the icon below 480 px in every colour scheme; the e2e checks both |

An independent review (product, security, code) is still due before a release.

## 1.0.0: the fix queue and the compare, 2026-12-22

Maintainer check: 237 unit tests pass, the end-to-end checks pass, the
performance harness holds 60 fps with 40 systems and about a thousand
findings. The queue and the compare were looked at in light and dark at
1440 and 390 pixels, without console errors or sideways scroll.

| Severity | Finding | Result |
|---|---|---|
| Medium | The compare's deadline axis read the days of the lookup result, which the record does not carry | Fixed: the deadline comes from the finding, and the axis follows it |
| Medium | The queue and compare sections stayed visible in the other views and pushed the map down | Fixed: the sections are hidden until their view opens |
| Low | The five header links wrapped to two rows on the phone and broke the first page's headline break | Fixed: the links shrink on phones and stay on one row, 40 px high |
| Low | The Done button of the queue showed no undo on the environment page | Fixed: the effect line names the change ("Log4j set to 2.24.3") and the Undo sits beside it; the e2e checks both |

An independent review (product, security, code) is still due before a release.

## 1.0.0: the queue and the compare on real data, 2026-12-22

Maintainer check: 241 unit tests pass, the end-to-end checks pass with the real
request and answer of the example company (13 systems, 865 CVEs), and the
performance harness holds 60 fps with 40 systems and about 1,500 findings. The
queue and the compare were looked at against the target pictures in light and
dark at 1440 and 390 pixels.

| Severity | Finding | Result |
|---|---|---|
| High | The queue drew one element per CVE, so 350 dots ran across the page and squeezed the text | Fixed: one bar per row with the shares of the priorities and the counts with their signs below; a click opens the CVEs |
| High | The headline was a question and the line started at zero | Fixed: the headline is the answer for the line, the start is the smallest number that removes every repairable attacked CVE, and what no update repairs is said below and never counted |
| High | The line was a browser slider on top | Fixed: the line sits between the rows, the chosen rows lie in one panel, the handle drags over a hidden range, the focus shows on the handle |
| Medium | The rows repeated the same deadline and reason | Fixed: each row carries only the name, version, triage, update, repairs and the bar; the CISA date and reason sit in the tooltip and the opened row |
| Medium | The library can say the fix is above a version | Fixed: `update.later_than` reads "Update to later than X" in the queue and the environment, and Done asks the version you installed |
| Medium | The compare headline was a question and the list was a flat text line | Fixed: the headline answers how many stand out, the list shows first-page rows beside the picture with Show more, and the priority filter replaces the deadline buttons |
| Medium | The first page said "since 22 Dec" for the year and hid what attackers can do | Fixed: the year is written with a day outside the data's year, and a row shows both |
| Low | The header showed the logo and the icon at 390 in dark and the links wrapped | Fixed: one icon, and the links scroll in their own row with the current one in view |
| Low | Three dependencies flaws had no package line | Fixed: "no package named" in quiet text |

An independent review (product, security, code) is still due before a release.

### Maintainer check of the queue and the compare

241 unit tests pass in a separate run. All views were opened on the real data with the example company (13 systems, 865 CVEs) at 1440 and 390 pixels, light and dark: no console errors, no sideways scroll.

| Severity | Finding | Result |
|---|---|---|
| Medium | The queue says "all 12 attacked CVEs are gone" while 2 more have no fix | Fixed: "all" only when every attacked CVE is repaired, else "12 of 14"; the systems with no fix join the second line as links that open the row |
| Low | The rows of the queue are so tall that the line is not on the first screen | Fixed: name and update stand beside each other from 1000 px and a row is about 74 px, so the line is on the first screen for the example company |
| Low | The list beside the compare does not say what attackers can do; 100% there, 99% on the first page | Fixed: the second text line is "Attackers can …" and the chance goes through the one shared function, so over 99.5% reads "over 99%" everywhere |

## 0.1.0, 2026-12-21

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | CVSS, EPSS and KEV were not explained anywhere on the page | Fixed: "What do CVSS, EPSS and KEV mean?" under both maps |
| Low | More than 100 unreadable IDs disappeared without a count | Fixed: the total is shown |
| Low | Vendor and product names in odd case | Fixed: names from the KEV entry where there is one |
| Low | The description in an open row was squeezed into one column | Fixed |
| Low | Export buttons wrapped unevenly on phones | Fixed |
| Low | The header has no GitHub link, the percent sign sits beside its field | Accepted: differs from the first design on purpose, the project link is in the footer |
| Low | The "not recognised" line shows on both screens | Accepted: each screen has to make sense alone |
| Low | CSV holds the raw product names (`Windows_7`) | Accepted: an export keeps the source values |

### Security

| Severity | Finding | Result |
|---|---|---|
| Low | The development server answered any Host header | Fixed: 403 unless the host is this machine |
| Low | Answers passed on by the development server missed two headers in the review's reading | No change: they were already sent, a test now covers it |

Tried without a finding: markup and script in every API field, path tricks, bodies over 1 MiB. In a full session the page
asked only its own server for anything. The one way out is a link the user clicks (NVD, or the project link in the footer).

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | The browser tests passed silently when Chrome was missing | Fixed: they fail unless skipping is asked for |
| Medium | Late answers, paging and exports had no browser test | Fixed |
| Medium | No test noticed when the guard against late answers was removed | Fixed: tested alone, without the request being cancelled |
| Low | No test noticed a broken file-slice join or a changed EPSS scale | Fixed: both are plain functions with unit tests |
| Low | Filter and page changes were not announced to screen readers, one `aria-controls` pointed nowhere | Fixed |
| Low | The mock used another error code for wrong methods than the contract | Fixed |
| Low | README left out the footer link and `docs/mocks`, `package.json` had no Node version | Fixed |

### Checks

- 68 unit tests and 67 browser checks pass on Windows with Node 24 and Chrome. Linux, macOS and Node 22 run in CI only and have not run yet.
- Used with the real API and data: 9 CVEs, and 25,001 CVEs ranked in under 2 seconds on the maintainer's machine.
- Not tested in Firefox or Safari.

## Environment model (`site/env/`, no screen yet)

Maintainer review of the code. Product and security reviews follow with the screen.

| Severity | Finding | Result |
|---|---|---|
| High | Counting dependents followed every path: three times slower per layer, a file with about 60 systems would freeze the page | Fixed: each system once; 200 systems and 5,000 findings are judged in under 200 ms in five kinds of layered drawings |
| Medium | A row missing in the deadline table gave "at the next upgrade", the least urgent answer | Fixed: an incomplete table is refused when it is read |
| Medium | Image tags went on as versions (`1.25-alpine`), so no lookup would match | Fixed: the version part only; a release candidate stays marked, a date is no version |
| Medium | A compose file had no limits | Fixed: the same limits as a saved environment |
| Low | Two versions of a distribution became one system | Fixed |
| Low | "What would help" offered things that change nothing | Fixed: left out |
| Low | Removing a guard that stood before several systems connects its users to all of them | Accepted: a limit of the drawing, named in the code |
