# The candidate page (A.4)

`drafter web` serves the candidate list as a page, where a person approves or
rejects each threat. It drafts nothing, and sends nothing to the AI unless **Suggest
signs** is pressed (below): an approval is the go-ahead
a later stage (A.5) will need (it spends AI money, then a person's review and
signature), and a rejection says why not.

    drafter web [--port 8089] [--origin https://packs.localhost:8443] [--days 30]
                [--packs ~/Projects/compromise-checker-packs]
    drafter decisions          # every decision, newest first

## When to approve (A.4b, John, 2026-11-08)

Each card asks one question: would someone running Compromise Checker want a
pack for this? **Approve** when all of these hold:

- it's **exploited**: on CISA's list, or CISA says active (only these, and a
  person's own report with its source, put a threat on the page at all);
- it **leaves signs on a server** that the checker could look for: files, log
  lines, processes, accounts, changed settings. The form asks for them in a line,
  and an approve isn't recorded without it. If the honest answer is "nothing",
  reject: the checker answers "was this server broken into?", and a pack with
  nothing to look for can only say a server was open to something;
- the attacked code is **in the packages listed**, not only in a product built on
  them (GitLab on Ruby, say);
- someone can **reach it on a server** the tool checks, from the network or with a
  login an attacker could plausibly get;
- no signed pack **covers it** already.

**Reject** otherwise, and say which test failed: "leaves nothing on a server",
"GitLab, not Ruby", "firmware, network boot only". Whether a fix exists isn't one
of the tests: an attacked threat with no fix is when knowing what to look for
matters most.

## What each card says

For the two sections a person decides, from data the drafter already fetched
(nothing is fetched for the page, and nothing is summarised):

- **Attacks:** *Exploited* (on CISA's list, or CISA says active) or *Added by hand*
  (with the note), with CISA's own word for each CVE, "none" included.
- **What:** one line per CVE, CISA's name for it, else Red Hat's bug title.
- **Reach:** the CVSS vector in words (where from, what login, whether a user must
  act, hard to pull off, only under certain conditions), naming whose score it is:
  a score can belong to a product built on the package (GitLab's 10.0 on a Ruby
  card). NVD's own CVSS 3.1 first, then the reporting organisation's, then 3.0 the
  same way, then 4.0; CISA's scores added to others' CVEs come after all of those.
- **Ratings:** Red Hat's and Ubuntu's own. They aren't evidence of attacks, and a
  rating alone no longer puts a CVE on the page: those are counted in one line
  under "Not threats here yet" ([candidates.md](candidates.md)).
- **Fix:** the Packages line in one: fixed everywhere, nowhere, or which aren't.
- **What NVD and Red Hat say:** behind a fold, NVD's description and Red Hat's
  statement, each cut to about 600 characters, with a link to the whole record.
  Fetched text: escaped, like everything on the page, and without control or bidi
  characters (which could turn the page's own words around); read by a person only.
  The same words for several CVEs are shown once.
- **Pack** and **Covered:** with `--packs`, the page reads a local clone of
  compromise-checker-packs (`index.yaml`, then each listed `PACK.yaml`'s `cves`).
  A threat whose every CVE one signed pack names reads *Covered*: its form is
  folded behind "Decide anyway", and it isn't counted as still to decide. A pack
  naming only some of the CVEs is shown, and the form stays open. The index's
  signature isn't checked, since a wrong mark only folds a form, but each
  `PACK.yaml` must have the sha256 and version the index lists, so a pack edited
  in the clone (a draft, another branch) doesn't count. Anything odd in the clone
  (a pack missing or edited, an id that doesn't match, a path outside it, YAML
  anchors or aliases, which packs don't use, or nesting past 32 levels) marks
  nothing Covered and says so at the top. A pack naming no CVEs covers nothing.
  Once someone decides a Covered threat, it shows as decided.

Kernel and set-aside cards keep their plain list of signals.

## What it shows

The same sections as `drafter candidates list`, for the last 30 days: **Can
judge** and **Third-party builds** with a form each; **Kernels** (a notice only,
plan D2) and **Set aside** (changed in `setaside.toml`, not here) without one.
Below them, the CVEs that aren't threats here yet, and every decision made.

The window goes by each CVE's first sign of an attack, as the list's does. A threat no one has
decided stays on the page after its first sign leaves the window, marked "Before
the 30 days", until someone decides it. The page reads back 180 days (as far as
`candidates refresh` keeps vendor records current), and never before 2026-10-08,
its first window: threats from before the page existed are history, not a backlog.
These older CVEs are grouped among themselves only, so the window's threats are
grouped exactly as `drafter candidates list` groups them.

A CVE that was ever decided is settled once it leaves the window: its last
decision stands, so ageing alone never reopens one. That includes a threat that
read Look again (its packages or section changed) and wasn't decided again while
in the window. Decided threats and notices leave with their window.

Feeds that need a look are named at the top, since the list may then be missing
threats. `drafter candidates list` shows each threat's decision too (over its own
window, 30 days by default).

## Decisions

- **A reason to reject**, one line, at most 1,000 characters. An approve may go
  without one (A.4b): it rests on what the card showed, and a reject is the
  decision someone will ask about later. The store holds the rule too.
- **What it would leave on a server, to approve** (2026-11-10), one line, at most
  500 characters, kept with the decision and shown on the card, in the history
  and by `drafter decisions`. A reject needs none and keeps none. And every CVE
  under an approve has a sign of an attack. The store holds both rules itself (a
  trigger, CVE by CVE), so nothing that writes to it can approve without them. Approves made
  before the rule have no answer and stay as they are.
- **An approve from before the rule that covered a CVE with no sign of an attack**
  reads **Look again**, naming the CVE (Ruby's, made on 2026-11-08 with a CVE that
  only Red Hat's rating had listed). It stays on the page, past the 30 days, until
  it is decided again; deciding again covers the attacked CVEs alone.
  `drafter draft`, `drafter pack template` and `drafter pack write` refuse to work
  from such an approve, so the threats approved on a rating alone (.NET and
  ca-certificates; Java and edk2 were rejected since) get no new draft or pack
  version. The packs already published are not touched.
- **Append-only.** A decision is never changed or removed (the store refuses
  both). Deciding again adds a new decision that stands in front of the old one;
  both stay in the record.
- **Kept with what was shown.** The list groups CVEs into threats afresh on every
  run, so a decision keeps the CVEs, section and package families it was made on.
  A threat stands under a decision only while all three still match. It reads
  **Look again**, with its form back, if a CVE joined it, one of the decision's
  CVEs is now in another threat, its CVEs were decided apart, it moved section
  (third-party to vendor packages, say), or its package families changed. A CVE
  that has only aged off the list doesn't count.
- **A reject comes back if attacks are reported after it.** Each decision keeps
  the signs of attacks it was made with (on CISA's list, CISA's "active", added by
  hand), CVE by CVE. A reject reads **Look again** when one of its CVEs that had no
  sign of attacks gains one, or one only added by hand gains CISA's, even after the
  30 days (as far back as the page reads). A CVE CISA already called attacked
  doesn't come back when CISA lists it too: that's the same evidence, and the
  reject was made knowing it. A sign re-dated (CISA re-stamps its ratings in
  batches) isn't a new one. An approve doesn't come back this way, and nor does a
  reject made before schema 5, which didn't keep its signs. The form carries the
  signs its card showed, so a decision sent from a page loaded before a new sign
  arrived is refused (409) and the threat shown as it now stands, the reason kept
  in its box.
- **Checked against the list as it is now.** A form for a threat whose CVEs,
  section or package families changed since the page loaded is refused (409);
  the page shows the threat as it now stands, with the reason kept in its box.

## Suggest signs (John, 2026-12-23)

"What would it leave on a server?" is the hardest question on the card, and it comes
before any draft. **Suggest signs**, on the form, asks the AI that one question and
shows one line above the form: **Likely yes**, **Likely no** or **Unsure**, the chance,
and the reason in a few words. The signs, the reasoning and what the sources leave open
are folded under Details. A failed later try never hides an answer already there.
The box stays the person's to fill, and a suggestion never approves or rejects.

- **What is sent:** the vendors' own records for the card's CVEs and the pages they
  link to, fetched by B.1's rules (`docs/draft.md`). Never anything typed on the page.
- **What the AI is told about the checker:** the title of every check, event type and
  snapshot section, and for the ones suggestions lean on most, where they stop seeing
  (`LIMITS` in `drafter/vocabulary.py`): Java servers aren't among the web servers whose
  child programs are checked, access logs are read only if the owner shares them, and so
  on. It writes its reasoning before its verdict. Drafts aren't given these limits yet.
- **What is shown:** each sign names the built-in check, event type or snapshot
  section that would show it; one naming anything the checker doesn't have is left
  out and counted. It says whether the sign points to this threat, could come from any
  break-in that ran code, or shows on healthy servers too. A quote is looked up in the
  sources sent: found, it is shown with its source, for the person to judge whether it
  supports the sign; otherwise the sign reads as the AI's inference.
- **The chance** is the AI's own estimate that an attack leaves signs the checker could
  use, not a measured rate. 70% and up reads *Likely yes*, 30% and down *Likely no*. An
  answer its signs don't bear out reads *Unsure*, with why and without the chance: every
  sign was left out, or it is a yes with no sign, only weak ones, or one that wasn't weak
  left out.
- **Use this**, with a yes none of whose signs were left out (for any reason), puts the
  reason shown, without the verdict or the chance, in the box after anything typed
  there, to edit. It records nothing and asks nothing.
- **How far to trust it:** each decision keeps the latest answer its card showed (schema
  11), and the Decisions table shows that verdict. Above it, yeses and noes are counted
  apart, each threat once by its latest decision. The AI only says whether signs are
  left; a person may reject for another reason ("GitLab, not Ruby"), so the count alone
  doesn't measure it.
- **Cost:** one request, no second try, to the drafts' model, at most $0.30 at its
  worst. It counts in the same $10 plan cap and stops at the same $5 mark as drafts
  ([draft.md](draft.md), Spending); `drafter web --past-tell-mark` goes on past the
  mark, once John has said so. `drafter spend` lists each one. Linked pages are left
  out to fit the $0.30; if the vendors' records alone don't fit, nothing is sent.
- **A second press while one is running** (a double click, another tab) waits for the
  first and shows its answer, rather than paying twice.
- **Kept:** every request, its sources and its answer (`ai_suggestion`, schema 10). A
  card shows the last one for exactly its CVEs, so a CVE joining asks afresh.

It needs an API key, which the page's service reads from its own file (the hourly run
never holds it). Without one the card says the button is off:

    umask 077; mkdir -p ~/.config/pack-drafter
    echo "ANTHROPIC_API_KEY=$(op read 'op://Personal/Anthropic API Key/notesPlain')" \
      > ~/.config/pack-drafter/web.env
    cp contrib/systemd/pack-drafter-web.service ~/.config/systemd/user/
    systemctl --user daemon-reload
    systemctl --user restart pack-drafter-web

## Sources you add (B.2, D9)

An approved threat's card has **Sources you added**: an address field, the pages
added so far (each with **Take back**), and the addresses the pages already read
give that nothing has read, each with **Add**. It is for pages no record links to:
a researcher's write-up, a first sighting, a bulletin whose address isn't given.
At most four a threat, counted across its approves: deciding again keeps them.
The next draft sends them after the vendors' records and before the linked pages,
and keeps them longest when the cap needs room (`docs/draft.md`). A page the drafter
reads already (a vendor's record, or one it links to that the drafter fetches by
itself) isn't added again; one the linked pages give, one hop further, is offered. That includes the links a page names in its link text ("NCSC-NL's
repository"), read from its HTML: the links in its main content to other sites, not
its menus, footers, share links or CVE records, listed before addresses written out
in its words, 15 at most.

The one-hop list needs the linked pages read. A draft reads them, but so does
**Read the linked pages** on the card, for nothing: it fetches them by B.1's rules
(the five kinds, the allowed hosts, at most six, each kept as a fetch, nothing sent
to the AI), so the list fills before the first draft, and the draft then reads the
same pages from the store if within the day.

**Add** is the only time the page fetches an address a person typed or picked, and
only that one (`drafter/added.py`):

- https on the default port, with no login in the address;
- every address the name resolves to must be public (never private, loopback,
  link-local or reserved), and the connection goes to the address checked, so a
  second lookup can't swap in another;
- each redirect held to the same, at most five;
- at most 4 MiB, and only HTML, plain text or JSON;
- kept as a fetch (feed `added`), and what happened kept too: a page that
  couldn't be read is listed with why. Nothing is deleted; taking one back is
  recorded.

The same guards as a decision apply to the form (below), and a source is added
only to a threat's current approve.

## Safety

It is for one person on one laptop (plan D7): it listens on 127.0.0.1 only and has
no login. Any site open in the same browser could still send a form to it, so a
decision, an added source, a request for signs or a press of Use this is taken only when:

- the `Origin` is the page's own (`--origin`, or 127.0.0.1 and localhost on its
  port), and `Sec-Fetch-Site`, when the browser sends it, says same-origin. (The
  page's referrer policy is `same-origin`, not `no-referrer`: with `no-referrer`
  a browser sends `Origin: null` on the page's own forms, and `null` is refused,
  since sandboxed frames on any site send it too);
- the form carries the token of this run of the server (restarting it means
  loading the page again);
- it is an ordinary form post of at most 16 KB; and
- the `Host` is one the page answers to, which also stops a hostile name being
  pointed at 127.0.0.1 to read the page.

One slow client can't hold up the page (a thread per request).
Everything shown, the feeds' words and the AI's, is escaped. The page runs no scripts,
and its Content-Security-Policy allows none; it can't be framed.

## Running it

It runs from the same install as the hourly timer
([`feeds.md`](feeds.md), "Running it every hour"), so the two always agree on the
store's schema:

    cp contrib/systemd/pack-drafter-web.service ~/.config/systemd/user/
    systemctl --user daemon-reload
    systemctl --user enable --now pack-drafter-web.service

After each install, restart it (`systemctl --user restart pack-drafter-web`): it
keeps the code it started with. The first open after an install that moves the
store up a schema fills the new columns from the pages already kept (schema 5:
about a minute on a 180-day store), whether that is the page or the hourly run.
The move marks the fill as owed and the fill clears the mark, so one cut short is
done again by the next command or page start. And a Caddy block, like the other local services:

    packs.localhost:8443 {
    	bind 127.0.0.1 ::1
    	tls internal
    	reverse_proxy 127.0.0.1:8089
    }

Try a branch on a copy of the store, on another port:

    DRAFTER_HOME=/some/where .venv/bin/drafter web --port 8099 --origin http://127.0.0.1:8099

The page's fonts are Atkinson Hyperlegible, under the SIL Open Font Licence
([`drafter/static/fonts/OFL.txt`](../drafter/static/fonts/OFL.txt)).
