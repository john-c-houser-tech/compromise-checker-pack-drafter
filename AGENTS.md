# AGENTS.md — Compromise Checker pack drafter

Instructions for coding agents (OpenCode and others) working in this
repository. Read them before making changes.

## What this project is

A tool that helps a person write, check and assemble threat packs for
Compromise Checker. It reads public vulnerability feeds (KEV, NVD, OSV, Red
Hat, Ubuntu), lists candidate threats, fills in fixed versions from vendor
data, drafts detections with an AI within set caps, and writes a pack
proposal into a clone of `compromise-checker-packs` for a person to review
and sign. AGPL-3.0. Python 3.12 or later.

## Commands you can run

- Set up: `uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[dev]"`
- Lint: `ruff check .` · Format check: `ruff format --check .`
- Tests: `pytest -q -rs`, as CI runs them. CI clones `compromise-checker`
  and `compromise-checker-packs` beside this repository (`../`); without
  them the comparisons with the checker and the signed packs are skipped
  (`-rs` shows which), so run with both clones in place before pushing.
- Full bar: `ruff check . && ruff format --check . && pytest -q -rs`

## Where work goes

- Branch from `dev`; open pull requests against `dev`. The maintainer alone
  merges `dev` into `main`. Never push to `main` or force-push.
- Stage files by name (`git add <path>`), never `git add -A` or `git add .`.
- One logical change per pull request. Its description says what changed,
  why, the maintainer's decision it carries out (with the date), and what the
  reviews found and how each point was fixed.
- If something is merged straight into `main`, merge `main` back into `dev`
  afterwards.
- The feeds timer and the web page run from their own install,
  `~/.local/share/pack-drafter/venv` (`contrib/systemd/`). After a change
  merges into `dev`, reinstall that venv before running branch code against
  the shared store, so the timer and the branch never read it with two
  versions.

## Decisions and reviews

- Design, scope, cost and wording decisions are the maintainer's. Ask, one
  question at a time, with a recommendation; record the answer in the dated
  plan in `plans/` and, where it sets a value, in a code comment with the
  date ("D6, raised from $0.50 for B.1 (John, 2026-11-09)").
- Every code pull request gets independent reviews before the maintainer
  merges it: at least two, and a re-review after substantial fixes. Give
  reviewers the code, not the author's conclusions.

## Hard rules (do not break)

- **The drafter never signs or publishes a pack.** It holds no key. It
  writes a proposal into a clone of the packs repository; a person reviews
  it, signs it by hand and publishes it there.
- **Public data only.** Never feed it evidence from a real server.
- **The scope rule.** A threat gets a pack only if it is being exploited and
  leaves signs on a server the checker can see: approving one says what the
  attack leaves, and there is no pack without detections.
- **`drafter/checkerformat/` is a copy** of the checker's pack format,
  pinned to `CHECKER_COMMIT`. Never edit it by hand: copy it again from the
  checker at the new commit, and `tests/test_draft.py` compares the two. When
  re-pinning, update the bands in `drafter/vocabulary.py` from the checker's
  `docs/checks.md` at that commit (`tests/test_weights.py`), and read `LIMITS` there
  against the checker's code (`tests/test_suggest.py` holds the facts it rests on).
- **AI spending caps** (`drafter/draft.py`): `PER_DRAFT_CAP`, `TOTAL_CAP`
  and `TELL_AT`, and `CAP` in `drafter/suggest.py`. Changing one is the maintainer's decision. Drafting needs
  `ANTHROPIC_API_KEY`; tests never call the API.
- **The store's schema** (`SCHEMA_VERSION` in `drafter/store.py`): bump it
  for any change to the tables, with the migration, since an older drafter
  refuses a store at another version.
- **Tests run at a fixed clock** (`NOW` in `tests/conftest.py`). A test that
  needs the real time opts out with `@pytest.mark.real_clock`; never compare
  fixed dates with today's.

## Validation

Before committing a code change, run the full bar with the checker and
packs clones beside the repository. Commit scope should be one logical
change.
