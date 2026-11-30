# Contributing to the pack drafter

The drafter helps a person write, check and assemble threat packs. It holds
no signing key and can't publish anything, so contributions are code and
tests.

## Running it

```
uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[dev]"
.venv/bin/pytest
```

## Useful contributions

- Feeds (KEV, NVD, OSV, Red Hat, Ubuntu) are the easiest entry point: a new
  source, or a fix to how a source's data is parsed, is a self-contained PR.
- Version-filling accuracy improvements, with vendor URLs as evidence.
- Detection scaffolding: proposing detection candidates the drafter should
  consider. Keep the scope rule: a threat is listed only if it is being
  exploited and leaves signs on a server the checker can see.

## Rules of the house

- The drafter never signs or publishes a pack. It writes a proposal in a
  clone of the packs repository, for a person to review and sign by hand.
- It reads public data only. No evidence from real machines, ever.
- Python 3.12 or later (CI runs 3.12 and 3.15). Feeds are read with the
  standard library.
- `drafter/checkerformat/` is a copy of the checker's pack format, pinned to
  `CHECKER_COMMIT`: don't edit it by hand. Copy it again from the checker, and
  a test compares the two.
- Run `ruff check .`, `ruff format --check .` and `pytest` before pushing, as
  CI does. Tests run at a fixed clock (`tests/conftest.py`); a test that needs
  the real time says so with `@pytest.mark.real_clock`.

## Reviews

Pull requests go into `dev`; the maintainer merges `dev` into `main`. CI must
be green.
