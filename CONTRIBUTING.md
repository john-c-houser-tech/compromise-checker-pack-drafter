# Contributing to the pack drafter

The drafter helps a person write, check and assemble threat packs. It holds
no signing key and cannot publish anything, so contributions are code and
tests only.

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

- The drafter never writes or signs a pack. It only produces a proposal in a
  clone of the packs repository, for a person to review by hand.
- It reads public data only. No evidence from real machines, ever.
- Keep `drafter/collector`-style code compatible with the generous Python
  versions the feeds expose; tests run against 3.12+.

## Reviews

CI must be green. Squash merges preferred for small changes.