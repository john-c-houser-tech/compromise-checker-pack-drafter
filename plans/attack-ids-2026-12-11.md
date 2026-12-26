# ATT&CK techniques in drafts (2026-12-11)

Compromise Checker's findings name MITRE ATT&CK techniques
(`plans/attack-ids-plan-2026-12-11.md` in the checker, A.1 to A.4). Its pack format
gained an optional `attack` list in checker PR #346 (A.4a): one for the pack's threat,
given to its exposure findings that say a host is or was exposed, and one on each of the
pack's own detections. A pack may name any current ATT&CK v20.1 technique that a Linux
server's findings can show, from the names file beside the format
(`checker/packs/attack_techniques.json`, 502 of them). This is the drafter's side: A.4b
in the checker's plan.

## Steps

- **E.1** Re-pin the format to the checker commit with `attack` (0aa96d5e), with its
  names file copied beside it, and the vocabulary brought up to that commit (kinds the
  checks gained since, `net.f2b_chain_rule`, the `authselect` and `resolver` sections).
  The answer gains the threat's `attack`; the pack's own detections may carry one in
  `detections_yaml`. The draft file holds `attack` after the title, and its header lists
  each technique the AI chose, by name, for the reviewer. Assembly writes the threat's
  list beside the CVEs. A draft from before E.1 names none and still assembles.
- **E.2** After a checker release that reads `attack` is out (the checker's decision 11):
  new versions of the live packs, with techniques, drafted or written by hand, reviewed
  and signed as any pack is.

## Decisions

13. **The prompt lists every technique a pack may name** (John, 2026-12-11). Without the
    list the AI works from memory, and picks IDs ATT&CK v20 revoked. Each technique is
    one line, its sub-techniques after it without the parent's name again (14,000
    characters, not 23,000). It costs about 2 cents a draft (written to the cache once,
    read from it on a second try). The per-draft cap's estimate (D6) is cautious: it counts
    the instructions on a first try and a second at 2 characters a token, so each
    character they gain is one less of linked pages. E.1 adds about 16,800: about 15,700
    for ATT&CK (the list, the rule, the format's own words) and about 1,100 for the
    vocabulary brought up to date. With typical vendor sources about 48,000 characters of
    linked pages fit instead of 65,000; PHP2Shell's five pages (about 24,000) still fit.
