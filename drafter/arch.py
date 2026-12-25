"""Proposed entries for Arch's own builds, for a person to confirm (as A.3b's are).

Arch keeps no record that says which of its builds fixes a CVE: its security tracker
had one CVE from 2026 when this was written, and none of the live packs' (John,
2026-12-25). It ships upstream's releases, though, and its package archive lists
every build with its date. So a person gives the upstream version that fixed the
problem, with where that is said, and the drafter proposes the first Arch build at or
above it.

What that can't see: a fix Arch patched into an older version before moving to the new
one. A host with the patched build then reads "vulnerable", the safe way round, and the
evidence names the builds just before the proposed one, so a person can check them and
write an earlier fix by hand.

Only Arch's own builds are judged by these entries. On Omarchy the checker tells its
repository's builds apart (Compromise Checker, docs/packs.md).
"""

from __future__ import annotations

import functools
import html
import re
import urllib.parse
from dataclasses import dataclass

from drafter.checkerformat.format import PACMAN_VERSION
from drafter.checkerformat.versions import VersionError, pacman_compare
from drafter.feeds import Context, FeedError
from drafter.fill import _PACKAGE, _URL
from drafter.http import FetchError

ARCHIVE = "https://archive.archlinux.org/packages/"
HISTORY = "https://archlinux.org/packages/?name={name}"  # links to the package's commits
RELEASE = "arch"
MAX_LISTING = 16 * 1024 * 1024
MAX_NAME = 70  # a proposal's key holds it
MAX_NAMES = 50  # an entry's, in the checker's format
# Upstream's version, as pacman would write it: no epoch, no release.
UPSTREAM = re.compile(r"[0-9][A-Za-z0-9.+_~]{0,59}")
# One row of the archive's index: the link, then the upload's date.
_ROW = re.compile(
    r'<a href="(?P<href>[^"<>]{1,400})">[^<]{0,400}</a>\s{1,200}'
    r"(?P<day>\d{2})-(?P<month>[A-Z][a-z]{2})-(?P<year>\d{4}) \d{2}:\d{2}"
)
_FILE = re.compile(
    r"(?P<name>.+)-(?P<version>[^-]+-[^-]+)-(?P<arch>x86_64|any)\.pkg\.tar\.(?:zst|xz|gz)"
)
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class ArchError(ValueError):
    pass


@dataclass(frozen=True)
class Asked:
    """What a person said: these packages are fixed at this upstream version, says source."""

    names: tuple[str, ...]
    upstream: str
    source: str


@dataclass(frozen=True)
class Build:
    version: str  # as pacman shows it: 1:2.0-1
    day: str  # when it was uploaded: 2026-10-22

    @property
    def upstream(self) -> str:
        """Its version without the epoch and Arch's release."""
        return self.version.split(":", 1)[-1].rpartition("-")[0]


def read_asked(pairs: list[list[str]] | None) -> list[Asked]:
    """`--arch NAMES=VERSION SOURCE`, each checked."""
    out: list[Asked] = []
    given: set[str] = set()
    for what, source in pairs or []:
        listed, sep, upstream = what.rpartition("=")
        names = tuple(dict.fromkeys(n.strip() for n in listed.split(",")))
        if not sep or not all(_PACKAGE.fullmatch(n) and len(n) <= MAX_NAME for n in names):
            raise ArchError(f"--arch is NAMES=VERSION, like php,php-fpm=8.5.12: {what[:100]!r}")
        if len(names) > MAX_NAMES:
            raise ArchError(f"--arch takes at most {MAX_NAMES} packages at a time")
        if not UPSTREAM.fullmatch(upstream):
            raise ArchError(
                "--arch: the version is upstream's own (8.5.12), without an epoch or Arch's"
                f" release (-1): {upstream[:100]!r}"
            )
        if not _URL.fullmatch(source):
            raise ArchError(f"--arch: where upstream says so, an https address: {source[:100]!r}")
        if twice := sorted(given & set(names)):
            raise ArchError(f"--arch names {', '.join(twice)} twice: one version for each package")
        given |= set(names)
        out.append(Asked(names, upstream, source))
    return out


def listing_url(name: str) -> str:
    return f"{ARCHIVE}{name[0].lower()}/{urllib.parse.quote(name, safe='')}/"


def parse_listing(text: str, name: str) -> list[Build]:
    """The package's x86_64 builds in the archive's index page, oldest version first."""
    if "</html>" not in text[-200:]:
        raise FeedError("Arch's archive: the page is cut off")
    found: dict[str, str] = {}
    for row in _ROW.finditer(text):
        file = _FILE.fullmatch(urllib.parse.unquote(html.unescape(row["href"])))
        if file is None or file["name"] != name or row["month"] not in _MONTHS:
            continue  # a signature, another architecture, the parent folder
        if not PACMAN_VERSION.fullmatch(file["version"]):
            continue
        month = _MONTHS.index(row["month"]) + 1
        found[file["version"]] = f"{row['year']}-{month:02d}-{row['day']}"
    try:
        ordered = sorted(found, key=functools.cmp_to_key(pacman_compare))
    except VersionError:
        raise FeedError("Arch's archive: a version that can't be ordered") from None
    return [Build(version, found[version]) for version in ordered]


# Words in a version. Before the release they are added to (8.5.13rc1), or after it (1.9.5p2,
# 6.19.12.arch1, 10.0.10.sdk110); any other word is neither for certain.
_BEFORE = {"dev": 0, "pre": 0, "preview": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "rc": 3}
_AFTER = frozenset(
    {"p", "pl", "patch", "r", "rev", "sdk", "arch", "sp", "post", "stable", "final", "ga", "lts"}
)


def _parts(version: str) -> list[int | str]:
    """1.9.5p2 and Arch's 1.9.5.p2 alike: [1, 9, 5, "p", 2]."""
    found = re.findall(r"[0-9]+|[a-z]+", version.lower())
    return [int(x) if x[0].isdigit() else x for x in found]


def _added(parts: list[int | str]) -> int | None:
    """What these parts, added to a version, make of it: 1 a later one, -1 an earlier one, 0
    the same, None not known."""
    if not any(parts):
        return 0  # nothing, or zeros: 8.5 and 8.5.0
    word = next(x for x in parts if x != 0)
    if isinstance(word, int):
        return 1
    numbered = parts[parts.index(word) + 1 :] != []
    if len(word) == 1 and not numbered:
        return 1  # OpenSSL's 1.1.1w
    if word in _BEFORE:
        return -1
    return 1 if word in _AFTER else None


def reaches(version: str, upstream: str) -> bool:
    """Whether a build's version is surely upstream's or a later one. pacman's own ordering
    can't say: it puts 1.9.5 and 1.9.5.p1 above 1.9.5p2, which Arch writes 1.9.5.p2. In doubt
    it isn't, so a fix is proposed too late (a fixed host reads vulnerable), never too early."""
    ours, theirs = _parts(version), _parts(upstream)
    for n, (one, two) in enumerate(zip(ours, theirs, strict=False)):
        if one == two:
            continue
        if isinstance(one, int) and isinstance(two, int):
            return one > two
        if isinstance(one, str) and isinstance(two, str):
            if len(one) == len(two) == 1 and n + 1 == len(ours) and n + 1 == len(theirs):
                return one > two  # 1.1.1w after 1.1.1m
            return one in _BEFORE and two in _BEFORE and _BEFORE[one] > _BEFORE[two]
        # A number against a word: 8.5.13.1 against 8.5.13rc1 is later, any other isn't known.
        return isinstance(one, int) and _added(theirs[n:]) == -1
    if len(ours) >= len(theirs):
        return _added(ours[len(theirs) :]) in (0, 1)
    return _added(theirs[len(ours) :]) in (0, -1)


def same_line(version: str, upstream: str) -> bool:
    """Whether a build is on the release line upstream's version is: the numbers before its
    last one, 8.5 for 8.5.12 and 1.1 for 1.1.1w. On another line a higher version can still
    lack the fix: PHP2Shell was fixed in PHP 8.4.27 and in 8.5.12, and 8.5.0 is above 8.4.27."""

    def numbers(text: str) -> list[int]:
        out = []
        for part in _parts(text):
            if not isinstance(part, int):
                break
            out.append(part)
        return out

    line = numbers(upstream)[:-1]
    ours = numbers(version)[: len(line)]
    return ours + [0] * (len(line) - len(ours)) == line


def _epoch(version: str) -> str:
    return version.partition(":")[0].lstrip("0") if ":" in version else ""


def first_fixed(builds: list[Build], upstream: str) -> int | None:
    """The first build that has the fix, by its place in the list: one that reaches upstream's
    version, as every later one does, with the epoch Arch uses now. (An epoch starts the
    numbering again: 20230101 before 1:8.5.12 reaches 8.5.13 and holds no fix.)"""
    first = None
    for n in range(len(builds) - 1, -1, -1):
        if _epoch(builds[n].version) != _epoch(builds[-1].version):
            break
        if not reaches(builds[n].upstream, upstream):
            break
        first = n
    return first


def _evidence(builds: list[Build], at: int | None, asked: Asked) -> list[str]:
    if at is None:
        newest = builds[-1]
        return [f"{newest.version}, uploaded {newest.day}, is Arch's newest: not surely the fix"]
    build = builds[at]
    lines = [f"fix: {build.version}, uploaded {build.day}"]
    if _parts(build.upstream) != _parts(asked.upstream):
        lines.append(f"its version isn't {asked.upstream} itself: check that it holds the fix")
    before = builds[max(0, at - 3) : at]
    if before:
        lines.append(
            "the builds before it: "
            + ", ".join(f"{b.version} ({b.day})" for b in reversed(before))
            + ". If one was patched for this, write its version into fixed"
        )
    return lines


def _together(asked: Asked, names: list[str], evidence: dict[str, list[str]]) -> list[str]:
    """A proposal's evidence: its first package's, and what differs for each other one."""
    first = names[0]
    lines = [f"upstream fixed it in {asked.upstream}: {asked.source}", *evidence[first]]
    for name in names[1:]:
        lines += [f"{name}: {line}" for line in evidence[name] if line not in evidence[first]]
    link = HISTORY.format(name=urllib.parse.quote(first))
    return [*lines, f"why each build was made is in its commit: {link}, Source Files"]


def proposals(ctx: Context, wanted: list[Asked], report: list) -> list:
    """One proposal for each group of packages with one answer. A package whose listing
    can't be read, that has no builds, or whose first build that high is on another release
    line, is a gap: named in the file, and asked for by `fill`."""
    from drafter.thirdparty import Gap, Proposal

    out = []
    for asked in wanted:
        groups: dict[str | None, list[str]] = {}
        evidence: dict[str, list[str]] = {}
        for name in asked.names:
            try:
                answer, _ = ctx.fetch("arch-archive", listing_url(name), max_bytes=MAX_LISTING)
                builds = parse_listing(answer.body.decode("utf-8", "replace"), name)
            except (FetchError, FeedError) as exc:
                missing = isinstance(exc, FetchError) and exc.status == 404
                why = "Arch's archive has no such package" if missing else str(exc)[:120]
                report.append(Gap(f"arch {name}", why))
                continue
            if not builds:
                report.append(Gap(f"arch {name}", "Arch's archive lists no build of it"))
                continue
            at = first_fixed(builds, asked.upstream)
            if at is not None and not same_line(builds[at].upstream, asked.upstream):
                why = (
                    f"{builds[at].version[:40]} is on another release line than"
                    f" {asked.upstream[:30]}: give --arch that line's fix"
                )
                report.append(Gap(f"arch {name}", why))
                continue
            fixed = builds[at].version if at is not None else None
            groups.setdefault(fixed, []).append(name)
            evidence[name] = _evidence(builds, at, asked)
        for fixed, names in groups.items():
            out.append(
                Proposal(
                    key=f"arch {names[0]}",
                    repository="arch",
                    release=RELEASE,
                    binary_names=sorted(names),
                    versions="",
                    fixed=fixed,
                    source=listing_url(names[0]),
                    evidence=_together(asked, names, evidence),
                    note=(
                        f"the first Arch build to reach upstream {asked.upstream}, by its version"
                        if fixed
                        else f"no Arch build surely reaches upstream {asked.upstream} yet. If one"
                        " does, write its version into fixed. Confirm with none only if"
                        " Arch's build is affected (every build then reads vulnerable);"
                        " unconfirmed, it reads can't judge"
                    ),
                )
            )
    return out
