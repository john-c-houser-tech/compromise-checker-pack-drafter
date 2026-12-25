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
from drafter.checkerformat.versions import VersionError, alpm_vercmp, pacman_compare
from drafter.feeds import Context, FeedError
from drafter.fill import _PACKAGE, _URL
from drafter.http import FetchError

ARCHIVE = "https://archive.archlinux.org/packages/"
HISTORY = "https://archlinux.org/packages/?name={name}"  # links to the package's commits
RELEASE = "arch"
MAX_LISTING = 16 * 1024 * 1024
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
        if not sep or not all(_PACKAGE.fullmatch(n) for n in names):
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


def first_fixed(builds: list[Build], upstream: str) -> int | None:
    """The first build that has the fix, by its place in the list: at or above upstream's
    version, as every later one is. (A version from before an epoch, 20230101 before
    1:8.5.12, can compare above it and hold no fix.)"""
    first = None
    for n in range(len(builds) - 1, -1, -1):
        if alpm_vercmp(builds[n].upstream, upstream) < 0:
            break
        first = n
    return first


def _evidence(name: str, builds: list[Build], at: int | None, asked: Asked) -> list[str]:
    said = f"upstream fixed it in {asked.upstream}: {asked.source}"
    if at is None:
        newest = builds[-1]
        return [said, f"{newest.version}, uploaded {newest.day}, is Arch's newest, and before it"]
    build = builds[at]
    lines = [said, f"fix: {build.version}, uploaded {build.day}"]
    if build.upstream != asked.upstream:
        lines.append(f"its version isn't {asked.upstream} itself: check that it holds the fix")
    before = builds[max(0, at - 3) : at]
    if before:
        lines.append(
            "the builds before it: "
            + ", ".join(f"{b.version} ({b.day})" for b in reversed(before))
            + ". If one was patched for this, write its version into fixed: its commit says why"
            f" it was built ({HISTORY.format(name=urllib.parse.quote(name))}, Source Files)"
        )
    return lines


def proposals(ctx: Context, wanted: list[Asked], report: list) -> list:
    """One proposal for each group of packages with one answer. A package whose listing
    can't be read, or has no builds, is a gap: named in the file, and asked for by `fill`."""
    from drafter.thirdparty import Gap, Proposal

    out = []
    for asked in wanted:
        groups: dict[str | None, list[str]] = {}
        evidence: dict[str | None, list[str]] = {}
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
            fixed = builds[at].version if at is not None else None
            groups.setdefault(fixed, []).append(name)
            evidence.setdefault(fixed, _evidence(name, builds, at, asked))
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
                    evidence=evidence[fixed],
                    note=(
                        f"the first Arch build with upstream {asked.upstream}, by its version"
                        if fixed
                        else f"no Arch build with upstream {asked.upstream} yet. Confirm only if"
                        " Arch's build is affected (every build then reads vulnerable);"
                        " unconfirmed, it reads can't judge"
                    ),
                )
            )
    return out
