"""Proposing Arch's builds from its package archive, against index pages shaped like the real
ones (archive.archlinux.org, 2026-12-25)."""

from __future__ import annotations

import pytest
import yaml

from drafter import arch, fill
from drafter import thirdparty as tp
from drafter.checkerformat import format as packformat
from drafter.feeds import FeedError
from drafter.http import FetchError
from tests.conftest import ok

CVES = ["CVE-2026-109618"]
SAID = "https://www.php.net/ChangeLog-8.php"


def page(name: str, *builds: tuple[str, str], machine: str = "x86_64") -> bytes:
    rows = ['<a href="../">../</a>']
    for version, day in builds:
        file = f"{name}-{version}-{machine}.pkg.tar.zst"
        for link in (file, f"{file}.sig"):
            shown = link if len(link) < 51 else f"{link[:47]}..&gt;"
            href = link.replace("+", "%2B").replace(":", "%3A")
            rows.append(f'<a href="{href}">{shown}</a>        {day} 09:01    404K')
    head = f"<html>\n<head><title>Index of /packages/{name[0]}/{name}/</title></head>\n<body>\n"
    return (head + "<hr><pre>" + "\n".join(rows) + "\n</pre><hr></body>\n</html>\n").encode()


PHP = (
    ("8.4.20-1", "03-Sep-2025"), ("8.5.9-1", "28-Jul-2026"), ("8.5.12-1", "24-Sep-2026"),
    ("8.5.12-2", "20-Oct-2026"), ("8.5.13-1", "21-Oct-2026"), ("8.5.14-1", "17-Dec-2026"),
)  # fmt: skip


def asked(names="php-fpm", version="8.5.13", source=SAID):
    return arch.read_asked([[f"{names}={version}", source]])


@pytest.fixture
def archive(fetcher):
    for name in ("php", "php-fpm"):
        fetcher.add(arch.listing_url(name), ok(page(name, *PHP)))
    return fetcher


@pytest.fixture(autouse=True)
def known(monkeypatch):
    """The store has the CVE, and it touches no watched product."""
    monkeypatch.setattr(tp, "unknown_cves", lambda ctx, cves: [])


def propose(ctx, wanted):
    return tp.propose(ctx, CVES, [], None, wanted)


def test_the_first_build_with_upstream_s_fix_is_proposed(ctx, archive):
    [found], _, gaps = propose(ctx, asked("php,php-fpm"))
    assert (found.key, found.release, found.fixed, gaps) == ("arch php", "arch", "8.5.13-1", [])
    assert found.binary_names == ["php", "php-fpm"] and not found.confirm
    text = " ".join(found.evidence)
    assert SAID in text and "8.5.13-1, uploaded 2026-10-21" in text
    # A build of the older version made just before may be a patched one: named, to check.
    assert "8.5.12-2 (2026-10-20), 8.5.12-1 (2026-09-24), 8.5.9-1" in text
    assert "https://archlinux.org/packages/?name=php," in text
    assert found.source == "https://archive.archlinux.org/packages/p/php/"


def test_no_build_with_the_fix_yet(ctx, archive):
    [found], _, _ = propose(ctx, asked(version="8.5.15"))
    assert found.fixed is None and "8.5.14-1, uploaded 2026-12-17, is Arch's newest" in " ".join(
        found.evidence
    )
    assert "Confirm with none only if" in found.note


def test_a_version_from_before_an_epoch_is_not_the_fix(ctx, fetcher):
    fetcher.add(arch.listing_url("x"), ok(page(
        "x", ("20230101-1", "01-Jan-2023"), ("1:8.5.12-1", "01-Sep-2026"),
        ("1:8.5.13+r2-1.1", "21-Oct-2026"),
    )))  # fmt: skip
    [found], _, _ = propose(ctx, asked("x"))
    assert found.fixed == "1:8.5.13+r2-1.1"
    assert any("isn't 8.5.13 itself" in line for line in found.evidence)


def test_a_version_from_before_the_epoch_isnt_the_fix_with_no_older_build_between(ctx, fetcher):
    fetcher.add(arch.listing_url("x"), ok(page(
        "x", ("20240101-1", "01-Jan-2024"), ("1:8.5.13-1", "21-Oct-2026"),
        ("1:8.5.14-1", "17-Dec-2026"),
    )))  # fmt: skip
    [found], _, _ = propose(ctx, asked("x"))
    assert found.fixed == "1:8.5.13-1"


def first(upstream, *versions):
    builds = [arch.Build(f"{v}-1", "2026-10-01") for v in versions]
    at = arch.first_fixed(builds, upstream)
    return None if at is None else builds[at].upstream


def test_arch_s_spelling_of_a_letter_in_the_version():
    # Real listings: pacman puts 1.9.5 and 1.9.5.p1 above upstream's 1.9.5p2.
    sudo = ("1.9.4.p2", "1.9.5", "1.9.5.p1", "1.9.5.p2", "1.9.6", "1.9.16", "1.9.16.p2")
    assert first("1.9.5p2", *sudo) == first("1.9.5.p2", *sudo) == "1.9.5.p2"
    assert first("1.9.16p2", *sudo) == "1.9.16.p2" and first("1.9.17p1", *sudo) is None
    openssl = ("1.1.1.m", "1.1.1.q", "1.1.1.w")
    assert first("1.1.1w", *openssl) == "1.1.1.w" and first("1.1.1", *openssl) == "1.1.1.m"
    assert first("9.8p1", "9.7p1", "9.8p1", "9.9p1") == "9.8p1"


@pytest.mark.parametrize(
    "version, upstream, expected",
    [
        ("8.5.13", "8.5.13", True), ("8.5.13.0", "8.5.13", True), ("8.5", "8.5.0", True),
        ("8.5.13+r2", "8.5.13", True), ("8.10", "8.9", True), ("6.19.12.arch1", "6.19.12", True),
        ("10.0.10.sdk110", "10.0.10", True), ("8.5.13", "8.5.13rc1", True),
        ("8.5.13.1", "8.5.13rc1", True), ("1.0rc1", "1.0beta2", True),
        ("8.5.12", "8.5.13", False), ("8.5.13rc1", "8.5.13", False),
        ("8.5.13.rc1", "8.5.13", False), ("8.5.13_beta1", "8.5.13", False),
        ("8.5.13.RC1", "8.5.13", False), ("8.5.13~dev", "8.5.13", False),
        ("1.0beta2", "1.0rc1", False), ("1.0", "1.0.1", False), ("1.2.r5.gabc", "1.2.3", False),
        # Not known: taken as not reaching it.
        ("8.5.13.git20260101", "8.5.13", False), ("1.0p1", "1.0rc1", False),
    ],
)  # fmt: skip
def test_in_doubt_a_version_doesnt_reach_the_fix(version, upstream, expected):
    assert arch.reaches(version, upstream) is expected


def test_a_build_on_another_release_line_is_asked_about_not_proposed(ctx, fetcher):
    # Shaped like the real listing: Arch went from 1.1.1.q to 3.0.5.
    fetcher.add(arch.listing_url("openssl"), ok(page(
        "openssl", ("1.1.1.q-1", "05-Jul-2022"), ("3.0.5-1", "01-Nov-2022"),
        ("3.0.7-2", "03-Nov-2022"),
    )))  # fmt: skip
    found, _, [gap] = propose(ctx, asked("openssl", "1.1.1w"))
    assert found == [] and gap.key == "arch openssl"
    assert "3.0.5-1 is on another release line than 1.1.1w" in gap.reason
    assert len(gap.reason) <= 120  # as much as fill shows
    [found], _, _ = propose(ctx, asked("openssl", "3.0.7"))
    assert found.fixed == "3.0.7-2"


@pytest.mark.parametrize(
    "version, upstream, expected",
    [
        ("8.5.14", "8.5.12", True), ("1.9.17.p1", "1.9.16p2", True), ("9.9p1", "9.8p1", True),
        ("260", "259", True), ("6.19.12.arch1", "6.19.12", True), ("2", "2.0.0", True),
        ("8.5.1", "8.4.27", False), ("7.0.arch1", "6.19.12", False), ("4", "3.0.1", False),
    ],
)  # fmt: skip
def test_a_release_line_is_the_numbers_before_the_last(version, upstream, expected):
    assert arch.same_line(version, upstream) is expected


def test_a_watched_product_that_isnt_there_is_named(ctx):
    with pytest.raises(tp.ThirdPartyError, match="--watch no:such isn't a product"):
        tp.propose(ctx, CVES, [], "no:such", asked())


def test_a_pre_release_is_before_the_release():
    assert first("8.5.13", "8.5.12", "8.5.13rc1", "8.5.13", "8.5.14") == "8.5.13"
    # pacman puts 8.5.13.rc1 after 8.5.13, so only what follows it is surely fixed.
    assert first("8.5.13", "8.5.12", "8.5.13", "8.5.13.rc1", "8.5.14") == "8.5.14"
    assert first("8.0", "8.5.12", "8.5.13") == "8.5.12"


def test_each_package_s_own_builds_are_in_the_evidence(ctx, fetcher):
    fetcher.add(arch.listing_url("a"), ok(page("a", *PHP[:3], PHP[4])))
    fetcher.add(arch.listing_url("b"), ok(page("b", *PHP[:5])))
    [found], _, _ = propose(ctx, asked("a,b"))
    text = "\n".join(found.evidence)
    assert found.binary_names == ["a", "b"] and "b: the builds before it: 8.5.12-2" in text
    assert text.count("fix: 8.5.13-1") == 1  # the same for both: said once


def test_a_cve_not_read_yet_is_a_gap_for_sury_and_remi(ctx, archive, store, monkeypatch):
    monkeypatch.setattr(tp, "unknown_cves", lambda ctx, cves: cves)
    found, _, gaps = propose(ctx, asked())
    assert [g.key for g in gaps] == ["watched products"] and "Sury's and Remi's" in gaps[0].reason
    run = tp.record_run(store, CVES, found, gaps, "2026-12-25T00:00:00+00:00")
    text = tp.render(found, CVES, gaps, run)
    assert not tp.reads_repositories(text)
    _, _, problems = tp.confirmed_entries(text, CVES, store)
    assert any("CVE-2026-109618" in p for p in problems)


def test_a_name_added_by_hand_is_named(ctx, archive, store):
    found, _, _ = propose(ctx, asked())
    run = tp.record_run(store, CVES, found, [], "2026-12-25T00:00:00+00:00")
    text = tp.render(found, CVES, [], run).replace("confirm = false", "confirm = true")
    assert tp.confirmed_entries(text, CVES, store)[2] == []
    text = text.replace('["php-fpm"]', '["chromium", "php-fpm"]')
    [problem] = tp.confirmed_entries(text, CVES, store)[2]
    assert "added by hand" in problem and "chromium" in problem


def test_only_the_package_s_own_x86_64_builds_are_read():
    text = page("php", ("8.5.13-1", "21-Oct-2026")).decode()
    other = page("php-fpm", ("9.0-1", "22-Oct-2026")).decode()
    old = page("php", ("9.1-1", "22-Oct-2026"), machine="i686").decode()
    odd = page("php", ("9.2-rc1", "22-Oct-2026")).decode()
    mixed = text.replace("</pre>", other + old + odd + "</pre>")
    assert [b.version for b in arch.parse_listing(mixed, "php")] == ["8.5.13-1"]
    with pytest.raises(FeedError, match="cut off"):
        arch.parse_listing(text[:-60], "php")


def test_a_package_that_cant_be_read_is_a_gap_fill_asks_about(ctx, archive, store):
    archive.add(arch.listing_url("gone"), FetchError("HTTP 404", status=404))
    archive.add(arch.listing_url("empty"), ok(page("empty")))
    archive.add(arch.listing_url("cut"), ok(b"<html>"))
    found, _, gaps = propose(ctx, asked("php-fpm,gone,empty,cut"))
    assert [p.binary_names for p in found] == [["php-fpm"]]
    assert [g.key for g in gaps] == ["arch gone", "arch empty", "arch cut"]
    run = tp.record_run(store, CVES, found, gaps, "2026-12-25T00:00:00+00:00")
    _, unconfirmed, problems = tp.confirmed_entries(tp.render(found, CVES, gaps, run), CVES, store)
    assert unconfirmed == 1 and [p.split(":")[0] for p in problems] == [
        "arch gone", "arch empty", "arch cut",
    ]  # fmt: skip


def test_packages_fixed_at_different_builds_are_proposed_apart(ctx, archive):
    archive.add(arch.listing_url("php-cgi"), ok(page("php-cgi", ("8.5.14-1", "17-Dec-2026"))))
    found, _, _ = propose(ctx, asked("php,php-fpm,php-cgi"))
    assert [(p.key, p.fixed) for p in found] == [
        ("arch php", "8.5.13-1"), ("arch php-cgi", "8.5.14-1"),
    ]  # fmt: skip


def confirmed(found, edit=lambda t: t, confirm=True):
    text = tp.render(found, CVES)
    if confirm:
        text = text.replace("confirm = false", "confirm = true")
    return tp.confirmed_entries(edit(text), CVES)[0]


def test_a_confirmed_proposal_is_an_entry_the_checker_reads(ctx, archive):
    found, _, _ = propose(ctx, asked("php,php-fpm"))
    [entry] = confirmed(found)
    assert (entry.versions, entry.fixed, entry.origin) == (None, "8.5.13-1", "arch")
    text = fill.render_yaml(fill.Draft(cves=CVES, binary_filter=[], entries=[entry]))
    [package] = yaml.safe_load("exposure:\n" + text)["exposure"]["packages"]
    read = packformat.Package.model_validate(package)
    assert (read.release, read.fixed, read.omarchy) == ("arch", "8.5.13-1", False)
    # Unconfirmed, it is named under a pattern no build has: can't judge, never fixed.
    [entry] = confirmed(found, confirm=False)
    assert (entry.versions, entry.fixed) == ("~unconfirmed-php", None)
    packformat.Package.model_validate(
        {"release": "arch", "binary_names": entry.binary_names, "versions": entry.versions,
         "fixed": None, "source": entry.source}
    )  # fmt: skip


@pytest.mark.parametrize(
    "old, new",
    [
        ('fixed = "8.5.13-1"', 'fixed = "8.5.13"'),
        ('fixed = "8.5.13-1"', 'fixed = "8.5.13-1.el9"'),
        ('versions = ""', 'versions = "*"'),
        ('release = "arch"', 'release = "rhel:9"'),
        ('release = "arch"', 'release = "ubuntu:24.04"'),
        ('source = "https://archive.archlinux.org', 'source = "https://example.org'),
        ("packages/p/php-fpm/", "packages/x/xz/"),
        ('binary_names = ["php-fpm"]', 'binary_names = ["openssl"]'),
        ('repository = "arch"', 'repository = "remi"'),
        ('repository = "arch"', 'repository = ["arch"]'),
        ('key = "arch php-fpm"', 'key = "arch"'),
    ],
)
def test_an_edit_the_drafter_wouldnt_write_is_refused(ctx, archive, old, new):
    found, _, _ = propose(ctx, asked())

    def edit(text):
        assert text.count(old) == 1
        return text.replace(old, new)

    with pytest.raises(tp.ThirdPartyError):
        confirmed(found, edit)


@pytest.mark.parametrize(
    "what, source",
    [
        ("php-fpm", SAID), ("=8.5.13", SAID), ("php,,x=8.5.13", SAID), ("php fpm=8.5.13", SAID),
        ("php=8.5.13-1", SAID), ("php=1:8.5.13", SAID), ("php=", SAID), ("php=v8.5", SAID),
        ("../x=8.5.13", SAID), ("php=8.5.13", "http://php.net/"), ("php=8.5.13", "8.5.13"),
        (",".join(f"p{n}" for n in range(51)) + "=1.0", SAID), ("p" * 71 + "=1.0", SAID),
    ],
)  # fmt: skip
def test_what_a_person_types_is_checked(what, source):
    with pytest.raises(arch.ArchError):
        arch.read_asked([[what, source]])


def test_a_package_is_given_one_version():
    with pytest.raises(arch.ArchError, match="twice"):
        arch.read_asked([["php=8.5.13", SAID], ["php-fpm,php=8.4.27", SAID]])


def test_a_threat_with_no_watched_product_can_name_arch_s_packages(ctx, monkeypatch):
    monkeypatch.setattr(tp, "load_repositories", lambda: [tp.Repositories("php:php", None, None)])
    _, [note], _ = tp.propose(ctx, CVES, [], "php:php")
    assert note.startswith("Arch: nothing proposed") and "--arch" in note
    with pytest.raises(tp.ThirdPartyError, match="--arch"):
        tp.propose(ctx, CVES, [])


def test_arch_s_and_omarchy_s_entries_for_one_package_dont_clash():
    one = fill.Entry("arch", ["php"], None, "8.5.13-1", arch.listing_url("php"), "arch")
    theirs = fill.Entry(**{**one.__dict__, "origin": "byhand", "repository": "omarchy",
                           "fixed": "8.5.13-1.1"})  # fmt: skip
    draft = fill.Draft(cves=CVES, binary_filter=[], entries=[theirs, one])
    fill._merge(draft)
    fill.sort_entries(draft)
    assert draft.conflicts == [] and [e.origin for e in draft.entries] == ["arch", "byhand"]
    assert '      repository: "omarchy"\n' in fill.render_yaml(draft)
    assert "Arch and Omarchy" not in fill.render_report(draft)
    same = fill.Entry(**{**one.__dict__, "origin": "byhand", "fixed": "8.5.12-2"})
    draft = fill.Draft(cves=CVES, binary_filter=[], entries=[one, same])
    fill._merge(draft)
    assert len(draft.conflicts) == 1  # two answers for one build


def test_an_omarchy_entry_alone_asks_about_arch_s_builds():
    theirs = fill.Entry("arch", ["php"], None, "8.5.13-1.1", "https://example.org/", "byhand",
                        repository="omarchy")  # fmt: skip
    draft = fill.Draft(cves=CVES, binary_filter=[], entries=[theirs])
    fill._merge(draft)
    [asked_about] = draft.conflicts
    assert asked_about.startswith("arch php: only Omarchy's builds")
    assert "Arch and Omarchy" in fill.render_report(draft)
