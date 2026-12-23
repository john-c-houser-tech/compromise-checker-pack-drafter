"""Suggest signs: the AI asked, before a decision, what an attack would leave on a
server. Through the real SDK with a fake Messages API: nothing here spends anything."""

from __future__ import annotations

import json
import sqlite3
import threading
import urllib.parse

import httpx2
import pytest

from drafter import cli, decisions, draft, suggest, web
from drafter.feeds import Context
from drafter.store import _SCHEMA, _STEPS, Store
from tests.conftest import NOW, FakeFetcher
from tests.test_candidates import _nvd, _pkg, _vendor
from tests.test_draft import CVE, KEY, Provider, _cve, _threat, message
from tests.test_web import PHP, Page, _card_html, _seed

GOOD = {
    "signs": [
        {
            "sign": "A shell started by the web server's worker.",
            "seen_by": "web.worker_child",
            "strength": "general",
            "quote": "",
        },
        {
            "sign": "The decoder crashes.",
            "seen_by": "kernel.segfault",
            "strength": "weak",
            "quote": "A buffer  overflow in the Brotli decoder.",
        },
    ],
    "why": "The flaw runs code in the web server.",
    "unknowns": ["No source describes an attack."],
}


def _reply(answer=None, **kw):
    return lambda body: message(body, answer or GOOD, **kw)


def _ask(store, provider, cves=(CVE,), **kw):
    ctx = Context(store=store, fetcher=FakeFetcher(), now=lambda: NOW)
    suggest.ask(store, list(cves), provider.client(), ctx, by="jch", now=lambda: NOW, **kw)
    return suggest.last(store, list(cves))


@pytest.fixture
def seeded(store):
    _cve(store, CVE)
    return store


def test_an_undecided_threat_gets_signs_and_the_cost_is_kept(seeded):
    p = Provider(_reply())
    got = _ask(seeded, p)
    [(_, body)] = p.sent
    assert body["model"] == draft.MODEL and body["max_tokens"] == suggest.MAX_TOKENS
    assert "tools" not in body and body["output_config"]["format"]["schema"] == suggest.SCHEMA
    text = body["messages"][0]["content"]
    assert "A buffer overflow in the Brotli decoder." in text and "never-sent" not in text
    first, second = got.shown["signs"]
    assert first["what"].startswith(suggest.vocabulary.CHECKS["web.worker_child"][0])
    assert first["quote"] == "" and first["source"] == ""
    assert second["source"] == f"NVD, {CVE}" and "Brotli decoder" in second["quote"]
    assert got.cost == pytest.approx(0.092) and draft.spent(seeded) == pytest.approx(0.092)
    [row] = draft.ledger(seeded)
    assert row["attempt"] is None and json.loads(row["cves"]) == [CVE]
    assert decisions.history(seeded) == []
    with pytest.raises(sqlite3.IntegrityError, match="kept"):
        seeded.db.execute("DELETE FROM ai_suggestion")


def test_what_the_checker_doesnt_have_and_made_up_quotes_are_not_shown(seeded):
    base = GOOD["signs"][0]
    answer = {
        **GOOD,
        "signs": [
            {**base, "seen_by": "web.telepathy"},
            {**base, "quote": "Attackers drop /tmp/.evil on every host."},
            {**base, "quote": "decoder"},  # in a source, but too short to be evidence
            {**base, "sign": "bidi \u202e and\x1b[31m control", "seen_by": "web_files"},
        ],
    }
    shown = _ask(seeded, Provider(_reply(answer))).shown
    assert shown["dropped"] == 1 and shown["over"] == 0 and len(shown["signs"]) == 3
    assert [s["quote"] for s in shown["signs"]] == ["", "", ""]
    assert "\u202e" not in json.dumps(shown, ensure_ascii=False)
    assert "\x1b" not in shown["signs"][2]["sign"]


def test_a_near_miss_id_is_read_and_cut_signs_are_counted(seeded):
    base = GOOD["signs"][0]
    check, (_, variants) = next((k, v) for k, v in suggest.vocabulary.CHECKS.items() if v[1])
    v = variants[0]
    names = [f"{check}.{v}", f"{check}({v})", f"{check}:{v}", f'"{check}"', f"`{check}`.", check]
    answer = {**GOOD, "signs": [{**base, "seen_by": n} for n in names * 2]}
    shown = _ask(seeded, Provider(_reply(answer))).shown
    assert {s["seen_by"] for s in shown["signs"]} == {check}
    assert len(shown["signs"]) == 8 and shown["over"] == 4 and shown["dropped"] == 0


def test_the_worst_case_is_on_record_while_the_request_is_out(seeded):
    seen = []

    def look(body):
        other = Store(seeded.path, read_only=True)
        seen.append((draft.spent(other), suggest.last(other, [CVE])))
        other.close()
        return message(body, GOOD)

    _ask(seeded, Provider(look))
    [(spent, finished)] = seen
    assert 0.12 < spent <= suggest.CAP and finished is None


def test_the_caps_are_read_inside_the_transaction_that_records(seeded, monkeypatch):
    real, inside = draft.allow_total, []

    def spy(store, *args):
        inside.append(store.db.in_transaction)
        return real(store, *args)

    monkeypatch.setattr(draft, "allow_total", spy)
    _ask(seeded, Provider(_reply()))
    assert inside == [True]


def test_an_answer_the_store_couldnt_keep_is_said(seeded, monkeypatch):
    monkeypatch.setattr(draft, "_settle", lambda *a, **kw: False)
    with pytest.raises(draft.DraftError, match="too busy to keep it"):
        _ask(seeded, Provider(_reply()))


def test_linked_pages_are_sent_and_fitted(seeded, monkeypatch):
    pages = [draft.Source(f"L{i}", f"page{i} " * 2500, i, "s", "u", linked=True) for i in range(6)]
    monkeypatch.setattr(draft, "linked_sources", lambda got: pages)
    p = Provider(_reply())
    _ask(seeded, p)
    text = p.sent[0][1]["messages"][0]["content"]
    assert "page0 " in text and "page5 " not in text
    [sent] = seeded.db.execute("SELECT sources FROM ai_suggestion").fetchone()
    assert "L0" in sent and "L5" not in sent


@pytest.mark.parametrize(
    ("kind", "text"), [("text/html", "<p>hi</p>"), ("application/json", '{"error": "proxy"}')]
)
def test_a_200_that_isnt_the_apis_is_settled_and_said(seeded, kind, text):
    def page(request):
        return httpx2.Response(200, headers={"content-type": kind}, text=text)

    p = Provider()
    p.handler = page
    with pytest.raises(draft.DraftError, match="isn't a message"):
        _ask(seeded, p)
    assert suggest.last(seeded, [CVE]).stop_reason == "failed: TypeError"
    assert draft.spent(seeded) > 0.12


@pytest.mark.parametrize(
    "text",
    ["not json", "[]", "{}", '{"signs": [1], "why": "x", "unknowns": []}',
     '{"signs": [], "why": "", "unknowns": []}', '{"signs": {}, "why": "x", "unknowns": []}',
     '{"signs": [{"sign": "x", "seen_by": "kernel.segfault", "strength": [], "quote": ""}],'
     ' "why": "x", "unknowns": 3}'],
)  # fmt: skip
def test_an_answer_that_cant_be_read_is_paid_for_and_said(seeded, text):
    with pytest.raises(draft.DraftError, match="no usable answer"):
        _ask(seeded, Provider(_reply(text=text)))
    got = suggest.last(seeded, [CVE])
    assert got.shown is None and got.cost == pytest.approx(0.092)


def test_a_cut_off_answer_isnt_used(seeded):
    with pytest.raises(draft.DraftError, match="stopped: max_tokens"):
        _ask(seeded, Provider(_reply(stop="max_tokens")))


def test_failures_are_settled_as_a_drafts_are(seeded):
    with pytest.raises(draft.DraftError, match="HTTP 400"):
        _ask(seeded, Provider(status=400))
    assert draft.spent(seeded) == 0
    with pytest.raises(draft.DraftError, match="the most it could have cost"):
        _ask(seeded, Provider(fail=httpx2.ReadTimeout("slow")))
    assert 0.12 < draft.spent(seeded) <= suggest.CAP


def test_the_caps_are_the_plans_and_shared_with_drafts(seeded, monkeypatch):
    _ask(seeded, Provider(_reply()))
    with seeded.transaction():
        seeded.db.execute("UPDATE ai_suggestion SET cost = 4.95")
    p = Provider(_reply())
    with pytest.raises(draft.DraftError, match=r"past \$5.00.*drafter web … --past-tell-mark"):
        _ask(seeded, p)
    decisions.record(seeded, _threat(seeded), "approve", "", "jch", "t1", leaves="a webshell")
    with pytest.raises(draft.DraftError, match=r"past \$5.00"):
        draft.draft(seeded, [CVE], p.client(), now=lambda: NOW)
    assert _ask(seeded, Provider(_reply()), past_tell=True).shown
    with seeded.transaction():
        seeded.db.execute("UPDATE ai_suggestion SET cost = 9.95 WHERE id = 1")
    with pytest.raises(draft.DraftError, match=r"plan's \$10.00"):
        _ask(seeded, p, past_tell=True)
    monkeypatch.setattr(suggest, "CAP", 0.01)
    with pytest.raises(draft.DraftError, match=r"over the \$0.01 a suggestion may cost$"):
        _ask(seeded, p, past_tell=True)
    assert p.sent == []


def test_linked_pages_make_way_for_the_cap_and_vendor_records_dont():
    vendor = draft.Source("NVD", "v" * 1000, 1, None, "u")
    pages = [draft.Source(f"L{i}", "x" * 20_000, i, None, "u", linked=True) for i in range(6)]
    kept = suggest.fit([CVE], [vendor, *pages])
    assert kept[0] is vendor and suggest._worst([CVE], kept) <= suggest.CAP
    assert kept[1:] == pages[: len(kept) - 1] and 2 <= len(kept) < 7


def test_schema_9_moves_up_and_keeps_what_was_spent(tmp_path):
    path = tmp_path / "drafter.sqlite3"
    db = sqlite3.connect(path)
    db.executescript(_SCHEMA + "".join(_STEPS[n] for n in range(2, 10)) + "PRAGMA user_version=9;")
    db.execute(
        "INSERT INTO ai_request (sent_at, cves, decision_id, model, attempt, cost)"
        " VALUES ('t', '[]', 1, 'm', 1, 1.75)"
    )
    db.commit()
    db.close()
    s = Store(path)
    assert draft.spent(s) == 1.75 and suggest.last(s, [CVE]) is None
    s.close()


# the page


@pytest.fixture
def page(tmp_path):
    s = Store(tmp_path / "drafter.sqlite3")
    _seed(s)
    # The card needs something fetched to ask about.
    s.db.execute("UPDATE nvd SET description = 'PHP runs code out of memory.'")
    s.close()
    provider = Provider(_reply())
    site = web.Site(home=tmp_path, port=0, by="jch", now=lambda: NOW, days=60,
                    ai=provider.client, feed_fetcher=FakeFetcher)  # fmt: skip
    server = web.make_server(site)
    site.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    got = Page(site, server)
    got.provider = provider
    yield got
    server.shutdown()
    server.server_close()


def _press(page, headers=None, **fields):
    fields = {"after": "0", "reason": "", "leaves": "", **fields}
    form = dict(urllib.parse.parse_qsl(page.form(**fields), keep_blank_values=True))
    form.pop("verdict")
    sent = {"Origin": page.origin, "Content-Type": "application/x-www-form-urlencoded"}
    return page.request(
        "POST", "/suggest", urllib.parse.urlencode(form), {**sent, **(headers or {})}
    )


def test_the_button_asks_once_and_the_card_shows_it(page):
    _, html = page.request("GET")
    assert html.count('formaction="/suggest#t-cve-2026-109618"') == 1  # not on the kernel's
    assert page.provider.sent == []  # looking costs nothing
    response, _ = _press(page)
    assert response.status == 303 and response.getheader("Location") == "/#t-cve-2026-109618"
    _, html = page.request("GET")
    card = _card_html(html, PHP[0])
    assert "A shell started by the web server&#39;s worker." in card
    assert (
        "The AI's inference: no matching quote in the sources." in card and "Suggest again" in card
    )
    assert 'name="after" value="1"' in card and "Undecided" in card
    # the box stays the person's to fill
    assert 'name="leaves" rows="2" maxlength="500"></textarea>' in card
    # a double click, or a tab from before the answer, doesn't pay again
    assert _press(page)[0].status == 303 and len(page.provider.sent) == 1
    assert _press(page, after="1")[0].status == 303 and len(page.provider.sent) == 2


class Watched:
    """The page's lock, saying when a second press has come to wait on it."""

    def __init__(self):
        self.lock, self.waiting = threading.Lock(), threading.Event()

    def __enter__(self):
        if not self.lock.acquire(blocking=False):
            self.waiting.set()
            self.lock.acquire()

    def __exit__(self, *exc):
        self.lock.release()


def test_two_presses_at_once_pay_once(page):
    page.site.asking = watched = Watched()
    inside, second = threading.Event(), []

    def slow(body):
        inside.set()
        second.append(watched.waiting.wait(4))
        return message(body, GOOD)

    page.provider.replies = [slow]
    got = []
    presses = [threading.Thread(target=lambda: got.append(_press(page)[0].status)) for _ in "ab"]
    presses[0].start()
    assert inside.wait(4)
    presses[1].start()
    for t in presses:
        t.join(8)
    assert second == [True]  # it was waiting while the first was out
    assert got == [303, 303] and len(page.provider.sent) == 1


def test_a_failed_second_try_leaves_the_first_answer_up(page):
    _press(page)
    page.provider.status = 529
    assert _press(page, after="1")[0].status == 502
    card = _card_html(page.request("GET")[1], PHP[0])
    assert "A shell started by" in card and "brought no usable answer (HTTP 529)" in card
    assert 'name="after" value="2"' in card


def _joined(page):
    """The hourly run, mid-request: a lower-numbered CVE joins, so the card's anchor moves."""
    s = Store(page.site.store_path)
    cve = "CVE-2026-100001"
    _nvd(s, cve, "2026-10-21T00:00:00.000000Z")
    _vendor(s, cve, "ubuntu", [_pkg("ubuntu:24.04", "php8.3")])
    _vendor(s, cve, "redhat", [_pkg("rhel:9", "php")])
    s.close()


@pytest.mark.parametrize("typed", ["", "half an answer"])
def test_a_threat_that_changes_while_asked_loses_nothing(page, typed):
    def reply(body):
        _joined(page)
        return message(body, GOOD)

    page.provider.replies = [reply]
    response, html = _press(page, leaves=typed)
    assert response.status == 409
    top = html[: html.index('id="judge"')]
    assert "changed while the AI was asked" in top and "A shell started by" in top
    assert f"{typed}</textarea>" in _card_html(html, "CVE-2026-100001")


def test_a_failure_while_the_threat_changes_is_said(page):
    def reply(body):
        _joined(page)
        return message(body, text="not json")

    page.provider.replies = [reply]
    response, html = _press(page, leaves="typed")
    assert response.status == 409 and "typed</textarea>" in html
    assert "No suggestion: no usable answer" in html[: html.index('id="judge"')]


def test_signs_that_couldnt_be_used_dont_read_as_nothing_to_see(page):
    signs = [{**GOOD["signs"][0], "seen_by": "web.telepathy"}]
    page.provider.replies = [_reply({**GOOD, "signs": signs})]
    _press(page)
    _, html = page.request("GET")
    assert "No usable signs:" in html and "found nothing the checker" not in html


def test_an_answer_about_a_decided_threat_shows_outside_its_fold(page):
    page.post(page.form())
    assert _press(page)[0].status == 303
    card = _card_html(page.request("GET")[1], PHP[0])
    assert card.index("Suggested by the AI") < card.index("<summary>Decide again")


def test_the_page_waits_for_a_busy_store_and_passes_the_mark_on(page, monkeypatch):
    seen = {}

    def ask(store, *args, past_tell, **kw):
        seen.update(wait=store.db.execute("PRAGMA busy_timeout").fetchone()[0], past=past_tell)
        raise draft.DraftError("stop")

    monkeypatch.setattr(suggest, "ask", ask)
    page.site.past_tell = True
    _press(page)
    assert seen == {"wait": 120000, "past": True}


def test_the_command_line_passes_the_mark_on(tmp_path, monkeypatch):
    got = []

    def make(site):
        got.append(site.past_tell)
        raise OSError("not started")

    monkeypatch.setattr(web, "make_server", make)
    monkeypatch.setenv("DRAFTER_HOME", str(tmp_path))
    cli.main(["web"])
    cli.main(["web", "--past-tell-mark"])
    assert got == [False, True]


def test_what_was_typed_is_kept(page):
    response, html = _press(page, leaves="half an answer", reason="maybe")
    assert response.status == 200
    assert "half an answer</textarea>" in html and "maybe</textarea>" in html
    assert "A shell started by" in html
    assert "half an answer" not in json.dumps(page.provider.sent[0][1])


def test_nothing_the_checker_can_see_is_said(page):
    page.provider.replies = [_reply({"signs": [], "why": "It is <b>browser</b> side.",
                                     "unknowns": []})]  # fmt: skip
    _press(page)
    _, html = page.request("GET")
    assert "The AI found nothing the checker could see." in html
    assert "It is &lt;b&gt;browser&lt;/b&gt; side." in html


def test_a_failure_is_said_on_the_card(page):
    page.provider.status = 529
    response, html = _press(page, leaves="typed")
    assert response.status == 502 and "typed</textarea>" in html
    assert "No suggestion: the API answered HTTP 529" in _card_html(html, PHP[0])


def test_a_threat_that_changed_is_not_asked_about(page):
    response, html = _press(page, families="ruby", signs="")
    assert response.status == 409 and "nothing was asked" in html
    assert page.provider.sent == []


def test_a_threat_that_has_gone_gives_back_what_was_typed(page):
    response, html = _press(page, cves="CVE-2026-1111", signs="", leaves="my signs", reason="why")
    assert response.status == 409 and "here is your reason: why" in html and "my signs" in html


def test_a_threat_that_lost_its_first_cve_says_so_at_the_top(page):
    # The button's address names a card that isn't there: the browser stays at the top.
    _, html = _press(page, cves=f"CVE-2025-1111,{PHP[0]}", signs="")
    assert html.count("nothing was asked") == 2


def test_the_forms_guards_hold_here_too(page):
    assert _press(page, headers={"Origin": "https://evil.example"})[0].status == 403
    assert _press(page, headers={"Sec-Fetch-Site": "cross-site"})[0].status == 403
    assert _press(page, token="x")[0].status == 403  # noqa: S106 - a wrong one
    assert _press(page, after="x")[0].status == 400
    assert page.provider.sent == []


def test_without_a_key_there_is_no_button(page, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert web._ai_client() is None
    page.site.ai = None
    _, html = page.request("GET")
    assert "formaction" not in html and "Suggest signs is off" in html
    assert _press(page)[0].status == 503
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    assert web._ai_client()().max_retries == 0
