"""Suggest signs: the AI asked, before a decision, what an attack would leave on a
server. Through the real SDK with a fake Messages API: nothing here spends anything."""

from __future__ import annotations

import json
import sqlite3
import threading
import urllib.parse

import httpx2
import pytest

from drafter import decisions, draft, suggest, web
from drafter.feeds import Context
from drafter.store import _SCHEMA, _STEPS, Store
from tests.conftest import NOW, FakeFetcher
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
    assert shown["dropped"] == 1 and len(shown["signs"]) == 3
    assert [s["quote"] for s in shown["signs"]] == ["", "", ""]
    assert "\u202e" not in json.dumps(shown, ensure_ascii=False)
    assert "\x1b" not in shown["signs"][2]["sign"]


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
    with pytest.raises(draft.DraftError, match=r"over the \$0.01"):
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
    assert "The AI's inference: no source says it." in card and "Suggest again" in card
    assert 'name="after" value="1"' in card and "Undecided" in card
    # the box stays the person's to fill
    assert 'name="leaves" rows="2" maxlength="500"></textarea>' in card
    # a double click, or a tab from before the answer, doesn't pay again
    assert _press(page)[0].status == 303 and len(page.provider.sent) == 1
    assert _press(page, after="1")[0].status == 303 and len(page.provider.sent) == 2


def test_two_presses_at_once_pay_once(page):
    gate, inside = threading.Event(), threading.Event()

    def slow(body):
        inside.set()
        assert gate.wait(4)
        return message(body, GOOD)

    page.provider.replies = [slow]
    got = []
    presses = [threading.Thread(target=lambda: got.append(_press(page)[0].status)) for _ in "ab"]
    presses[0].start()
    assert inside.wait(4)
    presses[1].start()
    gate.set()
    for t in presses:
        t.join(5)
    assert got == [303, 303] and len(page.provider.sent) == 1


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
    assert "Nothing the checker can see." in html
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
