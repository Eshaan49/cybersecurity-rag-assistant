"""Catalogue refresh, AI call limits, citation checks and responsiveness."""

import threading

import pytest
from fastapi.testclient import TestClient

from cybersecurity_rag import api
from cybersecurity_rag.catalog import CatalogStore
from cybersecurity_rag.cisa import CISADataError
from cybersecurity_rag.citations import unsupported_cves
from cybersecurity_rag.config import ConfigurationError, Settings
from cybersecurity_rag.limits import GenerationLimiter

RECORD = {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
          "vulnerabilityName": "Apache Log4j2 flaw", "shortDescription": "Remote code execution."}


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def test_catalogue_is_cached_refreshed_and_survives_an_outage():
    clock, results = Clock(), [[RECORD], [RECORD, dict(RECORD, cveID="CVE-2024-0001")], CISADataError("down")]
    calls = []

    def load():
        calls.append(1)
        result = results[len(calls) - 1]
        if isinstance(result, Exception):
            raise result
        return result

    store = CatalogStore(load, 100, clock)
    first = store.get()
    assert store.get() is first and len(calls) == 1
    clock.now = 101
    second = store.get()
    assert len(second[0]) == 2
    clock.now = 202
    assert store.get() is second and len(calls) == 3
    assert store.get() is second and len(calls) == 3  # waits before retrying


def test_first_load_failure_is_reported():
    def load():
        raise CISADataError("down")
    with pytest.raises(CISADataError):
        CatalogStore(load, 100).get()


def test_limiter_allows_again_after_a_minute():
    clock = Clock()
    limiter = GenerationLimiter(2, clock)
    assert [limiter.allow() for _ in range(3)] == [True, True, False]
    clock.now = 60
    assert limiter.allow()


def test_chat_over_the_limit_still_returns_evidence(monkeypatch):
    monkeypatch.setattr(api, "generate_answer", lambda *_: "Answer")
    app = api.create_app(Settings(gemini_api_key="k", gemini_calls_per_minute=1), fetcher=lambda _: [RECORD])
    client = TestClient(app)
    replies = [client.post("/api/v1/chat", json={"question": "Log4j"}).json() for _ in range(2)]
    assert [r["answer_status"] for r in replies] == ["generated", "rate_limited"]
    assert replies[1]["evidence"][0]["cveID"] == "CVE-2021-44228"


def test_invented_cves_are_reported(monkeypatch):
    monkeypatch.setattr(api, "generate_answer", lambda *_: "See CVE-2021-44228 and cve-2099-12345.")
    app = api.create_app(Settings(gemini_api_key="k"), fetcher=lambda _: [RECORD])
    reply = TestClient(app).post("/api/v1/chat", json={"question": "Log4j"}).json()
    assert reply["unsupported_cves"] == ["CVE-2099-12345"]
    assert unsupported_cves("CVE-2021-44228", [RECORD]) == []


def test_slow_ai_answer_does_not_block_other_requests(monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow(*_):
        started.set()
        release.wait(10)
        return "Answer"

    monkeypatch.setattr(api, "generate_answer", slow)
    app = api.create_app(Settings(gemini_api_key="k"), fetcher=lambda _: [RECORD])
    with TestClient(app) as client:
        chat = threading.Thread(target=client.post, args=("/api/v1/chat",), kwargs={"json": {"question": "Log4j"}})
        chat.start()
        assert started.wait(5)
        health = []
        probe = threading.Thread(target=lambda: health.append(client.get("/health").status_code))
        probe.start()
        probe.join(3)
        blocked = probe.is_alive()
        release.set()
        chat.join()
        probe.join()
    assert not blocked and health == [200]


def test_ransomware_filter_on_listing():
    flagged = dict(RECORD, cveID="CVE-2024-0001", knownRansomwareCampaignUse="Known")
    client = TestClient(api.create_app(Settings(), fetcher=lambda _: [RECORD, flagged]))
    body = client.get("/api/v1/cves", params={"ransomware": "true"}).json()
    assert body["total"] == 1 and body["items"][0]["cveID"] == "CVE-2024-0001"


@pytest.mark.parametrize("value", ["0", "-1", "ten"])
def test_bad_limits_are_rejected(value):
    with pytest.raises(ConfigurationError):
        Settings.from_env({"GEMINI_CALLS_PER_MINUTE": value})
