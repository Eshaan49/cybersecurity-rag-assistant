"""Regression tests for searches that used to miss, run on the frozen CISA catalogue."""

import pytest

from benchmarks.run_benchmark import load_benchmark
from cybersecurity_rag.api import _retrieve
from cybersecurity_rag.bm25 import BM25Retriever
from cybersecurity_rag.config import Settings


@pytest.fixture(scope="module")
def catalogue():
    records = load_benchmark()[1]
    return records, BM25Retriever(records)


def find(catalogue, question, top_n=5):
    records, index = catalogue
    return _retrieve(question, records, index, Settings(), top_n)


def test_log4j_finds_log4j2_records(catalogue):
    found = {record["cveID"] for record in find(catalogue, "Log4j", 2)}
    assert found == {"CVE-2021-44228", "CVE-2021-45046"}


@pytest.mark.parametrize("question,vendor", [("F5 vulnerabilities", "F5"), ("HP", "Hewlett Packard (HP)")])
def test_two_letter_vendors_are_searchable(catalogue, question, vendor):
    assert find(catalogue, question)[0]["vendorProject"].strip() == vendor


def test_ransomware_question_uses_cisa_flag(catalogue):
    records, _ = catalogue
    found = find(catalogue, "Which vulnerabilities are used in ransomware campaigns?", len(records))
    flagged = [r for r in records if r["knownRansomwareCampaignUse"] == "Known"]
    assert len(found) == len(flagged) > 300
    assert found[0]["dateAdded"] == max(r["dateAdded"] for r in flagged)


def test_ransomware_question_keeps_the_vendor(catalogue):
    found = find(catalogue, "Fortinet vulnerabilities used by ransomware groups")
    assert found
    assert all(r["knownRansomwareCampaignUse"] == "Known" for r in found)
    assert found[0]["vendorProject"].strip() == "Fortinet"


def test_ransomware_question_about_unflagged_vendor_does_not_substitute_others():
    record = {"cveID": "CVE-2024-0001", "vendorProject": "Acme", "product": "Widget",
              "vulnerabilityName": "Acme flaw", "shortDescription": "x", "knownRansomwareCampaignUse": "Unknown"}
    other = dict(record, cveID="CVE-2024-0002", vendorProject="Other", vulnerabilityName="Other flaw",
                 knownRansomwareCampaignUse="Known")
    pair = ([record, other], BM25Retriever([record, other]))
    assert [r["cveID"] for r in find(pair, "Acme ransomware")] == ["CVE-2024-0001"]
    assert find(pair, "Nonexistentco ransomware") == []
