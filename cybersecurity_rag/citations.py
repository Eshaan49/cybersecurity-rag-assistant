"""Check that an AI answer only names CVEs that were in the retrieved evidence."""

from .retrieval import CVE_RE


def unsupported_cves(answer, evidence):
    """Return CVE IDs the answer mentions that no evidence record supports, in order."""
    supported = set()
    for record in evidence:
        text = " ".join(str(record.get(field) or "") for field in ("cveID", "shortDescription", "notes"))
        supported.update(cve.upper() for cve in CVE_RE.findall(text))
    mentioned = dict.fromkeys(cve.upper() for cve in CVE_RE.findall(answer))
    return [cve for cve in mentioned if cve not in supported]
