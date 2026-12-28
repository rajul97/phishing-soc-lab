import socket

import pytest

from app.modules.common import defang, edit_distance, lookalike_of, registered_domain
from app.modules.data import expected, load
from app.modules.url_analysis import analyse_domain, analyse_url


@pytest.mark.parametrize("row", load("urls"), ids=lambda r: r["record_id"])
def test_url_findings(row):
    r = analyse_url(row["url"], row["link_text"], [u for u in row["redirect_chain"].split(";") if u])
    assert r.codes == expected(row), row["reasoning"]


@pytest.mark.parametrize("row", load("domains"), ids=lambda r: r["record_id"])
def test_domain_findings(row):
    assert analyse_domain(row["domain"]).codes == expected(row), row["reasoning"]


def test_analysis_never_opens_a_network_connection(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    for row in load("urls"):
        analyse_url(row["url"])


@pytest.mark.parametrize("host,want", [("a.b.example", "b.example"), ("mail.shop.co.uk", "shop.co.uk"), ("co.uk", "co.uk"), ("203.0.113.1", "203.0.113.1"), ("", ""), ("X.Example.", "x.example")])
def test_registered_domain(host, want):
    assert registered_domain(host) == want


@pytest.mark.parametrize("domain", ["microsoft.example", "northgate-dental.example", "signal.example", "parcels.example", "soft.example", "payroll.example"])
def test_ordinary_names_are_not_lookalikes(domain):
    assert lookalike_of(domain) is None


@pytest.mark.parametrize("url", ["", "http://", "https://[bad", "http://a.example:99999/", "not a url", "ftp://a.example/x"])
def test_bad_urls_are_reported_as_invalid(url):
    r = analyse_url(url)
    assert {f.code for f in r.findings} == {"INVALID_INPUT"} and r.codes == set()


def test_helpers():
    assert edit_distance("abcd", "abdc") == 1 and edit_distance("", "ab") == 2
    assert defang("https://a.example/x?u=b@c.example") == "hxxps://a[.]example/x?u=b[@]c[.]example"
