from unittest.mock import Mock

import pytest

from shared.models import Category, DNSQuery, Policy
from tests.fixtures.examples import EXAMPLES


@pytest.fixture
def filtering_dns_class():
    pytest.importorskip("tldextract")
    pytest.importorskip("dns.resolver")

    from agent.dns import FilteringDNS

    return FilteringDNS


@pytest.fixture
def policy():
    return Policy.model_validate({**EXAMPLES["Policy"], "safesearch": False})


@pytest.mark.parametrize("qname", ["example.com", "www.example.com"])
def test_matching_domain_rule_blocks_before_calling_upstream(filtering_dns_class, policy, qname):
    resolver = Mock()
    dns = filtering_dns_class(resolver=resolver)

    result = dns.resolve(DNSQuery(qname=qname, qtype="A"), policy)

    assert result.action == "block"
    assert result.answers == []
    assert result.report_domain == "example.com"
    assert result.reason == policy.domain_rules[0].reason
    resolver.assert_not_called()


@pytest.mark.parametrize(
    ("qtype", "answer"),
    [("A", "192.0.2.1"), ("AAAA", "2001:db8::1")],
)
def test_domain_rule_matches_whole_labels_and_keeps_upstream_ttl(
    filtering_dns_class, policy, qtype, answer
):
    resolver = Mock(return_value=([answer], 120))
    dns = filtering_dns_class(resolver=resolver)
    query = DNSQuery(qname="notexample.com", qtype=qtype)

    result = dns.resolve(query, policy)

    assert result.action == "allow"
    assert result.answers == [answer]
    assert result.ttl_sec == 120
    resolver.assert_called_once_with(query.qname, qtype)


def test_domain_rule_can_exclude_subdomains(filtering_dns_class, policy):
    policy.domain_rules[0].include_subdomains = False
    dns = filtering_dns_class(resolver=Mock(return_value=(["192.0.2.1"], 120)))

    result = dns.resolve(DNSQuery(qname="www.example.com", qtype="A"), policy)

    assert result.action == "allow"


def test_exempt_domain_is_allowed_even_if_policy_blocks_it(filtering_dns_class, policy):
    resolver = Mock(return_value=(["192.0.2.1"], 120))
    dns = filtering_dns_class(exempt_domains=["www.example.com"], resolver=resolver)

    result = dns.resolve(DNSQuery(qname="www.example.com", qtype="A"), policy)

    assert result.action == "allow"
    resolver.assert_called_once_with("www.example.com", "A")


def test_classification_uses_registrable_domain_and_local_overrides(filtering_dns_class):
    dns = filtering_dns_class(
        categories={
            "example.co.uk": Category.EDUCATION,
            "games.example.co.uk": Category.GAMES,
        }
    )

    assert dns.registrable_domain("www.example.co.uk") == "example.co.uk"
    assert dns.classify("www.example.co.uk") == Category.EDUCATION
    assert dns.classify("games.example.co.uk") == Category.GAMES
    assert dns.classify("unknown.test") == Category.UNCLASSIFIED


@pytest.mark.parametrize("use_explicit_allow", [False, True], ids=["category-block", "domain-allow"])
def test_dns_uses_category_when_no_domain_rule_matches(
    filtering_dns_class, policy, use_explicit_allow
):
    for rule in policy.category_rules:
        if rule.category == Category.GAMES:
            rule.action = "block"
    if use_explicit_allow:
        policy.domain_rules[0].action = "allow"
    else:
        policy.domain_rules.clear()
    resolver = Mock(return_value=(["192.0.2.1"], 120))
    dns = filtering_dns_class(categories={"example.com": Category.GAMES}, resolver=resolver)

    result = dns.resolve(DNSQuery(qname="www.example.com", qtype="A"), policy)

    if use_explicit_allow:
        assert result.action == "allow"
        resolver.assert_called_once_with("www.example.com", "A")
    else:
        assert result.action == "block"
        assert result.report_domain == "example.com"
        resolver.assert_not_called()


def test_dns_retries_after_one_upstream_timeout(filtering_dns_class, policy):
    resolver = Mock(side_effect=[TimeoutError(), (["192.0.2.1"], 60)])
    dns = filtering_dns_class(resolver=resolver)

    result = dns.resolve(DNSQuery(qname="example.test", qtype="A"), policy)

    assert resolver.call_count == 2
    assert result.action == "allow"
    assert result.answers == ["192.0.2.1"]
    assert result.ttl_sec == 60


def test_dns_returns_error_after_two_upstream_timeouts(filtering_dns_class, policy):
    resolver = Mock(side_effect=TimeoutError)
    dns = filtering_dns_class(resolver=resolver)

    result = dns.resolve(DNSQuery(qname="example.test", qtype="A"), policy)

    assert resolver.call_count == 2
    assert result.action == "error"
    assert result.error_code == "UPSTREAM_TIMEOUT"
    assert result.answers == []


def test_safesearch_redirects_only_reviewed_mappings(filtering_dns_class, policy):
    from shared.models import SafeSearchMapping

    policy.safesearch = True
    reviewed = SafeSearchMapping(
        search_domain="www.google.com",
        forced_domain="forcesafesearch.google.com",
        source="fixture official doc",
        reviewed=True,
    )
    unreviewed = SafeSearchMapping(
        search_domain="www.example.test",
        forced_domain="safe.example.test",
        source="fixture draft",
        reviewed=False,
    )
    resolver = Mock(return_value=(["203.0.113.10"], 300))
    dns = filtering_dns_class(resolver=resolver, safesearch_mappings=[reviewed, unreviewed])

    cname = dns.resolve(DNSQuery(qname="www.google.com", qtype="CNAME"), policy)
    assert cname.action == "safesearch"
    assert cname.answers == ["forcesafesearch.google.com."]
    resolver.assert_not_called()

    a_res = dns.resolve(DNSQuery(qname="www.google.com", qtype="A"), policy)
    assert a_res.action == "safesearch"
    assert a_res.answers == ["203.0.113.10"]
    resolver.assert_called_once_with("forcesafesearch.google.com", "A")

    draft_res = dns.resolve(DNSQuery(qname="www.example.test", qtype="A"), policy)
    assert draft_res.action == "allow"
    resolver.assert_called_with("www.example.test", "A")


def test_load_categories_from_n3_classification_json(filtering_dns_class):
    from pathlib import Path
    from agent.dns import load_categories_from_json

    data_path = Path(__file__).parents[2] / "data" / "classification.json"
    categories = load_categories_from_json(data_path, require_reviewed=False)
    assert len(categories) >= 200
    assert categories["hcmus.edu.vn"] == Category.EDUCATION

    dns = filtering_dns_class(categories=categories)
    assert dns.classify("www.hcmus.edu.vn") == Category.EDUCATION

