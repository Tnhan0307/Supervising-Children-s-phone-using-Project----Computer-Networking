"""N1 viết DNS core. N2 quản lý listener/lifecycle trong windows.py."""

from functools import partial
from ipaddress import ip_address
import json
from pathlib import Path

import dns.resolver
import tldextract

from shared.models import Category, DNSQuery, DNSResult, DomainRecord, Policy, SafeSearchMapping

extract_domain = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    extra_suffixes=("test",),
)


def load_categories_from_json(
    path: str | Path,
    *,
    require_reviewed: bool = False,
) -> dict[str, Category]:
    """Load domain->Category map from N3's classification JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    mapping: dict[str, Category] = {}
    for entry in raw:
        record = DomainRecord.model_validate(entry)
        if require_reviewed and not record.reviewed:
            continue
        mapping[record.domain] = record.category
    return mapping


def ask_dns(qname: str, qtype: str, server_ip: str) -> tuple[list[str], int]:
    upstream = dns.resolver.Resolver(configure=False)
    upstream.nameservers = [server_ip]
    try:
        answer = upstream.resolve(qname, qtype, search=False, lifetime=2.0)
    except dns.resolver.LifetimeTimeout as exc:
        raise TimeoutError("DNS trả lời quá chậm") from exc
    answers = [record.to_text() for record in answer]
    return answers, answer.rrset.ttl


class FilteringDNS:
    def __init__(
        self,
        exempt_domains=None,
        categories=None,
        resolver=None,
        *,
        upstream_ip=None,
        safesearch_mappings=None,
    ):
        # Danh sách miễn chặn exempt_domains (không bao giờ chặn).
        self.exempt_domains = set(exempt_domains) if exempt_domains else set()
        self.categories = dict(categories) if categories else {}
        # resolver là hàm hỏi địa chỉ IP từ DNS upstream, trả về (answers, ttl_sec).
        self.resolver = resolver

        if self.resolver is None and upstream_ip is not None:
            ip = ip_address(upstream_ip)
            if ip.is_loopback:
                raise ValueError("Upstream DNS cannot be a loopback address")
            self.resolver = partial(ask_dns, server_ip=upstream_ip)

        self.safesearch_mappings: dict[str, SafeSearchMapping] = {}
        for mapping in safesearch_mappings or []:
            if mapping.reviewed:
                self.safesearch_mappings[mapping.search_domain] = mapping

    def resolve(self, query: DNSQuery, policy: Policy) -> DNSResult:
        if not isinstance(query, DNSQuery):
            raise ValueError("Query is not valid")
        if not isinstance(policy, Policy):
            raise ValueError("Policy is not valid")

        qname: str = query.qname
        report_domain = self.registrable_domain(qname) or None
        if qname not in self.exempt_domains:
            has_domain_rule = False
            for rule in policy.domain_rules:
                same_domain = qname == rule.domain
                is_subdomain = rule.include_subdomains and qname.endswith("." + rule.domain)

                if not (same_domain or is_subdomain):
                    continue
                has_domain_rule = True
                if rule.action == "block":
                    return DNSResult(
                        action="block",
                        answers=[],
                        ttl_sec=30,
                        report_domain=report_domain,
                        reason=rule.reason,
                    )

            if not has_domain_rule:
                category = self.classify(qname)
                for category_rule in policy.category_rules:
                    if category_rule.category == category and category_rule.action == "block":
                        return DNSResult(
                            action="block",
                            answers=[],
                            ttl_sec=30,
                            report_domain=report_domain,
                            reason=f"The {category.value} is blocked",
                        )

        mapping = None
        if policy.safesearch and qname not in self.exempt_domains:
            mapping = self.safesearch_mapping(qname)
        lookup_name = mapping.forced_domain if mapping is not None else qname
        if mapping is not None and query.qtype == "CNAME":
            return DNSResult(
                action="safesearch",
                answers=[mapping.forced_domain + "."],
                ttl_sec=30,
                report_domain=report_domain,
                reason="Safesearch is activating",
            )

        if self.resolver is None:
            return DNSResult(
                action="error",
                answers=[],
                ttl_sec=0,
                report_domain=None,
                reason="No configuration DNS",
                error_code="NOT_IMPLEMENTED",
            )

        for attempt_connection in range(1, 3):
            try:
                answers, ttl_sec = self.resolver(lookup_name, query.qtype)
                break
            except TimeoutError:
                if attempt_connection == 2:
                    return DNSResult(
                        action="error",
                        answers=[],
                        ttl_sec=0,
                        report_domain=None,
                        reason="DNS Server too late",
                        error_code="UPSTREAM_TIMEOUT",
                    )

        return DNSResult(
            action="safesearch" if mapping is not None else "allow",
            answers=answers,
            ttl_sec=ttl_sec,
            report_domain=report_domain,
            reason="DNS Replied",
        )

    def registrable_domain(self, qname: str) -> str:
        return extract_domain(qname).top_domain_under_public_suffix

    def classify(self, qname: str) -> Category:
        category = self.categories.get(qname)
        if category is not None:
            return category
        domain = self.registrable_domain(qname)
        if not domain:
            return Category.UNCLASSIFIED
        return self.categories.get(domain, Category.UNCLASSIFIED)

    def safesearch_mapping(self, qname: str) -> SafeSearchMapping | None:
        return self.safesearch_mappings.get(qname)
