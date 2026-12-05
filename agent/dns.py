"""N1 viết DNS core. N2 quản lý listener/lifecycle trong windows.py."""
from shared.models import Category, DNSQuery, DNSResult, Policy, SafeSearchMapping


class FilteringDNS:
    def resolve(self, query: DNSQuery, policy: Policy) -> DNSResult:
        raise NotImplementedError("N1: allowlist ưu tiên, DNS, SafeSearch, TTL và fallback")

    def registrable_domain(self, qname: str) -> str:
        raise NotImplementedError("N1: IDNA + Public Suffix List offline được ghim phiên bản")

    def classify(self, qname: str) -> Category:
        raise NotImplementedError("N1: tra bảng phân loại N3; fallback unclassified theo policy")

    def safesearch_mapping(self, qname: str) -> SafeSearchMapping | None:
        raise NotImplementedError("N1: tra mapping có nguồn và ngày xác minh, trả None nếu không có")
