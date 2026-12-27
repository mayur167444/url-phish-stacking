"""DNS behaviour with a fake resolver, so these run offline."""
import math
from datetime import datetime, timedelta, timezone

from ml.feature_pipeline import DNS_NAMES
from ml.features_dns import DnsCache, dns_features, get_dns_info, lookup_whois


# same class names that dnspython raises
class NXDOMAIN(Exception):
    pass


class LifetimeTimeout(Exception):
    pass


class FakeResolver:
    def __init__(self, error=None):
        self.error = error
        self.calls = []

    def __call__(self, name, rtype):
        self.calls.append((name, rtype))
        if self.error:
            raise self.error()
        records = {
            "A": ["93.184.216.34", "93.184.216.35", "93.184.217.1"],
            "MX": ["10 mail.example.com."],
            "TXT": ['"v=DMARC1; p=none"'] if name.startswith("_dmarc.") else ['"v=spf1 -all"'],
        }.get(rtype, [])
        return records, 300 if records else None


def test_successful_lookup_features():
    info = get_dns_info("www.example.com", "example.com", resolver=FakeResolver())
    f = dns_features(info, DNS_NAMES)
    assert info["status"] == "ok"
    assert f["dns_a_count"] == 3
    assert f["dns_unique_ip_prefixes"] == 2
    assert f["dns_has_spf"] == 1 and f["dns_has_dmarc"] == 1
    assert f["dns_lookup_failed"] == 0
    assert math.isnan(f["domain_age_days"]) and f["whois_missing"] == 1


def test_nxdomain():
    info = get_dns_info("gone.example.com", "example.com", resolver=FakeResolver(NXDOMAIN))
    f = dns_features(info, DNS_NAMES)
    assert info["status"] == "nxdomain"
    assert f["dns_is_nxdomain"] == 1 and math.isnan(f["dns_a_count"])


def test_timeout_retries_once_and_is_not_cached(tmp_path):
    cache = DnsCache(tmp_path / "c.db")
    resolver = FakeResolver(LifetimeTimeout)
    info = get_dns_info("slow.example.com", "example.com", cache=cache, resolver=resolver)
    assert info["status"] == "timeout"
    assert len(resolver.calls) == 2
    assert cache.stats()["rows"] == 0


def test_cache_hit_and_expiry(tmp_path):
    cache = DnsCache(tmp_path / "c.db", ttl_hours=1)
    resolver = FakeResolver()
    get_dns_info("example.com", "example.com", cache=cache, resolver=resolver)
    first = len(resolver.calls)
    get_dns_info("example.com", "example.com", cache=cache, resolver=resolver)
    assert len(resolver.calls) == first

    cache.ttl = -1
    get_dns_info("example.com", "example.com", cache=cache, resolver=resolver)
    assert len(resolver.calls) == first * 2
    assert cache.clear() == 1


def test_private_and_ip_hosts_never_reach_resolver():
    resolver = FakeResolver()
    assert get_dns_info("127.0.0.1", "127.0.0.1", resolver=resolver)["status"] == "blocked_private_host"
    assert get_dns_info("localhost", "localhost", resolver=resolver)["status"] == "blocked_private_host"
    assert get_dns_info("8.8.8.8", "8.8.8.8", resolver=resolver)["status"] == "skipped"
    assert resolver.calls == []


def test_whois_dates_and_failure():
    created = datetime.now(timezone.utc) - timedelta(days=100)
    out = lookup_whois("example.com", query=lambda d: ([created], created + timedelta(days=365)))
    assert out["domain_age_days"] == 100
    assert out["registration_length_days"] == 365

    def broken(domain):
        raise OSError("rate limited")

    assert lookup_whois("example.com", query=broken) == {}
