import math

import pytest

from ml.feature_pipeline import build_matrix, extract_features, feature_names
from ml.features_lexical import edit_distance, entropy
from ml.url_normalizer import URLError, defang, is_private_host, normalize_url


def test_refang_and_defang():
    p = normalize_url("hxxps://secure-login[.]example[.]test/verify")
    assert p.url == "https://secure-login.example.test/verify"
    assert defang(p.url) == "hxxps://secure-login[.]example[.]test/verify"


def test_missing_scheme_is_added_with_warning():
    p = normalize_url("Example.COM:8080/Path")
    assert p.url == "http://example.com:8080/Path"
    assert p.port == 8080
    assert p.warnings


@pytest.mark.parametrize("bad", [
    "", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com", "data:text/html,x",
    "http://", "http://exa mple.com", "http://example.com:99999", "http://a.com/" + "x" * 2100,
])
def test_rejects_bad_input(bad):
    with pytest.raises(URLError):
        normalize_url(bad)


@pytest.mark.parametrize("host", [
    "localhost", "api.localhost", "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
    "169.254.169.254", "0.0.0.0", "::1", "fe80::1", "::ffff:127.0.0.1", "2130706433",
    "127.1", "printer.local", "intranet",
])
def test_private_hosts_are_blocked(host):
    assert is_private_host(host)


@pytest.mark.parametrize("host", ["example.com", "8.8.8.8", "sbi.co.in"])
def test_public_hosts_are_allowed(host):
    assert not is_private_host(host)


def test_registrable_domain():
    assert normalize_url("https://a.b.onlinesbi.co.in/x").registrable_domain == "onlinesbi.co.in"


def test_entropy_and_edit_distance():
    assert entropy("") == 0
    assert entropy("aaaa") == 0
    assert entropy("abcd") == pytest.approx(2.0)
    assert edit_distance("paypal", "paypa1") == 1


def test_official_brand_domain_is_not_penalised():
    f = extract_features("https://www.paypal.com/signin")
    assert f["is_exact_known_brand_domain"] == 1
    assert f["min_brand_edit_distance"] == 0
    assert f["has_brand_in_subdomain"] == 0


def test_lookalike_and_brand_in_subdomain():
    f = extract_features("hxxp://paypal[.]account-check[.]test/login")
    assert f["has_brand_in_subdomain"] == 1
    assert f["is_exact_known_brand_domain"] == 0
    assert extract_features("http://paypa1.test")["min_brand_edit_distance"] == 1


def test_ip_and_punycode_flags():
    assert extract_features("http://93.184.216.34/a")["has_ip_host"] == 1
    assert extract_features("http://[2606:4700::1111]/")["has_ip_host"] == 1
    assert extract_features("http://pаypal.com")["has_punycode"] == 1  # Cyrillic a


def test_scheme_does_not_change_lengths():
    a, b = extract_features("http://example.com/a"), extract_features("https://example.com/a")
    assert a["url_length"] == b["url_length"]
    assert (a["is_https"], b["is_https"]) == (0, 1)


def test_schema_order_and_missing_dns():
    f = extract_features("http://example.com")
    assert list(f) == feature_names("url_dns")
    assert math.isnan(f["dns_a_count"])
    assert f["dns_lookup_failed"] == 1
    assert build_matrix(["http://example.com"], "url_only").shape == (1, len(feature_names("url_only")))
