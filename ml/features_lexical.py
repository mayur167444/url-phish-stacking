"""Features computed from the URL string alone."""
import math
import re
from collections import Counter

from ml.config import (BRANDS, LEGIT_BRAND_DOMAINS, SENSITIVE_EXTENSIONS, SHORTENERS,
                       SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS)

try:
    from rapidfuzz.distance import Levenshtein
    edit_distance = Levenshtein.distance
except ImportError:
    def edit_distance(a, b):
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            row = [i]
            for j, cb in enumerate(b, 1):
                row.append(min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (ca != cb)))
            prev = row
        return prev[-1]


def entropy(text):
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def _ratio(count, total):
    return count / total if total else 0.0


def _tokens(text):
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def _mentions_brand(text):
    tokens = set(_tokens(text))
    for brand in BRANDS:
        if brand in tokens:
            return True
        # short names like "sbi" or "jio" appear inside ordinary words
        if len(brand) > 4 and brand in text.lower():
            return True
    return False


def brand_similarity(domain):
    """Smallest edit distance and best similarity between the domain label and any brand."""
    candidates = [domain] + [t for t in domain.split("-") if len(t) >= 3]
    best_dist, best_sim = 99, 0.0
    for cand in candidates:
        for brand in BRANDS:
            dist = edit_distance(cand, brand)
            best_dist = min(best_dist, dist)
            best_sim = max(best_sim, 1 - dist / max(len(cand), len(brand)))
    return best_dist, best_sim


def lexical_features(p):
    # The scheme is left out of lengths and counts. Some public datasets only
    # write "http://" on one class, and the model would learn that instead.
    body = p.body
    url_len = len(body)
    letters = sum(c.isalpha() for c in body)
    digits = sum(c.isdigit() for c in body)
    host_digits = sum(c.isdigit() for c in p.host)
    segments = [s for s in p.path.split("/") if s]
    tokens = _tokens(body) or [""]
    low = body.lower()
    last = segments[-1].lower() if segments else ""

    return {
        "url_length": url_len,
        "hostname_length": len(p.host),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "fragment_length": len(p.fragment),
        "domain_length": len(p.domain),
        "subdomain_length": len(p.subdomain),
        "tld_length": len(p.suffix),
        "num_dots": body.count("."),
        "num_hyphens": body.count("-"),
        "num_underscores": body.count("_"),
        "num_slashes": body.count("/"),
        "num_question_marks": body.count("?"),
        "num_equals": body.count("="),
        "num_ampersands": body.count("&"),
        "num_at_symbols": body.count("@"),
        "num_percent": body.count("%"),
        "num_digits_url": digits,
        "num_digits_host": host_digits,
        "num_subdomains": len(p.subdomain.split(".")) if p.subdomain else 0,
        "num_query_params": len([q for q in p.query.split("&") if q]),
        "num_path_segments": len(segments),
        "digit_ratio_url": _ratio(digits, url_len),
        "digit_ratio_host": _ratio(host_digits, len(p.host)),
        "letter_ratio_url": _ratio(letters, url_len),
        "special_char_ratio": _ratio(url_len - letters - digits, url_len),
        "uppercase_ratio": _ratio(sum(c.isupper() for c in body), url_len),
        "is_https": int(p.scheme == "https"),
        "has_ip_host": int(p.is_ip),
        "has_non_default_port": int(p.port is not None),
        "has_at_symbol": int("@" in body),
        "has_double_slash_in_path": int("//" in p.path),
        "has_punycode": int(any(label.startswith("xn--") for label in p.host.split("."))),
        "is_url_shortener": int(p.registrable_domain in SHORTENERS),
        "has_hex_encoding": int(bool(re.search(r"%[0-9a-fA-F]{2}", body))),
        "has_sensitive_extension": int(len(segments) >= 2 and last.endswith(SENSITIVE_EXTENSIONS)),
        "is_suspicious_tld": int(p.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "max_token_length": max(len(t) for t in tokens),
        "avg_token_length": sum(len(t) for t in tokens) / len(tokens),
        "num_suspicious_keywords": sum(k in low for k in SUSPICIOUS_KEYWORDS),
    }


def entropy_brand_features(p):
    domain = "" if p.is_ip else p.domain
    consonants = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", domain)
    repeats = [len(m.group(0)) for m in re.finditer(r"(.)\1*", domain)]
    official = p.registrable_domain in LEGIT_BRAND_DOMAINS

    if official:
        dist, sim, in_sub, in_path = 0, 1.0, 0, 0
    else:
        dist, sim = brand_similarity(domain) if domain else (10, 0.0)
        in_sub = int(_mentions_brand(p.subdomain))
        in_path = int(_mentions_brand(p.path))

    return {
        "hostname_entropy": entropy(p.host),
        "domain_entropy": entropy(domain),
        "path_entropy": entropy(p.path),
        "url_entropy": entropy(p.body),
        "vowel_ratio_domain": _ratio(sum(c in "aeiou" for c in domain), len(domain)),
        "consecutive_consonants_max": max((len(c) for c in consonants), default=0),
        "repeated_char_max": max(repeats, default=0),
        "min_brand_edit_distance": dist,
        "max_brand_similarity": sim,
        "is_exact_known_brand_domain": int(official),
        "has_brand_in_subdomain": in_sub,
        "has_brand_in_path": in_path,
    }
