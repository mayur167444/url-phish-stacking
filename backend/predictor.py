"""Load saved models and score one URL."""
import json
import logging
import math
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml import config
from ml.explain import explain_row
from ml.feature_pipeline import GROUPS, SCHEMA, extract_features
from ml.features_dns import get_dns_info
from ml.url_normalizer import defang, is_private_host, normalize_url

log = logging.getLogger("predictor")

TRAIN_HINT = "Model not trained yet. Run: python -m ml.train --mode {mode}"

DESCRIPTIONS = {
    "url_length": "Length of the URL", "hostname_length": "Length of the hostname",
    "path_length": "Length of the path", "query_length": "Length of the query string",
    "domain_length": "Length of the domain name", "subdomain_length": "Length of the subdomain",
    "num_dots": "Dots in the URL", "num_hyphens": "Hyphens in the URL",
    "num_slashes": "Slashes in the URL", "num_digits_url": "Digits in the URL",
    "num_digits_host": "Digits in the hostname", "num_subdomains": "Number of subdomains",
    "num_query_params": "Query parameters", "num_path_segments": "Path depth",
    "is_https": "Uses HTTPS", "has_ip_host": "Host is a raw IP address",
    "has_non_default_port": "Unusual port", "has_at_symbol": "Contains an @ sign",
    "has_punycode": "Punycode (lookalike characters)", "is_url_shortener": "URL shortener",
    "is_suspicious_tld": "Often-abused top level domain",
    "num_suspicious_keywords": "Words like login, verify, kyc",
    "hostname_entropy": "Randomness of the hostname", "domain_entropy": "Randomness of the domain",
    "url_entropy": "Randomness of the whole URL",
    "min_brand_edit_distance": "Spelling distance to a known brand",
    "max_brand_similarity": "Similarity to a known brand",
    "is_exact_known_brand_domain": "Official domain of a known brand",
    "has_brand_in_subdomain": "Brand name in the subdomain",
    "has_brand_in_path": "Brand name in the path",
    "dns_ttl_min": "Lowest DNS TTL", "dns_has_mx": "Domain has mail records",
    "dns_has_spf": "Domain publishes SPF", "dns_has_dmarc": "Domain publishes DMARC",
    "dns_a_count": "Number of A records", "domain_age_days": "Domain age in days",
}


def describe(name):
    return DESCRIPTIONS.get(name) or name.replace("dns_", "DNS ").replace("_", " ").capitalize()


def _number(value):
    value = float(value)
    return None if math.isnan(value) else round(value, 4)


class ModelNotReady(RuntimeError):
    pass


class Predictor:
    def __init__(self, models_dir=None, dns_cache=None, resolver=None):
        self.models_dir = Path(models_dir or config.MODELS_DIR)
        self.dns_cache = dns_cache
        self.resolver = resolver
        self.bundles = {}
        self.explainers = {}

    def load(self):
        for mode in ("url_only", "url_dns"):
            path = self.models_dir / f"model_{mode}.joblib"
            if not path.exists():
                continue
            # joblib files can run code, so only load ones you trained yourself
            bundle = joblib.load(path)
            if bundle["schema_version"] != SCHEMA["version"]:
                log.warning("%s was built with another feature schema, retrain it", path.name)
                continue
            self.bundles[mode] = bundle
            self.explainers[mode] = {}
        log.info("loaded models: %s", ", ".join(self.bundles) or "none")

    @property
    def is_synthetic(self):
        return any(b["is_synthetic"] for b in self.bundles.values())

    def metrics(self):
        path = self.models_dir / "metrics.json"
        return json.loads(path.read_text()) if path.exists() else None

    def thresholds(self, bundle):
        low = float(os.getenv("LOW_THRESHOLD") or bundle["thresholds"]["low"])
        high = float(os.getenv("HIGH_THRESHOLD") or bundle["thresholds"]["high"])
        return {"low": low, "high": max(high, low)}

    def analyze(self, raw_url, mode="url_only", enable_whois=False):
        start = time.perf_counter()
        parsed = normalize_url(raw_url)
        warnings = list(parsed.warnings)
        if is_private_host(parsed.host):
            warnings.append("Host is private or local, no network lookups were made")

        mode_used, dns_info = mode, None
        if mode == "url_dns":
            if mode not in self.bundles:
                raise ModelNotReady(TRAIN_HINT.format(mode=mode))
            dns_info = get_dns_info(parsed.host, parsed.registrable_domain, cache=self.dns_cache,
                                    resolver=self.resolver, enable_whois=enable_whois)
            # the DNS model should not guess from a failed lookup
            if dns_info["status"] != "ok" and "url_only" in self.bundles:
                mode_used = "url_only"
                warnings.append("DNS lookup did not succeed, scored with the URL-only model")
        if mode_used not in self.bundles:
            raise ModelNotReady(TRAIN_HINT.format(mode=mode_used))

        bundle = self.bundles[mode_used]
        features = extract_features(parsed, dns_info)
        names = bundle["features"]
        X = pd.DataFrame([[features[n] for n in names]], columns=names, dtype=np.float32)

        stack = bundle["model"]
        base = stack.base_proba(X)
        probability = float(stack.combine(base)[0])
        cut = self.thresholds(bundle)
        verdict = ("Phishing" if probability >= cut["high"]
                   else "Suspicious" if probability >= cut["low"] else "Authentic")

        scores, method = explain_row(bundle, X, self.explainers[mode_used])
        top = np.argsort(-np.abs(scores))[:8]
        reasons = [{"feature": names[i], "description": describe(names[i]),
                    "value": _number(features[names[i]]),
                    "direction": "raises" if scores[i] > 0 else "lowers",
                    "contribution": round(float(scores[i]), 4)}
                   for i in top if scores[i] != 0]

        grouped = {group: {n: _number(features[n]) for n in members if n in names}
                   for group, members in GROUPS.items()}

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "url": parsed.url,
            "defanged_url": defang(parsed.url),
            "registrable_domain": parsed.registrable_domain,
            "verdict": verdict,
            "risk_score": round(probability * 100),
            "meta_probability": round(probability, 6),
            "base_probabilities": {k: round(float(v[0]), 6) for k, v in base.items()},
            "mode_requested": mode,
            "mode_used": mode_used,
            "dns_status": dns_info["status"] if dns_info else "skipped",
            "top_reasons": reasons,
            "explanation_method": method,
            "features_grouped": grouped,
            "thresholds": cut,
            "warnings": warnings,
            "is_synthetic_smoke_test": bundle["is_synthetic"],
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
