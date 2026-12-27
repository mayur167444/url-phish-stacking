"""The one feature extractor used by both training and the API."""
import numpy as np
import pandas as pd

from ml.config import load_schema
from ml.features_dns import dns_features
from ml.features_lexical import entropy_brand_features, lexical_features
from ml.url_normalizer import normalize_url

SCHEMA = load_schema()
GROUPS = SCHEMA["groups"]
DNS_NAMES = GROUPS["dns"]


def feature_names(mode):
    names = GROUPS["lexical"] + GROUPS["entropy_brand"]
    return names + DNS_NAMES if mode == "url_dns" else list(names)


def extract_features(url, dns_data=None):
    parsed = normalize_url(url) if isinstance(url, str) else url
    values = {**lexical_features(parsed), **entropy_brand_features(parsed),
              **dns_features(dns_data, DNS_NAMES)}
    return {name: values[name] for name in feature_names("url_dns")}


def build_matrix(urls, mode, dns_frame=None):
    """Feature table for many URLs. dns_frame holds precomputed DNS columns, row aligned."""
    names = feature_names(mode)
    data = np.empty((len(urls), len(names)), dtype=np.float32)
    for i, url in enumerate(urls):
        values = extract_features(url)
        data[i] = [values[n] for n in names]
    X = pd.DataFrame(data, columns=names)
    if mode == "url_dns":
        if dns_frame is None:
            raise ValueError("url_dns mode needs DNS columns; run prepare_dataset with --enrich-dns")
        for name in DNS_NAMES:
            if name in dns_frame.columns:
                X[name] = pd.to_numeric(dns_frame[name], errors="coerce").to_numpy(dtype=np.float32)
    return X
