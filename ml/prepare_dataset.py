"""Merge labelled URL files into one clean CSV: url, label, registrable_domain.

    python -m ml.prepare_dataset --input-csv data/raw/malicious_phish.csv --url-col url --label-col type
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pandas as pd

from ml.config import DB_PATH, PROCESSED_CSV
from ml.feature_pipeline import DNS_NAMES
from ml.features_dns import DnsCache, dns_features, get_dns_info
from ml.url_normalizer import URLError, normalize_url

BENIGN = {"0", "benign", "legitimate", "legit", "good", "safe"}
PHISH = {"1", "phishing", "phish", "bad"}
OTHER_MALICIOUS = {"defacement", "malware"}


def map_label(value, include_malicious=False, invert=False):
    text = str(value).strip().lower()
    if text.endswith(".0"):
        text = text[:-2]
    if include_malicious and text in OTHER_MALICIOUS:
        return 1
    if text in BENIGN:
        return 1 if invert else 0
    if text in PHISH:
        return 0 if invert else 1
    return None


def read_labelled(path, url_col, label_col, include_malicious, invert):
    df = pd.read_csv(path, encoding_errors="replace", on_bad_lines="skip", low_memory=False)
    missing = [c for c in (url_col, label_col) if c not in df.columns]
    if missing:
        raise SystemExit(f"{path}: missing column(s) {missing}. Found: {list(df.columns)[:12]}")
    out = pd.DataFrame({
        "url": df[url_col].astype(str),
        "label": [map_label(v, include_malicious, invert) for v in df[label_col]],
        "synthetic": df["synthetic"] if "synthetic" in df.columns else 0,
    })
    for name in DNS_NAMES + ["dns_status"]:
        if name in df.columns:
            out[name] = df[name]
    dropped = out["label"].isna().sum()
    if dropped:
        print(f"{path}: skipped {dropped} rows with other labels")
    return out.dropna(subset=["label"])


def read_phish_feed(path):
    """OpenPhish text file (one URL per line) or a PhishTank CSV with a url column."""
    if path.endswith(".csv"):
        urls = pd.read_csv(path)["url"]
    else:
        urls = pd.Series(Path(path).read_text(errors="replace").split())
    return pd.DataFrame({"url": urls.astype(str), "label": 1, "synthetic": 0})


def read_tranco(path, limit):
    df = pd.read_csv(path, header=None, names=["rank", "domain"], nrows=limit)
    return pd.DataFrame({"url": df["domain"].astype(str), "label": 0, "synthetic": 0})


def clean(df):
    keys, urls, domains, had_scheme, has_path = [], [], [], [], []
    for raw in df["url"]:
        try:
            p = normalize_url(raw)
        except URLError:
            keys.append(None)
            urls.append(None)
            domains.append(None)
            had_scheme.append(False)
            has_path.append(False)
            continue
        keys.append(p.body.rstrip("/"))
        urls.append(p.url)
        domains.append(p.registrable_domain)
        had_scheme.append(not p.warnings)
        has_path.append(len(p.path) > 1)
    df = df.assign(key=keys, url=urls, registrable_domain=domains,
                   had_scheme=had_scheme, has_path=has_path)
    invalid = df["key"].isna().sum()
    df = df.dropna(subset=["key"])
    conflicting = df.groupby("key")["label"].nunique()
    df = df[~df["key"].isin(conflicting[conflicting > 1].index)]
    before = len(df)
    df = df.drop_duplicates(subset="key")
    print(f"Dropped {invalid} invalid, {before - len(df)} duplicate URLs")
    return df.drop(columns="key")


def sample_rows(df, max_rows, seed):
    if not max_rows or len(df) <= max_rows:
        return df
    return df.groupby("label").sample(frac=max_rows / len(df), random_state=seed)


def shortcut_warnings(df):
    """Differences between classes that come from how the data was collected."""
    for column, text in [("had_scheme", "written with http(s)://"), ("has_path", "having a path")]:
        rates = df.groupby("label")[column].mean()
        if len(rates) == 2 and abs(rates[0] - rates[1]) > 0.3:
            print(f"Warning: URLs {text}: benign {rates[0]:.0%}, phishing {rates[1]:.0%}. "
                  "The model can use this as a shortcut.")


def enrich(df, enable_whois, workers=8):
    cache = DnsCache(DB_PATH)

    def lookup(url):
        p = normalize_url(url)
        info = get_dns_info(p.host, p.registrable_domain, cache=cache, enable_whois=enable_whois)
        return info["status"], dns_features(info, DNS_NAMES)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lookup, df["url"]))
    if results and all(status == "skipped" for status, _ in results):
        raise SystemExit("Every DNS lookup was skipped. Is dnspython installed?")
    values = pd.DataFrame([feats for _, feats in results], index=df.index)[DNS_NAMES]
    df = df.drop(columns=[c for c in DNS_NAMES + ["dns_status"] if c in df.columns])
    return pd.concat([df, values], axis=1).assign(dns_status=[s for s, _ in results])


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input-csv", action="append", default=[], help="labelled CSV, repeatable")
    ap.add_argument("--url-col", default="url")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--include-malicious", action="store_true", help="count defacement/malware as 1")
    ap.add_argument("--invert-labels", action="store_true",
                    help="for datasets where 1 means legitimate (PhiUSIIL)")
    ap.add_argument("--phish-feed", action="append", default=[])
    ap.add_argument("--benign-list", help="Tranco CSV (rank,domain)")
    ap.add_argument("--benign-limit", type=int, default=50000)
    ap.add_argument("--max-rows", type=int, default=100000, help="0 keeps everything")
    ap.add_argument("--enrich-dns", action="store_true")
    ap.add_argument("--enable-whois", action="store_true")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--output", default=str(PROCESSED_CSV))
    args = ap.parse_args()

    frames = [read_labelled(p, args.url_col, args.label_col, args.include_malicious,
                            args.invert_labels) for p in args.input_csv]
    frames += [read_phish_feed(p) for p in args.phish_feed]
    if args.benign_list:
        frames.append(read_tranco(args.benign_list, args.benign_limit))
    if not frames:
        ap.error("give at least one of --input-csv, --phish-feed, --benign-list")

    df = clean(pd.concat(frames, ignore_index=True))
    if df["label"].nunique() < 2:
        raise SystemExit("Need both benign and phishing rows.")
    df = sample_rows(df, args.max_rows, args.seed)
    shortcut_warnings(df)

    scheme_rates = df.groupby("label")["had_scheme"].mean()
    # train.py reads this and blanks is_https when the scheme only reflects the data source
    df["scheme_confounded"] = int(abs(scheme_rates.iloc[0] - scheme_rates.iloc[1]) > 0.3)
    df = df.drop(columns=["had_scheme", "has_path"])
    if args.enrich_dns:
        df = enrich(df, args.enable_whois)
        print(df.groupby("label")["dns_status"].value_counts(normalize=True).round(3))

    df["label"] = df["label"].astype("int8")
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    counts = df["label"].value_counts().to_dict()
    print(f"Wrote {len(df)} rows to {out} (benign {counts.get(0, 0)}, phishing {counts.get(1, 0)})")


if __name__ == "__main__":
    main()
