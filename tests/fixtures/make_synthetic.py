"""Regenerate synthetic_urls.csv. Made-up URLs on reserved TLDs, for smoke tests only."""
import csv
import random
from pathlib import Path

WORDS = ["river", "maple", "delta", "orbit", "cedar", "pixel", "harbor", "lotus", "quartz", "ember"]
PAGES = ["about", "products", "docs", "blog", "contact", "news", "help", "pricing"]
BAIT = ["login", "verify", "secure", "kyc", "update", "account"]


def benign(rng, i):
    host = f"{rng.choice(WORDS)}{rng.choice(WORDS)}{i}.example"
    scheme = "https" if rng.random() < 0.85 else "http"
    path = "/".join(rng.sample(PAGES, rng.randint(0, 2)))
    # a few real sites have login pages too
    if rng.random() < 0.08:
        path = "account/login"
    return f"{scheme}://{host}/{path}"


def phishing(rng, i):
    bait = "-".join(rng.sample(BAIT, 2))
    host = f"{bait}-{rng.randint(100, 9999)}x{i}.test"
    if rng.random() < 0.3:
        host = f"{rng.choice(['paypa1', 'amaz0n', 'g00gle'])}.{host}"
    scheme = "https" if rng.random() < 0.4 else "http"
    path = f"{rng.choice(BAIT)}/index.php?id={rng.randint(10**5, 10**9)}"
    if rng.random() < 0.1:
        host, path = f"{rng.choice(WORDS)}-shop{i}.test", rng.choice(PAGES)
    return f"{scheme}://{host}/{path}"


def defang(url):
    scheme, rest = url.split("://", 1)
    host, _, path = rest.partition("/")
    return f"{scheme.replace('http', 'hxxp')}://{host.replace('.', '[.]')}/{path}"


def main():
    rng = random.Random(7)
    rows = [(benign(rng, i), 0) for i in range(300)]
    rows += [(defang(phishing(rng, i)), 1) for i in range(300)]
    with open(Path(__file__).with_name("synthetic_urls.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "synthetic"])
        writer.writerows((url, label, 1) for url, label in rows)


if __name__ == "__main__":
    main()
