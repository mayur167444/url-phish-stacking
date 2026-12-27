# url-phish-stacking

Stacking Ensemble Machine Learning based phishing detection.

A local defensive tool with a FastAPI backend, SQLite scan history, and a React dashboard.

Blacklists only know URLs someone has already reported. This project scores a URL
from its text, and optionally its DNS records, so a new phishing URL can still be
caught. Random Forest, XGBoost and LightGBM are stacked with a logistic regression
on top. The answer is Authentic, Suspicious or Phishing with a score from 0 to 100.

It never downloads the page behind a URL.

## How data moves

```mermaid
flowchart LR
  U[URL] --> N[refang and validate]
  N --> F[lexical, entropy, brand features]
  N -. url_dns mode .-> D[DNS / WHOIS with SQLite cache]
  D --> F2[DNS features]
  F --> M[RF, XGBoost, LightGBM]
  F2 --> M
  M --> S[logistic regression]
  S --> V[verdict, score, top features]
  V --> DB[(scan history)]
  V --> UI[React dashboard]
```

Training and the API call the same `ml/feature_pipeline.py`, so there is one
definition of every feature.

## Setup on macOS

Python 3.11 is what I target (3.10 to 3.12 should work). Node 18 or newer.

```zsh
brew install libomp          # XGBoost and LightGBM need OpenMP on Apple Silicon
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd frontend && npm install && cd ..
```

Run every `python -m` command from the project root.

## Get data

Nothing is bundled. Put downloads in `data/raw/`.

| Source | What you get | Label note |
|---|---|---|
| Kaggle "Malicious URLs dataset" (`malicious_phish.csv`) | url, type | defacement and malware are skipped unless `--include-malicious` |
| PhiUSIIL (UCI) | URL, label | 1 means legitimate there, so pass `--invert-labels` |
| OpenPhish or PhishTank feed | phishing only | use with a benign list |
| Tranco top list | rank, domain | benign only |

```zsh
# Kaggle
python -m ml.prepare_dataset --input-csv data/raw/malicious_phish.csv \
  --url-col url --label-col type --max-rows 100000

# PhiUSIIL
python -m ml.prepare_dataset --input-csv data/raw/PhiUSIIL_Phishing_URL_Dataset.csv \
  --url-col URL --label-col label --invert-labels

# feed plus Tranco
python -m ml.prepare_dataset --phish-feed data/raw/openphish.txt \
  --benign-list data/raw/tranco.csv --benign-limit 20000
```

Read the warnings it prints. In some public sets one class is written with
`http://` and the other is not, and then `is_https` is switched off automatically.
Bare Tranco domains against long phishing paths is a worse shortcut: the model
learns "has a path means phishing". The script warns but cannot fix that. Use a
benign set that contains real page URLs for your headline numbers.

Do not open phishing feed entries in a browser.

## Train

Mode A, URL only:

```zsh
python -m ml.train --mode url_only
python -m ml.evaluate_plots     # PNGs in reports/figures
python -m ml.report_table       # fills the results table in docs/
```

Mode B, URL plus DNS. Old phishing domains are mostly dead. If you train on raw
lookups the model learns "DNS failed means phishing", which is not detection.
Use recent URLs and keep only rows that still resolve, for both classes:

```zsh
python -m ml.prepare_dataset --phish-feed data/raw/openphish.txt \
  --benign-list data/raw/tranco.csv --benign-limit 2000 --enrich-dns \
  --output data/processed/urls_dns.csv
python -m ml.train --mode url_dns --data data/processed/urls_dns.csv --fresh-dns-only
```

This also trains a URL-only model on the same rows, so the Mode A vs Mode B table
is a fair comparison. A CSV that already has `dns_*` columns (names in
`ml/feature_schema.json`) and a `dns_status` column works without `--enrich-dns`.
Add `--enable-whois` to the prepare step for domain age. WHOIS servers rate limit,
so keep that run small.

On the 8GB Air, start with `--max-rows 50000`. `--n-jobs 2` is the default.

## Run

```zsh
uvicorn backend.main:app --reload          # http://localhost:8000
cd frontend && npm run dev                 # http://localhost:5173
```

Restart the API after retraining. Without a model the UI says so and shows the
command. To use `.env`, copy `.env.example` and add `--env-file .env`.

## API examples

```zsh
curl -s localhost:8000/api/health

curl -s -X POST localhost:8000/api/analyze \
  -H 'Content-Type: application/json' \
  -d '{"url":"hxxp://sbi-kyc-update[.]test/netbanking/confirm","mode":"url_only"}'

printf 'url\nhttps://www.example.com/\n' > urls.csv
curl -s -X POST 'localhost:8000/api/analyze/batch?mode=url_only' -F 'file=@urls.csv'

curl -s 'localhost:8000/api/scans?limit=10&verdict=Phishing'
curl -s localhost:8000/api/export/scans.csv -o scans.csv
curl -s localhost:8000/api/metrics
curl -s localhost:8000/api/dns-cache/stats
curl -s -X POST localhost:8000/api/dns-cache/clear
```

## Checks

```zsh
pytest
cd frontend && npm run build
```

Most tests use small scikit-learn models. `test_full_training_run` uses the real
boosters. `tests/fixtures/synthetic_urls.csv` is made-up data on `.example` and
`.test` domains. It is for checking that the code runs. Its scores are close to
perfect and mean nothing.

To try the UI before downloading data:

```zsh
python -m ml.prepare_dataset --input-csv tests/fixtures/synthetic_urls.csv --output /tmp/smoke.csv
python -m ml.train --data /tmp/smoke.csv --models-dir /tmp/smoke_models
MODELS_DIR=/tmp/smoke_models uvicorn backend.main:app
```

The dashboard marks these results as synthetic.

## Choices worth knowing

- The main split is grouped by registrable domain. A random split is reported next
  to it only to compare with papers.
- Stacking folds are grouped the same way (`ml/stacking.py`), because sklearn's
  `StackingClassifier` does not pass groups to its inner CV.
- Thresholds come from the validation split. `high` is the best F1 with false
  positive rate at most 2%. `low` keeps about 97% recall. 0.35 and 0.70 are only
  fallbacks.
- Explanations are an approximation (`ml/explain.py`), not exact SHAP of the stack.
- In url_dns mode, if the lookup fails the URL is scored by the URL-only model and
  the response says so.

## Known limitations

- Shortened links are flagged but not expanded.
- A hacked genuine site with an ordinary looking path will usually pass.
- The brand list is about 30 names. Short ones like `sbi` or `jio` give noisy
  edit distances.
- Attackers can read the features and design around them.
- Scores depend heavily on where the training data came from.
- The API has no login. In hosted demo mode (`PUBLIC_DEMO=true`), DNS lookups,
  WHOIS, batch CSV upload, and cache clearing are disabled.
- `is_https` is zeroed during training when scheme presence differs strongly by
  class (`ml/train.py`). In `data/processed/urls.csv`, ~0.45% of benign URLs vs
  ~7.06% of phishing URLs use `https://`, which previously made HTTPS alone
  inflate scores (e.g., `github.com/login` scored 77 before the fix).
- In `url_only` mode, `low` (`0.030`) targets ~97% validation recall, so clean
  low-scoring URLs (e.g., `gitam.edu` at 5, `github.com/login` at 15) can still
  display `Suspicious`. Read the score alongside model probabilities and top features.
- Long or symbol-heavy legitimate URLs (e.g., Wikipedia articles) can still score
  high in `url_only` mode without DNS or reputation data.

## Live demo

- Frontend: https://url-phish-stacking.vercel.app
- Backend API: https://url-phish-stacking.onrender.com
- Note: Free-tier Render instances spin down after inactivity, so the first scan
  can take ~30–60 seconds. The public demo runs `url_only` mode without WHOIS;
  run locally for `url_dns`, WHOIS, and Batch CSV.

## Known rough edges / next steps

- Expand shorteners through a sandboxed resolver.
- Batch scans in url_dns mode are slow because lookups run one at a time.
- WHOIS is unreliable for many ccTLDs.
- The extension only handles the current tab and has no icon.
- Charts are hand-written SVG. No zoom or hover.

## Disclaimer

This is an educational tool for defensive study. It can be wrong in both directions, so do
not rely on it as the only check before entering a password or paying someone.
