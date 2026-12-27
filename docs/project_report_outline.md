# Stacking Ensemble Machine Learning based phishing detection

Capstone report draft. Row 271, Cybersecurity Engineering, B.Tech CSE 6th semester.
Mayur Deveedutta Maharana, GITAM Deemed to be University, Hyderabad.
Faculty guide: kmohamme@gitam.edu (EmpID 600548).

## Abstract

Blacklists miss phishing URLs that nobody has reported yet. I built a system that
classifies a URL from its own text and, optionally, its DNS records. It stacks
Random Forest, XGBoost and LightGBM with a logistic regression meta-learner and
returns a risk score with three bands. It includes an API, scan history and a
dashboard. I evaluate it on domains that were not seen in training.

(Add one sentence with the main result after training on real data.)

## Problem statement

Given a URL, decide whether it is Authentic, Suspicious or Phishing without
visiting the page, fast enough to use interactively on a CPU-only laptop.

## Background

To write, with citations I have read myself:

- Blacklist services and why new URLs slip past them.
- URL lexical features in earlier phishing work.
- Bagging (Random Forest), gradient boosting (XGBoost, LightGBM), stacking.
- Data leakage in security ML, especially by domain and by collection method.

## System design

1. Input is refanged and validated. Only http and https are accepted.
2. One feature pipeline is shared by training and the API.
3. In url_dns mode, DNS records are read with a 2 s timeout, one retry and a 24 h
   SQLite cache. Private and loopback hosts are never looked up.
4. Three base models give probabilities. Logistic regression combines them.
5. FastAPI serves the result, SQLite keeps history, React shows it.

The backend never requests the submitted page. This avoids SSRF and avoids
downloading malware.

## Dataset and leakage handling

(State which files you used, download date, row counts and class ratio.)

- URLs are normalised and deduplicated. URLs with conflicting labels are dropped.
- Train, validation and test (about 60/20/20) share no registrable domain. Without
  this the model can memorise a domain and look better than it is.
- Old phishing domains are often offline. For the DNS model I keep only rows that
  resolve, in both classes.
- Scheme presence can differ by class just because of how a dataset was written.
  I leave the scheme out of length features and drop `is_https` when this happens.
- Imputers, scalers and the meta-learner are fitted on training folds only.

## Features

- Lexical and structural: lengths, character counts, ratios, flags, tokens.
- Entropy and brand: Shannon entropy, vowel and consonant patterns, edit distance
  to about 30 brands, official domain check.
- DNS: record counts, TTLs, MX, NS, CNAME hops, SPF, DMARC, address prefixes,
  failure flags, optional WHOIS dates.

The full ordered list is in `ml/feature_schema.json`.

## Stacking setup

Out-of-fold probabilities come from 5-fold StratifiedGroupKFold on the training
set. Logistic regression is fitted on those three columns, then each base model is
refitted on the whole training set. Compared against logistic regression on raw
features, each base model, and soft voting. Thresholds are picked on validation
data with false positive rate at most 2%.

## Results

Run `python -m ml.report_table` after training. It replaces the block below with
the values from `models/metrics.json`.

<!-- results:start -->
Mode `url_only`, urls.csv, 30000 train / 10001 validation / 9999 test rows.

| Model | accuracy | precision | recall | f1 | roc_auc | pr_auc | fpr | brier |
|---|---|---|---|---|---|---|---|---|
| logreg | 0.8422 | 0.6292 | 0.2075 | 0.3121 | 0.8488 | 0.5370 | 0.0255 | 0.1855 |
| rf | 0.9229 | 0.8570 | 0.6638 | 0.7481 | 0.9524 | 0.8663 | 0.0231 | 0.0699 |
| xgb | 0.9361 | 0.8735 | 0.7362 | 0.7990 | 0.9533 | 0.8819 | 0.0222 | 0.0577 |
| lgbm | 0.9378 | 0.8801 | 0.7403 | 0.8042 | 0.9514 | 0.8836 | 0.0210 | 0.0586 |
| voting | 0.9371 | 0.8848 | 0.7304 | 0.8003 | 0.9576 | 0.8832 | 0.0198 | 0.0581 |
| stacking | 0.9356 | 0.8793 | 0.7264 | 0.7956 | 0.9571 | 0.8803 | 0.0208 | 0.0504 |

- domain_grouped: F1 0.7956, ROC-AUC 0.9571
- random_stratified: F1 0.8546, ROC-AUC 0.9762
<!-- results:end -->

Figures to include from `reports/figures/`: ROC, precision-recall, confusion
matrices, calibration, top features, grouped vs random split, latency, and the
URL vs DNS ablation if Mode B was trained.

Discussion points:

- Did stacking beat the best single model by more than noise? If not, say so.
- How far is the random split above the grouped split?
- Which mistakes are false positives, and what do those URLs look like?

## Limitations

Shorteners, compromised genuine sites, dead domains in old data, attackers who
adapt to the features, a small brand list, and dependence on the data source.

## Future work

Safe shortener expansion, certificate transparency features, testing on a feed
collected weeks after training, and hover details in the charts.
