"""Paths, limits, word lists and the feature schema."""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = Path(os.getenv("MODELS_DIR", ROOT / "models"))
DB_PATH = Path(os.getenv("DB_PATH", ROOT / "data" / "scans.db"))
FIGURES_DIR = ROOT / "reports" / "figures"
PROCESSED_CSV = ROOT / "data" / "processed" / "urls.csv"
SCHEMA_PATH = Path(__file__).with_name("feature_schema.json")

MAX_URL_LENGTH = 2048
MAX_CSV_BYTES = 5 * 1024 * 1024
MAX_CSV_ROWS = 500
DNS_TIMEOUT = 2.0
WHOIS_TIMEOUT = 3.0
DNS_CACHE_TTL_HOURS = float(os.getenv("DNS_CACHE_TTL_HOURS", "24"))

# used only if training could not pick thresholds on the validation split
DEFAULT_LOW = 0.35
DEFAULT_HIGH = 0.70
MAX_VAL_FPR = 0.02

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work",
    "zip", "mov", "icu", "buzz", "cam", "rest", "monster", "cyou",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "account", "bank", "kyc", "password", "wallet", "confirm", "support",
    "billing", "refund", "unlock", "suspend", "reward", "otp",
]

SENSITIVE_EXTENSIONS = (".php", ".exe", ".zip", ".apk", ".html", ".htm", ".scr")

# brand -> domains the brand really owns
BRANDS = {
    "google": {"google.com", "google.co.in", "youtube.com", "gmail.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazonaws.com"},
    "paypal": {"paypal.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "github.io"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "yahoo": {"yahoo.com"},
    "flipkart": {"flipkart.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfc.bank.in"},
    "icici": {"icicibank.com", "icici.bank.in"},
    "axis": {"axisbank.com", "axis.bank.in"},
    "kotak": {"kotak.com", "kotak.bank.in"},
    "pnb": {"pnbindia.in", "pnb.bank.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "npci": {"npci.org.in"},
    "irctc": {"irctc.co.in"},
    "incometax": {"incometax.gov.in"},
    "airtel": {"airtel.in"},
    "jio": {"jio.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
}

LEGIT_BRAND_DOMAINS = set().union(*BRANDS.values())


def load_schema():
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)
