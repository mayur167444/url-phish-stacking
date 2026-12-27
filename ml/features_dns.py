"""DNS and optional WHOIS lookups with timeouts and a SQLite cache.

Only DNS/WHOIS records are read. The submitted page itself is never requested.
"""
import json
import math
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from ml.config import DNS_CACHE_TTL_HOURS, DNS_TIMEOUT, WHOIS_TIMEOUT
from ml.url_normalizer import is_private_host, parse_ip

NAN = float("nan")


class DnsCache:
    def __init__(self, path, ttl_hours=DNS_CACHE_TTL_HOURS):
        self.path = Path(path)
        self.ttl = ttl_hours * 3600
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._run("CREATE TABLE IF NOT EXISTS dns_cache "
                  "(key TEXT PRIMARY KEY, data TEXT NOT NULL, created REAL NOT NULL)")

    def _run(self, sql, args=()):
        with closing(sqlite3.connect(self.path, timeout=10)) as con, con:
            con.execute("PRAGMA journal_mode=WAL")
            return con.execute(sql, args).fetchall()

    def get(self, key):
        rows = self._run("SELECT data, created FROM dns_cache WHERE key = ?", (key,))
        if not rows or time.time() - rows[0][1] > self.ttl:
            return None
        return json.loads(rows[0][0])

    def set(self, key, data):
        self._run("INSERT OR REPLACE INTO dns_cache VALUES (?, ?, ?)",
                  (key, json.dumps(data), time.time()))

    def stats(self):
        total = self._run("SELECT COUNT(*) FROM dns_cache")[0][0]
        fresh = self._run("SELECT COUNT(*) FROM dns_cache WHERE created > ?",
                          (time.time() - self.ttl,))[0][0]
        return {"rows": total, "fresh": fresh, "expired": total - fresh, "ttl_hours": self.ttl / 3600}

    def clear(self):
        count = self.stats()["rows"]
        self._run("DELETE FROM dns_cache")
        return count


def system_resolver(name, rtype):
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT
    try:
        answer = resolver.resolve(name, rtype)
    except dns.resolver.NoAnswer:
        return [], None
    return [r.to_text() for r in answer], answer.rrset.ttl


def _query(resolver, name, rtype):
    """One retry on timeout. Errors are reported by class name so tests can fake them."""
    for attempt in (1, 2):
        try:
            records, ttl = resolver(name, rtype)
            return records, ttl, None
        except Exception as exc:
            kind = type(exc).__name__
            if kind == "NXDOMAIN":
                return [], None, "nxdomain"
            if kind == "NoAnswer":
                return [], None, None
            if attempt == 2 or "Timeout" not in kind:
                # SERVFAIL and friends are grouped with timeouts: no usable answer
                return [], None, "timeout"


def _whois_query(domain):
    import whois

    rec = whois.whois(domain)
    return rec.creation_date, rec.expiration_date


def _first_date(value):
    if isinstance(value, list):
        value = value[0] if value else None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def lookup_whois(domain, query=None):
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        created, expires = pool.submit(query or _whois_query, domain).result(timeout=WHOIS_TIMEOUT)
    except (FutureTimeout, Exception):
        return {}
    finally:
        pool.shutdown(wait=False)
    created, expires = _first_date(created), _first_date(expires)
    now = datetime.now(timezone.utc)
    out = {}
    if created:
        out["domain_age_days"] = (now - created).days
    if expires:
        out["days_until_expiry"] = (expires - now).days
    if created and expires:
        out["registration_length_days"] = (expires - created).days
    return out


def get_dns_info(host, registrable_domain, cache=None, resolver=None, enable_whois=False,
                 whois_query=None):
    if is_private_host(host):
        return {"status": "blocked_private_host"}
    if parse_ip(host):
        return {"status": "skipped"}
    if resolver is None:
        try:
            import dns.resolver  # noqa: F401
        except ImportError:
            return {"status": "skipped"}
        resolver = system_resolver

    key = f"{host}|{registrable_domain}|{int(enable_whois)}"
    if cache:
        hit = cache.get(key)
        if hit:
            return hit

    info = {"status": "ok", "ttls": []}
    records, ttl, err = _query(resolver, host, "A")
    if err:
        info = {"status": err}
    else:
        info["a"] = records
        if ttl is not None:
            info["ttls"].append(ttl)
        for field, name, rtype in [("aaaa", host, "AAAA"), ("mx", registrable_domain, "MX"),
                                   ("ns", registrable_domain, "NS"), ("txt", registrable_domain, "TXT"),
                                   ("dmarc", "_dmarc." + registrable_domain, "TXT")]:
            records, ttl, _ = _query(resolver, name, rtype)
            info[field] = records
            if ttl is not None and field == "aaaa":
                info["ttls"].append(ttl)

        hops, name = 0, host
        while hops < 5:
            records, _, _ = _query(resolver, name, "CNAME")
            if not records:
                break
            name = records[0].rstrip(".")
            hops += 1
        info["cname_hops"] = hops
        if enable_whois:
            info["whois"] = lookup_whois(registrable_domain, whois_query)

    # timeouts are usually temporary, so they are not remembered
    if cache and info["status"] != "timeout":
        cache.set(key, info)
    return info


def dns_features(info, names):
    """Turn lookup results into numbers. Anything unknown stays NaN."""
    out = {name: NAN for name in names}
    status = (info or {}).get("status", "skipped")
    out["dns_lookup_failed"] = int(status != "ok")
    out["dns_is_nxdomain"] = int(status == "nxdomain")
    out["dns_lookup_timeout"] = int(status == "timeout")
    out["whois_available"] = 0
    out["whois_missing"] = 1
    if status != "ok":
        return out

    a, aaaa = info.get("a", []), info.get("aaaa", [])
    mx, ns, txt = info.get("mx", []), info.get("ns", []), info.get("txt", [])
    ttls = info.get("ttls", [])
    out.update({
        "dns_has_a_record": int(bool(a)),
        "dns_a_count": len(a),
        "dns_has_aaaa_record": int(bool(aaaa)),
        "dns_aaaa_count": len(aaaa),
        "dns_ttl_min": min(ttls) if ttls else NAN,
        "dns_ttl_max": max(ttls) if ttls else NAN,
        "dns_ttl_mean": sum(ttls) / len(ttls) if ttls else NAN,
        "dns_has_mx": int(bool(mx)),
        "dns_mx_count": len(mx),
        "dns_has_ns": int(bool(ns)),
        "dns_ns_count": len(ns),
        "dns_has_cname": int(info.get("cname_hops", 0) > 0),
        "dns_cname_hops": info.get("cname_hops", 0),
        "dns_has_txt": int(bool(txt)),
        "dns_has_spf": int(any("v=spf1" in t.lower() for t in txt)),
        "dns_has_dmarc": int(any("v=dmarc1" in t.lower() for t in info.get("dmarc", []))),
        "dns_unique_ip_prefixes": len({ip.rsplit(".", 1)[0] for ip in a}),
    })
    whois = info.get("whois") or {}
    if any(not math.isnan(float(v)) for v in whois.values()):
        out.update(whois)
        out["whois_available"] = 1
        out["whois_missing"] = 0
    return out
