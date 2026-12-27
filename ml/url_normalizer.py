"""Refang, validate and split URLs. Nothing in here touches the network."""
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ml.config import MAX_URL_LENGTH

try:
    import tldextract
    # empty suffix_list_urls means it only uses the copy shipped with the package
    _extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except ImportError:
    _extract = None

# enough for the offline fallback when tldextract is not installed
TWO_PART_SUFFIXES = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in", "nic.in",
    "bank.in", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "com.cn", "co.za", "com.sg", "com.my", "com.pk",
    "com.bd", "com.tr", "com.mx", "com.ar", "co.id", "co.kr",
}


class URLError(ValueError):
    pass


@dataclass
class ParsedURL:
    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    fragment: str
    subdomain: str
    domain: str
    suffix: str
    registrable_domain: str
    is_ip: bool
    warnings: list = field(default_factory=list)

    @property
    def body(self):
        """Everything after the scheme."""
        text = self.url.split("://", 1)[1]
        return text


def refang(text):
    text = re.sub(r"^\s*h(xx|XX)p", "http", text)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text, flags=re.I)
    return text.replace("[://]", "://").replace("[:]", ":")


def defang(url):
    if "://" in url:
        scheme, rest = url.split("://", 1)
        scheme = scheme.replace("http", "hxxp") + "://"
    else:
        scheme, rest = "", url
    cut = re.search(r"[/?#]", rest)
    end = cut.start() if cut else len(rest)
    return scheme + rest[:end].replace(".", "[.]") + rest[end:]


def parse_ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_private_host(host):
    """True for anything that points back into our own machine or network."""
    host = host.lower().rstrip(".")
    ip = parse_ip(host)
    if ip:
        mapped = getattr(ip, "ipv4_mapped", None)
        return not (mapped or ip).is_global or ip.is_multicast
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        return True
    # 2130706433, 0x7f.1 and 127.1 are all loopback to many resolvers
    if all(re.fullmatch(r"0x[0-9a-f]*|\d+", part) for part in host.split(".")):
        return True
    return "." not in host


def split_host(host):
    if _extract:
        res = _extract(host)
        sub, dom, suffix = res.subdomain, res.domain, res.suffix
        if dom and suffix:
            return sub, dom, suffix
    labels = host.split(".")
    if len(labels) == 1:
        return "", host, ""
    size = 2 if len(labels) > 2 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES else 1
    return ".".join(labels[:-size - 1]), labels[-size - 1], ".".join(labels[-size:])


def _clean_host(host):
    host = host.rstrip(".").lower()
    if not host:
        raise URLError("URL has no hostname")
    if parse_ip(host):
        return host
    try:
        host = host.encode("idna").decode("ascii") if not host.isascii() else host
    except UnicodeError:
        raise URLError("Hostname is not a valid internationalised name")
    if len(host) > 253:
        raise URLError("Hostname is too long")
    for label in host.split("."):
        if not re.fullmatch(r"[a-z0-9_-]{1,63}", label):
            raise URLError("Hostname contains invalid characters")
    return host


def normalize_url(raw):
    if not isinstance(raw, str) or not raw.strip():
        raise URLError("URL is empty")
    text = refang(raw.strip())
    if len(text) > MAX_URL_LENGTH:
        raise URLError(f"URL is longer than {MAX_URL_LENGTH} characters")
    if re.search(r"[\x00-\x20\x7f]", text):
        raise URLError("URL contains spaces or control characters")

    warnings = []
    match = re.match(r"([a-zA-Z][a-zA-Z0-9+.-]*):(.*)", text)
    # "example.com:8080/x" looks like a scheme but is host:port
    is_host_port = (bool(match) and re.match(r"\d+([/?#]|$)", match.group(2))
                    and ("." in match.group(1) or match.group(1).lower() == "localhost"))
    if match and not is_host_port:
        if match.group(1).lower() not in ("http", "https"):
            raise URLError("Only http and https URLs are accepted")
        if not match.group(2).startswith("//"):
            raise URLError("Malformed URL")
    else:
        text = "http://" + text.lstrip("/")
        warnings.append("No scheme given, assumed http://")

    # browsers treat backslashes before the query as forward slashes
    head, sep, tail = text.partition("?")
    text = head.replace("\\", "/") + sep + tail

    try:
        parts = urlsplit(text)
        port = parts.port
        hostname = parts.hostname or ""
    except ValueError:
        raise URLError("Could not parse host or port")

    scheme = parts.scheme.lower()
    host = _clean_host(hostname)
    ip = parse_ip(host)

    netloc = f"[{host}]" if ":" in host else host
    if "@" in parts.netloc:
        netloc = parts.netloc.rsplit("@", 1)[0] + "@" + netloc
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        port = None
    if port is not None:
        netloc += f":{port}"

    url = f"{scheme}://{netloc}{parts.path}"
    if parts.query:
        url += "?" + parts.query
    if parts.fragment:
        url += "#" + parts.fragment

    if ip:
        sub, dom, suffix, registrable = "", host, "", host
    else:
        sub, dom, suffix = split_host(host)
        registrable = f"{dom}.{suffix}" if suffix else dom

    return ParsedURL(url, scheme, host, port, parts.path, parts.query, parts.fragment,
                     sub, dom, suffix, registrable, bool(ip), warnings)
