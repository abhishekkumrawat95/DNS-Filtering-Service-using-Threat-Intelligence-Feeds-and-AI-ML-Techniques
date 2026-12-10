from __future__ import annotations

import re

_HOSTNAME_LABEL_REGEX = re.compile(r"^[a-z0-9-]+$")

_DNS_LABEL_REGEX = re.compile(r"^[a-z0-9_-]+$")

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63


def normalize_domain(domain: str, allow_underscore: bool = False) -> str:
    if not isinstance(domain, str):
        raise TypeError(f"Domain must be a string, got {type(domain).__name__}")

    cleaned = domain.strip()
    if not cleaned:
        raise ValueError("Domain name cannot be empty or whitespace only")

    cleaned = cleaned.rstrip(".")
    if not cleaned:
        raise ValueError("Domain name cannot be empty or root dot only")

    cleaned = cleaned.lower()

    try:
        ascii_domain = cleaned.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeEncodeError, UnicodeDecodeError) as err:
        raise ValueError(f"Domain '{domain}' failed IDNA encoding: {err}") from err

    if len(ascii_domain) > MAX_DOMAIN_LENGTH:
        raise ValueError(
            f"Domain name exceeds maximum allowed length of {MAX_DOMAIN_LENGTH} characters "
            f"(got {len(ascii_domain)} characters in '{ascii_domain}')"
        )

    pattern = _DNS_LABEL_REGEX if allow_underscore else _HOSTNAME_LABEL_REGEX
    labels = ascii_domain.split(".")
    for idx, label in enumerate(labels):
        if not label:
            raise ValueError(
                f"Domain '{domain}' contains empty label (consecutive or leading/trailing dots)"
            )
        if len(label) > MAX_LABEL_LENGTH:
            raise ValueError(
                f"Domain label '{label}' exceeds maximum allowed length of {MAX_LABEL_LENGTH} "
                f"characters (got {len(label)} characters)"
            )
        if not pattern.match(label):
            if "_" in label and not allow_underscore:
                raise ValueError(
                    f"Domain label '{label}' contains underscores; underscores are disallowed in standard "
                    f"hostnames by RFC 952/1123 (use allow_underscore=True or normalize_dns_name for DNS service records)"
                )
            raise ValueError(
                f"Domain label '{label}' contains invalid characters (only a-z, 0-9, and '-' permitted)"
            )
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(
                f"Domain label '{label}' cannot start or end with a hyphen"
            )

    return ascii_domain


def normalize_dns_name(domain: str) -> str:
    return normalize_domain(domain, allow_underscore=True)


def reverse_domain(domain: str, allow_underscore: bool = False) -> str:
    normalized = normalize_domain(domain, allow_underscore=allow_underscore)
    labels = normalized.split(".")
    labels.reverse()
    return ".".join(labels)


TWO_PART_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "nic.in", "ac.in", "edu.in", "res.in", "gov.in",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "co.za", "net.za", "org.za", "ac.za", "gov.za",
    "co.il", "org.il", "net.il", "ac.il", "gov.il",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
    "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
})


def extract_registered_domain(domain: str, allow_underscore: bool = False) -> str:
    norm = normalize_domain(domain, allow_underscore=allow_underscore)
    labels = norm.split(".")
    if len(labels) <= 2:
        return norm

    suffix_candidate = f"{labels[-2]}.{labels[-1]}"
    if suffix_candidate in TWO_PART_PUBLIC_SUFFIXES:
        if len(labels) >= 3:
            return f"{labels[-3]}.{suffix_candidate}"
        return norm

    return f"{labels[-2]}.{labels[-1]}"


def is_subdomain_or_exact(query_domain: str, target_domain: str, allow_underscore: bool = False) -> bool:
    rev_query = reverse_domain(query_domain, allow_underscore=allow_underscore)
    rev_target = reverse_domain(target_domain, allow_underscore=allow_underscore)
    return rev_query == rev_target or rev_query.startswith(rev_target + ".")


KNOWN_TRUSTED_DOMAINS: frozenset[str] = frozenset({
    "google.com",
    "googleapis.com",
    "googletagmanager.com",
    "google-analytics.com",
    "gstatic.com",
    "googleusercontent.com",
    "youtube.com",
    "ytimg.com",
    "gmail.com",
    "ggpht.com",
    "gvt1.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "cloudflare.com",
    "cdnjs.cloudflare.com",
    "cloudflare-dns.com",
    "cloudflareinsights.com",
    "jsdelivr.net",
    "unpkg.com",
    "akamai.net",
    "akamaiedge.net",
    "fastly.net",
    "microsoft.com",
    "azure.com",
    "windows.com",
    "live.com",
    "office.com",
    "msn.com",
    "bing.com",
    "skype.com",
    "msftconnecttest.com",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "aaplimg.com",
    "amazon.com",
    "amazonaws.com",
    "cloudfront.net",
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "gitlab.com",
    "svvv.edu.in",
    "sviit.edu.in",
    "linkedin.com",
    "licdn.com",
    "twitter.com",
    "x.com",
    "twimg.com",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "whatsapp.com",
    "wikipedia.org",
    "wikimedia.org",
    "localhost",
    "local",
    "healthcheck.local",
    "resolver.local",
})


def is_known_trusted_domain(domain: str, allow_underscore: bool = True) -> bool:
    try:
        norm = normalize_domain(domain, allow_underscore=allow_underscore)
        if norm in KNOWN_TRUSTED_DOMAINS:
            return True
        apex = extract_registered_domain(norm, allow_underscore=allow_underscore)
        if apex in KNOWN_TRUSTED_DOMAINS:
            return True
        for trusted in KNOWN_TRUSTED_DOMAINS:
            if norm == trusted or norm.endswith("." + trusted):
                return True
    except Exception:
        pass
    return False
