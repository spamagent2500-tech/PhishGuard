from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit, quote

import requests

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "lnkd.in", "bit.do",
}
URGENCY_TERMS = ("immediately", "urgent", "action required", "within 24 hours", "right away", "asap", "final notice", "act now")
THREAT_TERMS = ("suspend", "suspended", "closed", "deactivate", "terminated", "legal action", "locked", "expire", "access will be removed")
SENSITIVE_TERMS = ("password", "passcode", "one-time code", "verification code", "social security", "bank details", "credit card", "security code", "login credentials")
SECRET_QUERY_KEYS = {"password", "passwd", "pwd", "passcode", "token", "access_token", "refresh_token", "api_key", "apikey", "secret", "auth", "session", "otp", "code"}


def redact_sensitive_values(text: str) -> str:
    """Redact obvious labeled secrets before scan inputs are persisted or reported."""
    return re.sub(
        r"(?i)\b(password|passwd|passcode|one[- ]time code|verification code|api[_ -]?key|access[_ -]?token|refresh[_ -]?token|token|authorization|auth|session|secret|otp)\b(\s*(?:is|=|:)\s*)([^\s,;<>\"']+)",
        r"\1\2[REDACTED]",
        text,
    )


def normalize_url(raw: str) -> tuple[str, bool, bool]:
    """Return normalized URL, whether credentials were stripped, and whether an explicit scheme existed."""
    value = raw.strip()
    if not value or len(value) > 4096:
        raise ValueError("Enter a valid URL up to 4,096 characters long.")
    if any(ord(char) < 32 for char in value):
        raise ValueError("The URL contains unsupported control characters.")
    explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value))
    candidate = value if explicit_scheme else "https://" + value
    try:
        parts = urlsplit(candidate)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs can be analyzed.")
        hostname = parts.hostname
        if not hostname:
            raise ValueError("That does not appear to contain a valid hostname.")
        # Validate the port before using the hostname. Credentials are never persisted.
        port = parts.port
        had_credentials = parts.username is not None or parts.password is not None
        host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            if len(host) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", host):
                raise ValueError("The hostname is not valid. Check the URL and try again.")
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc += f":{port}"
        safe_query = urlencode([
            (key, "[REDACTED]" if key.lower().replace("-", "_") in SECRET_QUERY_KEYS else value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ])
        safe_fragment_values = parse_qsl(parts.fragment, keep_blank_values=True)
        safe_fragment = urlencode([
            (key, "[REDACTED]" if key.lower().replace("-", "_") in SECRET_QUERY_KEYS else value)
            for key, value in safe_fragment_values
        ]) if "=" in parts.fragment else parts.fragment
        clean = urlunsplit((scheme, netloc, parts.path or "/", safe_query, safe_fragment))
        return clean, had_credentials, explicit_scheme
    except ValueError as exc:
        if str(exc).startswith(("Only ", "That ", "The hostname", "Enter ", "The URL")):
            raise
        raise ValueError("That does not appear to be a valid HTTP or HTTPS URL.") from exc


def _registrable_domain(host: str) -> str:
    labels = host.split(".")
    compound = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz", "com.br", "com.cn", "co.jp", "co.in", "com.sg", "com.mx"}
    if len(labels) >= 3 and ".".join(labels[-2:]) in compound:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _dns_record(domain: str, record_type: str) -> list[str]:
    # DNS-over-HTTPS queries ask for records only. The URL host itself is never fetched.
    response = requests.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": domain, "type": record_type},
        headers={"accept": "application/dns-json"}, timeout=2.5,
    )
    if response.status_code != 200:
        return []
    data = response.json()
    return [str(item.get("data", "")) for item in data.get("Answer", []) if item.get("data")]


def _domain_details(host: str) -> dict:
    details: dict = {"hostname": host, "registrable_domain": _registrable_domain(host), "dns": {}, "age": None, "source_note": "DNS and registration data are retrieved from public lookup services; the analyzed website is not opened."}
    try:
        ipaddress.ip_address(host)
        details["dns"] = {"note": "A literal IP address was supplied; DNS record lookup does not apply."}
        details["age"] = {"available": False, "note": "Registration age is unavailable for a literal IP address."}
        return details
    except ValueError:
        pass
    domain = details["registrable_domain"]
    records: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(_dns_record, domain, kind): kind for kind in ("A", "AAAA", "MX", "NS")}
        for future in as_completed(futures, timeout=4):
            kind = futures[future]
            try:
                records[kind] = future.result()
            except Exception:
                records[kind] = []
    details["dns"] = records
    details["age"] = _rdap_age(domain)
    return details


def _rdap_age(domain: str) -> dict:
    try:
        response = requests.get(f"https://rdap.org/domain/{quote(domain, safe='.-')}", timeout=3.5, headers={"accept": "application/rdap+json, application/json"})
        if response.status_code == 404:
            return {"available": False, "note": "No registration record was returned by RDAP."}
        if response.status_code != 200:
            return {"available": False, "note": "Registration age could not be retrieved right now."}
        created = None
        for event in response.json().get("events", []):
            if event.get("eventAction", "").lower() in ("registration", "registered", "creation"):
                created = event.get("eventDate")
                break
        if not created:
            return {"available": False, "note": "The registry did not provide a domain creation date."}
        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
        age_days = max(0, (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).days)
        return {"available": True, "created": dt.date().isoformat(), "age_days": age_days, "note": "A young domain is a caution signal, not proof of malicious activity."}
    except Exception:
        return {"available": False, "note": "Registration age lookup is unavailable."}


def analyze_url(raw: str, domain_lookup: bool = True) -> dict:
    clean, had_credentials, explicit_scheme = normalize_url(raw)
    parts = urlsplit(clean)
    host = parts.hostname or ""
    host_labels = host.split(".")
    reasons: list[dict] = []
    score = 0

    def flag(title: str, detail: str, points: int) -> None:
        nonlocal score
        reasons.append({"title": title, "detail": detail, "points": points})
        score += points

    try:
        ipaddress.ip_address(host)
        flag("IP address used as host", "The link points directly to an IP address rather than a recognizable domain.", 28)
    except ValueError:
        pass
    if had_credentials:
        flag("Misleading user-info pattern", "Text before @ can make a link look like another site; embedded credentials were removed before saving.", 22)
    if host in SHORTENERS or any(host.endswith("." + domain) for domain in SHORTENERS):
        flag("URL shortener", "The destination is obscured by a link-shortening service.", 18)
    if len(host_labels) >= 5:
        flag("Excessive subdomains", f"The hostname contains {len(host_labels) - 2} subdomain labels.", 15)
    elif len(host_labels) == 4:
        flag("Multiple subdomains", "Several subdomain layers can make the registrable domain harder to spot.", 8)
    if "xn--" in host:
        flag("Internationalized hostname", "Punycode can be used to create lookalike characters in domain names.", 12)
    if parts.scheme == "http":
        flag("No HTTPS protection", "The supplied link uses HTTP, so the connection is not encrypted.", 12)
    elif not explicit_scheme:
        reasons.append({"title": "Scheme assumed", "detail": "No scheme was supplied; HTTPS was assumed for analysis. No connection to the site was made.", "points": 0})
    if len(clean) > 180:
        flag("Unusually long URL", "Long links can conceal their destination or carry excessive tracking parameters.", 10)
    elif len(clean) > 100:
        flag("Long URL", "The link is longer than typical and should be checked carefully.", 5)
    if host.count("-") >= 3:
        flag("Hyphen-heavy hostname", "Multiple hyphens can be used in deceptive lookalike domains.", 7)
    if re.search(r"%[0-9a-fA-F]{2}", parts.path + parts.query):
        flag("Encoded characters", "The path or query contains percent-encoded characters that can obscure its meaning.", 5)
    suspicious_words = ("login", "verify", "secure", "account", "password", "billing", "update", "wallet", "signin")
    matched_words = [word for word in suspicious_words if word in (host + parts.path + parts.query).lower()]
    if matched_words:
        flag("Sensitive-action wording", f"The URL contains {', '.join(matched_words[:4])}; these words are common in both legitimate and deceptive links.", 7)

    score = min(100, score)
    risk = "HIGH RISK" if score >= 65 else "MEDIUM RISK" if score >= 30 else "LOW RISK"
    if not reasons:
        reasons.append({"title": "No strong heuristic indicators found", "detail": "This is not proof that the URL is safe. Heuristic checks can miss new or targeted threats.", "points": 0})
    domain_info = None
    if domain_lookup:
        try:
            domain_info = _domain_details(host)
        except Exception:
            domain_info = {"hostname": host, "registrable_domain": _registrable_domain(host), "dns": {}, "age": {"available": False, "note": "Passive domain lookups are temporarily unavailable."}, "source_note": "The URL was not opened."}
        age = (domain_info or {}).get("age") or {}
        if age.get("available") and age.get("age_days", 999999) < 90:
            points = 12 if age["age_days"] < 30 else 8
            reasons.append({"title": "Recently registered domain", "detail": f"RDAP reports this domain was registered {age['age_days']} days ago. Newness is a caution signal, not proof.", "points": points})
            score = min(100, score + points)
            risk = "HIGH RISK" if score >= 65 else "MEDIUM RISK" if score >= 30 else "LOW RISK"
    actions = _recommendations(score, reasons)
    return {
        "kind": "url", "input": clean, "score": score, "risk": risk, "reasons": reasons,
        "hostname": host, "scheme": parts.scheme, "https": parts.scheme == "https",
        "domain": domain_info, "recommendations": actions,
        "disclaimer": "Heuristic warnings are not confirmed detections. PhishGuard never opens or downloads from the analyzed URL.",
    }


def analyze_email(text: str) -> dict:
    reasons: list[dict] = []
    score = 0
    lower = text.lower()

    def flag(title: str, detail: str, points: int) -> None:
        nonlocal score
        reasons.append({"title": title, "detail": detail, "points": points})
        score += points

    urgency = [term for term in URGENCY_TERMS if term in lower]
    threats = [term for term in THREAT_TERMS if term in lower]
    sensitive = [term for term in SENSITIVE_TERMS if term in lower]
    if urgency:
        flag("Urgency pressure", f"Urgency language detected: {', '.join(urgency[:4])}.", 10)
    if threats:
        flag("Threat or account-pressure language", f"Potential threat language detected: {', '.join(threats[:4])}.", 12)
    if sensitive:
        flag("Sensitive-information request or reference", f"Sensitive terms detected: {', '.join(sensitive[:5])}. Verify any request through an official channel; never provide secrets in response to an email.", 18)
    if re.search(r"\b(send|reply with|provide|enter|confirm|share)\b.{0,55}\b(password|passcode|code|credentials|card number|bank details)\b", lower, re.S):
        flag("Direct credential request pattern", "The message appears to ask the reader to provide authentication or payment information.", 20)

    extracted = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text, flags=re.I)
    for href in re.findall(r"href\s*=\s*[\"']([^\"']+)", text, flags=re.I):
        if href.lower().startswith(("http://", "https://")):
            extracted.append(href)
    urls: list[dict] = []
    seen = set()
    for raw in extracted:
        candidate = raw.rstrip(".,;:!?)]}")
        if candidate in seen or len(urls) >= 8:
            continue
        seen.add(candidate)
        try:
            item = analyze_url(candidate, domain_lookup=False)
            urls.append({"url": item["input"], "score": item["score"], "risk": item["risk"], "reasons": item["reasons"]})
        except ValueError:
            continue
    if urls:
        highest = max(urls, key=lambda item: item["score"])
        points = min(35, round(highest["score"] * 0.35))
        if points:
            flag("Suspicious link found", f"One or more embedded links have risk indicators; the highest heuristic link score is {highest['score']}/100.", points)
    if not reasons:
        reasons.append({"title": "No strong social-engineering indicators found", "detail": "Text-only analysis cannot prove that a message is safe. Verify unexpected requests independently.", "points": 0})
    score = min(100, score)
    risk = "HIGH RISK" if score >= 65 else "MEDIUM RISK" if score >= 30 else "LOW RISK"
    return {
        "kind": "email", "input": redact_sensitive_values(text), "score": score, "risk": risk,
        "reasons": reasons, "links": urls, "recommendations": _recommendations(score, reasons, email=True),
        "disclaimer": "This is a local heuristic assessment, not proof that a message is legitimate or malicious.",
    }


def _recommendations(score: int, reasons: list[dict], email: bool = False) -> list[str]:
    if score >= 65:
        actions = ["Do not follow the link or reply to the message.", "Verify the request using a known, independently obtained contact method.", "Report the message to your organization’s security team or mail provider."]
    elif score >= 30:
        actions = ["Pause before acting; check the sender and destination carefully.", "Open the organization’s official website directly rather than following the message link.", "Do not share passwords, one-time codes, or payment details by email."]
    else:
        actions = ["No strong indicators were found, but this does not guarantee safety.", "Confirm unexpected requests independently and avoid sharing authentication secrets."]
    if email and not any("link" in action.lower() for action in actions):
        actions.append("Treat unexpected links and attachments cautiously.")
    return actions
