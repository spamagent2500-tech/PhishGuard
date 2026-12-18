from __future__ import annotations

import base64
import requests


VT_URL = "https://www.virustotal.com/api/v3/urls/{}"


def check_virustotal(url: str, api_key: str) -> dict:
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    response = requests.get(
        VT_URL.format(url_id),
        headers={"x-apikey": api_key, "accept": "application/json"},
        timeout=12,
    )
    if response.status_code == 404:
        return {"status": "not_found", "confirmed_malicious": False, "message": "VirusTotal has no existing analysis for this URL. PhishGuard did not submit it for scanning."}
    if response.status_code == 401:
        return {"status": "unauthorized", "message": "VirusTotal rejected the API key. Check the key and your account permissions."}
    if response.status_code == 403:
        return {"status": "forbidden", "message": "This VirusTotal account or key cannot access this report."}
    if response.status_code == 429:
        return {"status": "rate_limited", "message": "VirusTotal rate limit reached. Wait before trying again."}
    if response.status_code >= 500:
        return {"status": "unavailable", "message": "VirusTotal is temporarily unavailable."}
    if response.status_code != 200:
        return {"status": "error", "message": f"VirusTotal returned HTTP {response.status_code}."}
    data = response.json().get("data", {}).get("attributes", {})
    stats = data.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    return {
        "status": "found",
        "confirmed_malicious": malicious > 0,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "last_analysis_date": data.get("last_analysis_date"),
        "reputation": data.get("reputation"),
        "message": (f"{malicious} engine(s) currently mark this URL as malicious." if malicious else "No engines in the returned report currently mark this URL as malicious; this is not a safety guarantee."),
        "source": "VirusTotal existing URL report",
        "submission": "Existing report lookup only; URL was not submitted for scanning.",
    }
