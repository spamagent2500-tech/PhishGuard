# PhishGuard requirements

## Purpose
A professional defensive cybersecurity tool for students and ethical hacking laboratory demonstrations that assesses potentially phishy URLs and email content without visiting suspicious websites.

## URL analysis
- Accept and validate a URL; analyze structure, hostname and domain characteristics.
- Detect IP-address hosts, URL shorteners, excessive subdomains, misleading user-info, punycode, suspicious encoding, long links, HTTP (no HTTPS), and sensitive-action wording.
- Return a transparent numerical heuristic score from 0–100 and a LOW / MEDIUM / HIGH RISK category, with specific explanations and safety recommendations.
- Display hostname, registrable domain, DNS records where available, and domain age when available from public RDAP data. Remote DNS and RDAP lookups must never fetch the analyzed website.
- Never automatically visit, redirect to, submit, or download from an analyzed URL.

## Email analysis
- Accept pasted message text; identify urgency, threats/account pressure, sensitive-information requests, direct credential requests and embedded URLs.
- Score each embedded URL locally and explain the message-level flags. Do not resolve or open email links during email analysis.
- Tell users not to paste passwords, one-time codes or other secrets. No passwords are requested or collected.

## Threat intelligence
- Allow an optional VirusTotal API key for a single lookup. Send it only in the request header; do not store, return or log it.
- Retrieve only an existing VirusTotal URL report; never request a scan submission.
- Present positive engine detections as VirusTotal findings and keep them distinct from heuristic warnings; handle missing reports, invalid keys, access restrictions, service errors and rate limiting.

## History and reports
- Store scan inputs, date, score, category, summary and result locally in SQLite; allow users to review and delete history.
- Create downloadable PDF reports containing the analyzed input, score/category, indicators, embedded links where relevant, recommendations, and defensive-analysis disclaimer.
- Strip any URL-embedded user credentials before saving or reporting it.

## Interface
- Dark navy/black cybersecurity dashboard with green and blue accents, professional type, sidebar navigation, overview, URL scanner, email analyzer, history, threat-intelligence and reports sections.
- Animated scan state, clear risk colors, responsive layout, accessible labels and reduced-motion handling.

## Security / privacy
- Validate and size-limit user input and use bounded network timeouts.
- Do not execute downloads or fetch arbitrary URL destinations.
- Show that scan inputs are stored locally in SQLite and public DNS/RDAP lookups share a hostname with those lookup providers.
