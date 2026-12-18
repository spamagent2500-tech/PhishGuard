# PhishGuard

PhishGuard is a defensive phishing-analysis dashboard for URLs and email content. It is built with Python 3, Flask, SQLite, vanilla JavaScript, and ReportLab.

## Run locally

```bash
python3 -m pip install -r requirements.txt
python3 app.py
```

Open `http://localhost:3000`. Set `PORT` to change the listener port and `PHISHGUARD_DB` to choose another SQLite database path. In the managed preview, the app starts on the platform-provided port.

## Included

The dashboard provides URL and email heuristic analysis, risk explanations and recommendations, passive DNS/RDAP context for direct URL scans, a SQLite-backed scan history, PDF reports, and an optional VirusTotal existing-report lookup. Scoring categories are low (0–29), medium (30–64), and high (65–100). Scores are heuristic indicators, not a verdict or safety guarantee.

## Safety and privacy boundaries

Analyzed sites are never opened, downloaded from, redirected to, or submitted automatically. Direct URL scans may query Cloudflare DNS-over-HTTPS and RDAP using the hostname only; the website itself is not fetched. Email links are scored locally without DNS requests. VirusTotal access is optional; it looks up an existing report only, and the API key is sent in a request header for that lookup and is not saved. VirusTotal receives the URL being queried.

Scan inputs and results are saved in the local SQLite database to support history and reports. Obvious credential-like labeled values in email text and sensitive URL query/fragment values are redacted before saving. Embedded URL user-info is stripped. Avoid pasting passwords, one-time codes, or secrets. The SQLite file is under `instance/` by default and excluded from Git.

## Tests

Run `python3 -m unittest discover -s tests -v` for targeted tests covering analysis, secret redaction, scan APIs, local history, and PDF output.
