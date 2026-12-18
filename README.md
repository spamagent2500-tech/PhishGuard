# PhishGuard

PhishGuard is a defensive phishing-analysis dashboard for URLs and email content. It is built with Python 3, Flask, SQLite, vanilla JavaScript, and ReportLab.

## Run locally

```bash
python3 -m pip install -r requirements.txt
python3 app.py
```

Open `http://localhost:3000`. Set `PORT` to change the listener port and `PHISHGUARD_DB` to choose another SQLite database path. In the managed preview and container, the app honors the supplied port.

## Features

The dashboard provides URL and email heuristic analysis, clear risk explanations and recommendations, passive DNS/RDAP context for direct URL scans, SQLite-backed scan history, downloadable PDF reports, and an optional VirusTotal existing-report lookup. Scores are LOW (0–29), MEDIUM (30–64), or HIGH (65–100). Heuristics are indicators, not a verdict or safety guarantee.

## Safety and privacy

Analyzed sites are never opened, downloaded from, redirected to, or automatically submitted for scanning. Direct URL scans may query Cloudflare DNS-over-HTTPS and RDAP using the hostname only; the website itself is not fetched. Email links are scored locally without DNS requests. VirusTotal access is optional; it looks up an existing report only. The API key is sent in a request header for that lookup and is not saved. VirusTotal receives the URL being queried.

Scan inputs and results are saved in SQLite to support history and reports. Obvious credential-like labeled values in email text and sensitive URL query/fragment values are redacted before saving; embedded URL user-info is stripped. Avoid pasting passwords, one-time codes, or secrets. The local database file is excluded from Git.

**Published-container note:** container filesystems are ephemeral, so SQLite history may be lost when a published container is replaced and is not shared across multiple instances. For durable production history, move persistence to a managed database or other persistent storage before relying on the published app for long-term records.

## Test evidence

The screenshot below is rendered from the actual verbose `unittest` output captured for this project. It shows the targeted checks for URL/email analysis, credential redaction, SQLite history, scan endpoints, and PDF generation.

![Screenshot of PhishGuard automated test results](docs/test-results.png)

Raw captured output: [`docs/test-run.txt`](docs/test-run.txt).

Re-run with:

```bash
python3 -m unittest discover -s tests -v
python3 docs/render_test_screenshot.py
```
