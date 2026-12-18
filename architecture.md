# PhishGuard architecture and design

## Architecture

A Python 3 / Flask application serves the HTML template, CSS and JavaScript, and exposes same-origin JSON endpoints. The analyzer is split into URL/email heuristics, passive domain lookups, VirusTotal integration, SQLite scan storage, and ReportLab PDF generation. The SQLite database lives under `instance/` by default and can be relocated with `PHISHGUARD_DB`; the managed database is deliberately not used because the product brief calls for local SQLite history. Run the Flask app on the platform's configured port (3000) and honor `PORT`.

URL analysis parses and scores the supplied text locally. The app never opens the analyzed site, follows redirects, downloads files, or submits URLs for scanning. Optional domain context is obtained through fixed DNS-over-HTTPS and RDAP endpoints using only the hostname. VirusTotal performs a GET for an already-existing URL report; it does not request a scan. A user-supplied VirusTotal key is sent in a request header for that one lookup and is not logged, returned, or persisted.

Email scans extract and score links locally without making domain lookups. A scan stores the analyzed input and result locally in SQLite for history and PDF reports, but a URL's embedded username/password is removed before storage. API keys are not part of scan records.

## Design direction

Three compact style directions were considered: (1) **Midnight SOC console** — dark operational surfaces with precise green/blue status lights (**0.07**); (2) **Terminal-native lab** — monospace-first, dense text and command-line motifs (**0.06**); (3) **Frosted enterprise security** — pale cards and restrained navy controls (**0.05**). Chosen: **Midnight SOC console**, because it best fits the requested dark cybersecurity dashboard while keeping risk signals highly legible.

- **Design Movement:** Contemporary security-operations center interface, balancing terminal precision with an approachable analyst workstation.
- **Core Principles:** Explain every score; separate heuristic warnings from confirmed intelligence; make safe-by-default actions obvious; keep status and navigation predictable.
- **Color Philosophy:** Deep ink and navy provide a low-glare working surface; electric green marks active/protected states; blue signals tools and information; amber and red are reserved for escalating risk.
- **Layout Paradigm:** Persistent left navigation rail with a wide, variable workspace, an operational header, and asymmetrical content panels that prioritize the current scan over vanity metrics.
- **Signature Elements:** A subtle signal-grid texture; a segmented risk meter; compact monospace evidence labels and live scan pulse.
- **Interaction Philosophy:** Scanning is explicit, results are inspectable, secrets stay transient, and every network boundary is stated in context.
- **Animation:** Short, low-amplitude pulse for the scan state and restrained transitions for navigation and result reveal; respect reduced-motion preferences; no looping alert animations after a scan ends.
- **Typography System:** Inter/system sans for headings and body, with a system monospace stack for URLs, scores, timestamps and technical metadata. Large title 28–32px, section title 16–19px, body 13–15px, labels 10–12px.
- **Brand Essence:** A transparent first-pass phishing analysis workstation for students and defensive security teams. Personality: precise, calm, candid.
- **Brand Voice:** Direct, factual, non-alarmist. Example: “A warning is a lead—not a verdict.” “The link was analyzed without opening it.”
- **Wordmark & Logo:** “PhishGuard” paired with an angular shield outline containing a signal checkmark, rendered as a small SVG mark rather than default text alone.
- **Signature Brand Color:** Signal mint `#39E6A5`.

## Technology notes

- Python 3, Flask, HTML5, CSS3, vanilla JavaScript.
- SQLite local file for scan history; ReportLab for downloadable PDF reports.
- Requests used for DNS-over-HTTPS, RDAP, and VirusTotal API access, all with bounded timeouts and graceful failure states.
- User input is length-limited and URLs are validated as HTTP/HTTPS. No CORS is enabled. API keys are passed only in headers.
