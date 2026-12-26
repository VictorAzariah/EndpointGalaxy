# Changelog

All notable changes to EndpointGalaxy (`endpointgalaxy`) are documented in this file.

The format follows [Semantic Versioning](https://semver.org/).

## [4.15.0] - 2026-12-26

### Added & Fixed
- **Multi-Method Subdomain & Domain Takeover Detection (`dns_engine.py`, `takeover.py`, `engine.py`, `reporting.py`, `tool_health.py`, `doctor.py`)**:
  - Added `MultiResolver.query_records()` and `MultiResolver.resolve_cname_chain()` so multi-hop `CNAME` chains are traced **even when `A` returns `NXDOMAIN`/`NO_DATA`** (fixing a major blind spot where dangling CNAME subdomains were skipped).
  - Expanded provider fingerprints from 21 → **45** cloud/SaaS entries (adding GitLab Pages, Cloudflare Pages/Workers, GCS, App Engine, Firebase Hosting, AWS Elastic Beanstalk/CloudFront/Amplify, Render, Railway, DigitalOcean App Platform, HubSpot, Squarespace, WordPress.com, Intercom, Campaign Monitor, Tilda, Wix, Strikingly, Framer, Kinsta/WP Engine, Agile CRM/Aftership/UserVoice, Acquia/HatenaBlog/Airee).
  - Upgraded HTTP probing to check **both** `https://` and `http://`, inspect `follow_redirects=False` `Location` headers + landing pages, match provider HTTP response **headers**, and inspect TLS certificate **SANs** for provider default certs.
  - Added apex & subzone **dangling `NS` delegation** checks (`dns_ns_delegation` / `dns_ns_lame_delegation`), **dangling `MX` exchange** checks (`dns_mx_nxdomain`), and **dangling `SPF include:`/`redirect=`** checks (`dns_spf_nxdomain`).
  - Added optional read-only corroboration via installed `subzy` / `subjack` (registered in `TOOL_SPECS`, `doctor.py`, and startup missing-tool warnings), merged without duplicates.
  - Expanded takeover candidate selection to include verified company assets when not `--strict-scope` and unresolved records (up to 200) for hidden dangling CNAMEs.
  - Added `Method` (`detection_source`) column to CLI & HTML takeover tables.

## [4.14.0] - 2026-12-26

### Added
- **Multi-Nameserver Discovery & DNS Zone Transfer (AXFR) Auditing (`dns_engine.py`, `recon.py`, `engine.py`, `reporting.py`)**:
  - Added `discover_nameservers()` aggregating `MultiResolver` `NS`, `dnspython` `NS`, `dig +short NS`, and WHOIS/RDAP delegated nameservers (deduplicated with resolved IPs and NXDOMAIN detection).
  - Added `attempt_zone_transfer_detailed()` testing **every** discovered nameserver (trying resolved IPs first with `dig AXFR` fallback), classifying each NS outcome (`vulnerable`, `refused`, `timeout`, `unresolvable`, `error`), and retaining sample records while keeping legacy `attempt_zone_transfer() -> List[str]` backward-compatible.
  - Added `audit_nameservers_and_zone_transfers()` to `run_comprehensive_recon()` so `--mode both` and `--company` automatically discover all NS and test AXFR across both the primary domain and unique registered apexes of verified company domains (reusing Phase 5 results unless WHOIS discovered extra NS; skipped with `--no-zone-transfer`).
  - Added **Authoritative Nameservers & DNS Zone Transfer (AXFR)** reporting across CLI, HTML (`7.4b`), DOCX (`7.2b`), PDF (`7.2b`), and JSON (`zone_transfers`), and promoted vulnerable AXFR (`Critical`) and dangling NS (`High`) into **0. Potentially Vulnerable or Interesting**.

## [4.13.0] - 2026-12-23

### Added
- **Optional Nuclei Scan on Alive Domains (`endpointgalaxy/nuclei_scan.py`, `cli.py`, `engine.py`, `reporting.py`, `tool_health.py`, `doctor.py`)**:
  - Added opt-in `--nuclei` integration (disabled by default) that runs an installed `nuclei` binary against alive, in-scope HTTP/HTTPS domains (`100 <= status < 600`, excluding timeouts/TLS/connect errors and respecting `--strict-scope` / verified company domains).
  - Added `--nuclei-severity`, `--nuclei-tags`, `--nuclei-exclude-tags` (default: `dos,fuzz,intrusive`), `--nuclei-templates`, `--nuclei-rate-limit` (default: `50`), `--nuclei-max-targets` (default: `50`), and `--nuclei-timeout` (default: `600`; `0` = no timeout).
  - Runs safely via `shell=False` argument lists with `-jsonl`, `-silent`, `-nc`, `-duc`, and `-ni`; omits `curl-command` and masks `extracted-results` values before reporting.
  - Registered `nuclei` in `TOOL_SPECS`, `doctor.py`, and startup missing-tool warnings.
  - Added Section **11. Optional Nuclei Scan** across CLI, HTML, DOCX, PDF, and JSON reports and promoted findings into Section **0. Potentially Vulnerable or Interesting** (keeping `all_endpoints.txt` as the sole `.txt` artifact in endpoint/both modes and zero `.txt` files in subdomains mode).

## [4.12.0] - 2026-12-23

### Fixed
- **ZoomEye API v2 Migration (`preflight.py`, `passive_sources.py`)**:
  - Updated preflight from deprecated `GET https://api.zoomeye.org/resources-info` to `POST https://api.zoomeye.ai/v2/userinfo` (validating JSON `code == 60000`).
  - Updated `fetch_zoomeye()` from v1 `api.zoomeye.org/domain/search` to `POST https://api.zoomeye.ai/v2/search` using base64-encoded `qbase64` queries and parsing `data[].domain` / `name` / `ssl.cert.subject.cn`.
- **Actionable API Error Reasons (`passive_sources.py`)**:
  - Added `_format_api_error()` to print sanitized JSON `error`/`message` reasons and tier hints for `Shodan` `403` (free tier lacks `/dns/domain`, use InternetDB), `Censys/v3` `403` (free tier blocks `/v3/global/search/query`; host lookup or Starter+ with `--censys-org-id` required), `Chaos` `401` (invalid/expired PDCP key), and `ZoomEye/v2`.
- **No Default Nmap Timeout (`cli.py`, `recon.py`, `utils.py`)**:
  - Changed `--nmap-timeout` default from `300` to `0` (`0` = no timeout; passes `timeout=None` to `subprocess.run()` so full 65k-port scans never get killed mid-run). Fixed the `or 300` bug in `recon.py` that ignored explicit `0`, and added unreachable-host detection (`0 hosts up`, `Network is unreachable`, `No route to host`, `Host seems down`, `Failed to resolve`) to stop cleanly only when a host is unreachable.

### Added
- **7 Additional High-Signal Secret Patterns (`js_secrets.py`)**:
  - Added `AWS Session Token`, `Heroku API Key`, `Cloudflare API Token`, `Datadog API Key`, `Artifactory Token`, `Firebase Database URL`, and `Firebase Config API Key` (bringing built-in patterns from 34 → 41 with entropy, placeholder filtering, and strict masking).

## [4.11.0] - 2026-12-23

### Changed
- **Censys Platform API v3 Personal Access Token (PAT) Support (`config.py`, `cli.py`, `preflight.py`, `passive_sources.py`, `company_discovery.py`, `recon.py`, `engine.py`)**:
  - Migrated Censys authentication and endpoints from legacy v1/v2 Basic Auth (`CENSYS_API_ID` / `CENSYS_API_SECRET`) to Censys Platform API v3 Bearer PAT (`--censys-token` / `CENSYS_API_TOKEN`, with `CENSYS_PAT` and `CENSYS_PERSONAL_ACCESS_TOKEN` env fallbacks) and optional `--censys-org-id` / `CENSYS_ORG_ID` (`X-Organization-ID` header + `?organization_id=`).
  - Updated subdomain search and organization search to `POST https://api.platform.censys.io/v3/global/search/query` (parsing `webproperty_v1`, `certificate_v1`, and `host_v1` hits with CenQL queries), host lookup to `GET https://api.platform.censys.io/v3/global/asset/host/{ip}`, and preflight validation to zero-credit `GET /v3/accounts/organizations/{org_id}/credits` (or `/v3/accounts/users/credits` when no Org ID is set).
  - Kept `--censys-id` / `--censys-secret` as deprecated legacy fallbacks when no PAT is supplied.

## [4.10.0] - 2026-12-22

### Added
- **Top "Potentially Vulnerable or Interesting" Priority Section (`reporting.py`, `engine.py`)**:
  - Added `build_juicy_highlights()` to aggregate, deduplicate, and priority-rank (`Critical` → `High` → `Medium` → `Low` → `Info`) high-signal findings from every scan module: subdomain takeovers (with HTTP evidence & remediation), masked JS/file (with file type & masked context snippet), GitHub & dir-scan secrets, passive CVEs, risk-ranked Nmap open ports, context-aware sensitive URLs, WHOIS/DNS/MX risks, TLS/HTTP/email/well-known posture issues, cloud storage bucket references, external workspace links, external dev artifacts, `robots.txt` disallowed paths, Shodan favicon hash pivot, protected/error hosts (`401`/`403`/`5xx`), interesting JS/source-map assets, leaked file paths, notable dir-scan hits, and high-value subdomain patterns.
  - Added color-coded severity summary strips (`Critical`, `High`, `Medium`, `Low`, `Info`) and semantic category color tones (`tone_cols=(0, 1)` / `badge_cols=(0, 1)`) right at the **top** of every report format (immediately below Executive Summary / KPIs and above Segment 1, keeping all Segments 1–10 intact): CLI, `report.html` (100% of highlights + jump-nav link, KPI card, and live search filter), `report.docx` (`15360` dxa widths), `report.pdf` (`778.0` pt widths), and `report.json` (`potentially_vulnerable_or_interesting` + `summary.highlights_count`).

## [4.9.0] - 2026-12-22

### Added
- **10 Additional Optional Passive Red-Team Enumeration Tools (`cli_tools.py`, `tool_health.py`, `doctor.py`, `engine.py`, `endpoints.py`)**:
  - `chaos` (`chaos-client` — passes `PDCP_API_KEY` via subprocess env, not argv)
  - `github-subdomains` (passes `GITHUB_TOKEN` via subprocess env, not argv)
  - `gitlab-subdomains` (adds `--gitlab-token` / `GITLAB_TOKEN` + read-only `/api/v4/user` preflight check)
  - `sublist3r`, `tlsx` (`-san -cn`), `cero` (TLS SAN scraper), `asnmap` (passive CIDR/ASN mapping in Phase 6), `uncover` (multi-engine passive discovery), `dnsrecon` (`-t std -j`), and `urlfinder` (passive archive URL discovery in endpoint collection & `historical_sources`).
  - `TOOL_SPECS` now audits **35** external binaries plus Common Crawl and Wayback APIs.
- **3 New Built-In Free Passive Subdomain APIs (`passive_sources.py`)**:
  - `fetch_anubis_db` (`jldc.me`), `fetch_urlscan_subdomains` (`urlscan.io` public search), and `fetch_wayback_subdomains` (Wayback Machine CDX hostname extraction).
- **Subprocess Env Support (`utils.py`)**: added optional `env=` parameter to `run_subprocess_detailed()` so token-based CLI tools avoid leaking secrets in command-line arguments.

### Changed
- **Explicit Startup `[WARNING]` Flags for Missing Tools (`engine.py`, `reporting.py`)**:
  - On scan initiation, missing external tools are now flagged explicitly with `[WARNING]` (summary count `N/TOTAL` plus category-grouped `[WARNING]` lines for `Subdomain / Passive`, `DNS / ASN / Recon`, `Archive / Crawling`, and `Secrets / Scan / Git`) and persisted under `tool_inventory.missing_details`.
  - Fixed `_tone_for_value("Missing")` in `reporting.py` so missing tools render with amber/yellow warning tones across CLI, HTML, DOCX, and PDF reports instead of muted grey.

## [4.8.0] - 2026-12-22

### Added
- **Optional Alive-Endpoint Directory Scanning (`endpointgalaxy/dir_scan.py`)**:
  - Added opt-in flags `--dir-scan {auto,pathplunderer,dirb}` (disabled by default), `--dir-wordlist PATH`, `--dir-max-targets N` (default `10`), and `--dir-timeout SECS` (default `180`).
  - Filters alive in-scope HTTP (`2xx`/`3xx`) targets, skips static/binary extensions, maps file endpoints (e.g. `.html`, `.php`) to their parent directory URL, deduplicates, and caps targets at `--dir-max-targets`.
  - Runs `pathplunderer -m dir` (standard discovery only — no `--bypass-403` / `--bypass-only` flags) with `--jsonl` and `--secrets`, or `dirb` (`-S -o`), with `auto` preferring `pathplunderer` and falling back to `dirb`.
  - Strictly enforces scope filtering and masks any secrets reported in PathPlunderer JSONL via `mask_secret()`, merges discovered in-scope URLs into `aggregator` and `all_endpoints.txt` (keeping `all_endpoints.txt` as the sole `.txt` output file and zero `.txt` files in `--mode subdomains`).
- **Tool Health & Reporting Integration**:
  - Registered `pathplunderer` and `dirb` in `tool_health.py` (`TOOL_SPECS`, now 25 external binaries) and `doctor.py` (`EXTERNAL_TOOLS`).
  - Added optional **Segment 10: Optional Directory Scanning** across CLI, `report.html`, `report.docx`, `report.pdf`, and `--json` (`report.json`).

## [4.7.0] - 2026-12-22

### Added
- **Default Live Crawling & Multi-File Secret/Path Scanning Across All Modes (`engine.py`)**:
  - Lifted `crawl_live_host()` and `scan_potential_files()` outside endpoint-only branching so `--mode subdomains`, `--mode endpoints`, and `--mode both` all crawl permissive live hosts (`HTTP < 400`) and scan discovered/crawled potential files for masked secrets and leaked file paths by default (still honoring `--no-crawl`, `--no-js-secrets` / `--no-file-secrets`, `--no-http-probe`, and `--offline`, and keeping zero `.txt` files in `--mode subdomains`).
- **Extended Passive Red-Team Attack-Surface Analysis (`endpointgalaxy/passive_redteam.py`, `--no-extended-passive`)** enabled by default in `--company` and `--mode both`:
  - **TLS / SSL Certificates & Protocol Posture**: issuer, CN, SANs, expiry window, trust/hostname errors, and deprecated `< TLSv1.2` detection.
  - **HTTP Security Headers, CORS, Cookies, WAF/CDN & Tech Stack**: HSTS/CSP/XFO/XCTO/Referrer-Policy/Permissions-Policy, wildcard CORS + credentials, version banner leaks, insecure session cookie flags, WAF/CDN, CMS, and framework detection.
  - **Extended Email Authentication**: MTA-STS (+ policy mode), TLS-RPT, BIMI, 14 common DKIM selectors, RFC 7208 SPF DNS-lookup limit (`> 10`), and DMARC `pct`/`rua` checks.
  - **SaaS, IdP / Entra ID Tenant & SRV Fingerprinting**: 35+ TXT/MX SaaS provider signatures, DNS SRV records, Microsoft Entra ID tenant ID, and `/.well-known/openid-configuration`.
  - **BGP / ASN & Netblock Summary**: IP → ASN/org/CIDR prefix/country via `ipinfo.io` and `api.bgpview.io`.
  - **Passive Cloud Storage Buckets & Workspace Links**: regex extraction over collected URLs/bodies for AWS S3, Azure Blob, GCP Storage, DigitalOcean Spaces, Firebase, Cloudflare R2, Backblaze B2, and public Trello/Notion/Atlassian/Slack/Discord/Figma/Airtable/SharePoint/Google Docs links.
  - **External Dev & API Footprint**: npm, PyPI, Docker Hub, GitLab public projects, and SwaggerHub public specs.
  - **Well-Known Files, Mobile App Links & Shodan Favicon Hash**: `security.txt` (expiry check), `assetlinks.json`, `apple-app-site-association`, sensitive `robots.txt` rules, wildcard `crossdomain.xml`/`clientaccesspolicy.xml`, `humans.txt`, `ads.txt`, and pure-Python signed `mmh3` Shodan `http.favicon.hash`.
  - **OSINT Pivots**: linked official social/bug-bounty profiles, high-value subdomain naming patterns, and tailored Shodan/Censys/Google/GitHub/crt.sh pivot queries.
- **Segmented Segment 9 Reporting**: rendered across CLI, HTML, DOCX, PDF, and `--json` (`report.json`).

### Fixed
- Removed a duplicate Segment 7 & 8 section insertion in `build_docx_bytes()` inside `endpointgalaxy/reporting.py` (covered by a new regression assertion).

## [4.6.0] - 2026-12-22

### Added
- **PathPlunderer-style Multi-File Secrets & File Path Extraction (`endpointgalaxy/js_secrets.py`, `endpointgalaxy/crawler.py`)**:
  - Extended scanning from `.js`-only assets to **all potential fetched readable files** (JS, HTML, JSON, `.env`, YAML, XML, `.map`, INI, properties, config, SQL, logs, txt — skipping static media/CSS/vendor bundles and soft-404 HTML wrappers).
  - Extracts leaked Unix/Windows OS paths, source-map paths (`webpack:///`, `file:///`), config/backup file references, and internal API routes (`ExtractedFilePathFinding`) alongside strictly masked credentials/keys across CLI, HTML, DOCX, PDF, and JSON reports.
- **Full Passive OSINT & Active Nmap Recon Suite (`endpointgalaxy/recon.py`)** executed automatically by default whenever `--company` or `--mode both` is enabled:
  - **WHOIS / RDAP Lookup & Risk Audit** (`--no-whois`): checks expiration urgency, missing `clientTransferProhibited` transfer locks, DNSSEC status, risky EPP states, unredacted contact emails, and dangling NS hostnames.
  - **DNS & MX Audit** (`--no-dns-audit`): enumerates `A`, `AAAA`, `NS`, `MX` (with IP resolution), `TXT` (SPF), `_dmarc`, `CAA`, and `SOA`, highlighting permissive SPF (`+all`), missing/weak DMARC, dangling MX targets, and missing CAA records.
  - **Reverse IP & Shodan / Censys Enumeration** (`--no-reverse-ip`): resolves PTR hostnames, co-hosted domains, free Shodan InternetDB ports/CVEs, and optional Shodan/Censys API service details.
  - **Multi-source Surface-Web Email Scraping** (`--no-emails`, `--hunter-key` / `HUNTER_API_KEY`): gathers email addresses from live pages, WHOIS contacts, `theHarvester`, Hunter.io, OpenPGP keyserver, and GitHub commits while preserving exact discovery source/URL provenance for every email.
  - **GitHub Recon** (`--no-github-recon`, `--github-token` / `GITHUB_TOKEN`): discovers company GitHub organizations & public repositories and searches for exposed secrets using `trufflehog`, `gitleaks`, `gitdorker` (plus `gitdocker` alias), and native GitHub API inspection.
  - **Digital Media Senior Management Disclosures** (`--no-management`): gathers publicly disclosed leadership titles/names across company website pages, JSON-LD `Person` schemas, Wikipedia, and GitHub org public member bios.
  - **Active Nmap Port Scanning** (`--no-port-scan`, `--nmap-max-hosts`, `--nmap-timeout`): executes `nmap -p- -sS -Pn -n --min-rate 140 <host> --open -sVC` against unique resolving target IPs (with automatic `-sT` fallback if raw-socket/Npcap privileges are unavailable) and parses open ports, versions, and NSE scripts into all reports.
- **Curated 1,441-word built-in DNS brute-force wordlist (`BUILTIN_WORDLIST`)**: enabled by default in both `--mode both` and `--company` runs.
- **Tool Health & Startup Inventory (`tool_health.py`, `doctor.py`)**: added `nmap`, `trufflehog`, `gitleaks`, `gitdorker` (`gitdocker`), and `whois` checks across `--check-tools`, `--doctor`, and startup banners.

## [4.5.0] - 2026-12-18

### Added
- **Built-in PathPlunderer-style Live Page Crawler (`endpointgalaxy/crawler.py`, `--no-crawl`, `--crawl-depth`, `--crawl-max-pages`)**:
  - Automatically crawls permissive live target hosts (`HTTP < 400`) recursively across HTML attributes (`href`, `src`, `action`, `data-*`, `srcset`, `<meta refresh>`), CSS `url(...)`, JavaScript endpoint/route literals (`fetch`, `axios`, `$.ajax`, ES imports, root-relative API paths), `robots.txt` / XML sitemaps, and open directory listings (`Index of /`, Apache/Nginx autoindex).
  - Avoids junk/non-page assets (`.png`, `.css`, `.woff2`, media), smart-skips static asset folders (`images/`, `css/`, `fonts/`, `locale/`), records sensitive file extensions via `HEAD` without downloading HTML/binary bodies, breaks redirect cycles cleanly, collapses redundant identical SPA fallback pages, and respects `401`/`403` access controls without forced browsing.
  - Passes fetched `.js` response bodies straight into `scan_js_secrets()` via `prefetched_js` cache to eliminate duplicate JS requests.

## [4.4.0] - 2026-12-18

### Added
- **Startup missing-tools visibility**: scan initialization now lists both available external tools and missing external tools (plus `--check-tools`/`--update-tools` tip) in the terminal and records `tool_inventory` in CLI, HTML, DOCX, PDF, and JSON reports.
- **JavaScript secret & key scanner (`endpointgalaxy/js_secrets.py`, `--no-js-secrets`, `--js-max-files`)**:
  - Safely streams in-scope `.js` assets (capped at 2 MiB per file, skipping benign minified vendor libraries, dead links, and soft-404 HTML responses) to detect AWS/GCP/GitHub/GitLab/Stripe/Slack/Discord/SendGrid/Mailgun/AI keys, private keys, database credential URIs, JWT/Bearer tokens, and high-entropy secret assignments.
  - Strictly masks all secret values (`masked_value`) and context snippets (including adjacent tokens on minified single-line bundles) so plaintext credentials never appear in CLI output, logs, or `.html`/`.docx`/`.pdf`/`.json` reports.

## [4.3.0] - 2026-12-13

### Added
- **Unified segmented colourful CLI + HTML, DOCX & PDF reporting (`endpointgalaxy/reporting.py`)**:
  - Prints complete, color-coded, segmented terminal tables for executive summary, API preflight/source diagnostics, all domain/subdomain categories (resolved, probed hosts, company domains, unresolved valid, wildcards, rejected), subdomain takeover indicators, sensitive URL findings, live `--alive` statuses, JavaScript assets, company endpoints, and out-of-scope exclusions.
  - Automatically exports three standalone colourful segmented reports under the scan output directory using pure Python standard library primitives (no heavy OS/C dependencies):
    - `report.html` (dark-theme interactive dashboard with jump navigation, KPI cards, status/confidence badges, live table search, and print stylesheet)
    - `report.docx` (Landscape A4 OOXML Word document with shaded cover banner, pastel/status cells, repeating dark table headers, and XML control-char sanitization)
    - `report.pdf` (Landscape A4 multi-page compressed PDF 1.4 vector report with RGB KPI cards, section banners, striped wrapped tables, and page footers)
- **Atomic binary output (`atomic_write_bytes`)**: safely writes `.docx` and `.pdf` outputs without leaving partial/corrupted files on interruption.

### Changed
- **Minimal `.txt` footprint**: `all_endpoints.txt` is now the **only** `.txt` file generated during endpoint scans; all other domain, subdomain, takeover, sensitive, host probe, and endpoint metadata outputs are surfaced directly in CLI and exported in `report.html`, `report.docx`, and `report.pdf` (plus optional `report.json` with `--json`).
- **Windows terminal ANSI handling**: switched `ColorPalette` to `colorama.just_fix_windows_console()` with automatic trailing reset in `safe_print()`, preventing stdout wrapper conflicts across piped/captured streams.

## [4.2.1] - 2026-12-13

### Fixed
- **Linux `--update` PEP 668 (`--break-system-packages`)**: `updater.py` automatically includes `--break-system-packages` for non-virtualenv Linux `pip` upgrades and `requirements.txt` syncs when PEP 668 (`EXTERNALLY-MANAGED`) or pip `>= 23.0.1` is detected, with automatic retry fallback on `externally-managed-environment` errors and updated manual recovery instructions.
- **Common Crawl reliability & `[Errno 111] Connection refused` resilience**: `fetch_commoncrawl_detailed()` now requests compact fields (`fl=url`, `limit=1000`), queries up to the top 2 healthy indices by default (falling back cleanly on `5xx`), spaces consecutive queries, short-circuits on consecutive TCP connection refusals with actionable proxy/firewall diagnostics, avoids re-hammering Common Crawl across already-covered subdomains in a scan, and adds a `requests` transport fallback inside `http_request_with_retry()`.

## [4.2.0] - 2026-12-10

### Added
- **External tool & archive health check (`--check-tools`, `--update-tools`)**: checks executable availability (`PATH` and managed tools directory `%LOCALAPPDATA%\endpointgalaxy\tools` / `~/.endpointgalaxy/tools`), verifies actual execution and version, validates expected CLI flags (`gau`, `waybackurls`, `hakrawler`, `gospider`, `katana`, `subfinder`, `assetfinder`, `findomain`, `amass`, `dnsx`, `puredns`, `shuffledns`, `massdns`, `dnsgen`, `altdns`, `theHarvester`, `dig`, `git`), compares against upstream GitHub releases, verifies Common Crawl & Wayback Machine APIs using `certifi`-backed TLS contexts, and safely installs/updates supported tools into the user-writable managed directory without modifying system binaries.
- **Subdomain takeover detection (`endpointgalaxy/takeover.py`, `--no-takeover`)**: non-destructive DNS (`CNAME` + target `NXDOMAIN`) and HTTP provider fingerprint correlation across 21 cloud/hosting service groups with tiered confidence scoring (`potential`, `low`, `medium`, `high`, `manually_verified`), writing `takeover_findings.txt` and JSON entries while strictly suppressing generic 404/403/NXDOMAIN false positives.
- **API credential preflight validation (`--preflight`, `--skip-preflight`)**: pre-scan configuration -> API preflight -> tool health -> scope validation workflow that safely validates configured provider credentials using low-impact read-only endpoints, classifies keys (`Valid`, `Invalid`, `Missing`, `Authentication rejected`, `Rate limited`, `Quota exceeded`, `Provider unavailable`, `Unable to verify`, `Disabled`), masks secrets in all output/logs, and disables only failing optional integrations rather than aborting scans.
- **Company-mode endpoint discovery & source aggregation**: extends Wayback Machine (`CDX`), `waybackurls`, `gau`, Common Crawl, AlienVault OTX, URLScan, and crawler aggregation to `--mode endpoints --company` and `--mode both --company`, writing verified company-domain endpoints to `company_endpoints.txt`, source-attributed URLs with `first_seen` metadata to `endpoints_detailed.tsv`, and full discovery statistics to console and `report.json`.
- **Colorful aligned `--help` output**: post-alignment ANSI color styling (`Cyan` headers, `Green` options, `Yellow` metavars, `White` descriptions) that preserves exact column padding and automatically disables colors under `--no-color`, `NO_COLOR`, or redirected output.
- **CLI command alias `endpoint-galaxy`**: registered alongside `endpointgalaxy` in `setup.py` and handled by the Windows safe self-updater.

### Fixed
- **Common Crawl index discovery**: fixed `get_commoncrawl_indices()` using raw index `id` values lacking `-index` instead of `collinfo.json`'s `cdx-api` URL, and added multi-page pagination plus `--cc-index` selection.
- **Wayback Machine CDX pagination & testing resilience**: fixed `fetch_wayback_cdx_detailed()` misidentifying 1-column URL rows near end-of-page as pagination `resumeKey` values, added `resumeKey` pagination and `first_seen` timestamp tracking, and applied `certifi` SSL roots in `--check-tools` so Windows hosts validate Internet Archive certificates properly.
- **`gau`, `waybackurls`, and `hakrawler` integrations**: added CLI flag compatibility probing (`--subs`, `-h`), normalized/validated output extraction (including `hakrawler` tagged `[script] /relative` paths), duplicate removal, timeouts, and explicit non-zero/stderr failure reporting instead of silent empty successes.
- **403 / error-responding domain endpoint discovery**: `gather_domains_detailed()` and `collect_for_subdomain()` now classify live HTTP/network failures (`401`/`403`/`404`/`429`/`5xx`, timeout, TLS error) without blocking passive archive/API collection, and `probe_sensitive_urls()` inspects headers via streaming `GET` without downloading/exposing response bodies.
- **Sensitive URL false positives**: replaced raw substring checks (`db`, `pass`, `api`, `user`) in `looks_sensitive()` with structural token-boundary, filename, extension, query-parameter, and UI/static suppression analysis in `endpointgalaxy/sensitive.py` (`analyze_sensitive_url()`), surfacing scored, explainable findings without misclassifying `/random/abcdbxyz` or `/static/user-dashboard`.
- **Runtime `--no-color` propagation**: `configure_colors()` now updates the shared `COLORS` singleton in place so all modules respect runtime `--no-color` / TTY toggles.

## [4.1.1] - 2026-12-10

### Changed
- Standardized all direct execution, CLI command entry points, updater paths, CI workflows, and documentation around `endpoint_galaxy.py` and `endpointgalaxy`, removing the temporary alternate entry-point alias.

## [4.1.0] - 2026-12-10

### Added
- **Cross-platform Python packaging**: added `setup.py`, `pyproject.toml`, `MANIFEST.in`, and modular `endpointgalaxy` package (Windows 10/11, Kali Linux, Ubuntu, Debian).
- **Multi-stage domain validation & normalization**: syntax validation, trailing-dot normalization, IDNA punycode support, IP/URL/path/email/malformed-wildcard rejection, PSL structural verification via `tldextract`, and strict label-boundary scope enforcement.
- **Multi-resolver DNS verification & wildcard detection**: `MultiResolver` with fallback across resolvers on `SERVFAIL`/timeout, `WildcardDetector` using multiple random probes across `A`/`AAAA`/`CNAME` records and sub-zones.
- **Transparent result classification & metadata**: separated `validated_subdomains.txt`, `unresolved_subdomains.txt`, `wildcard_subdomains.txt`, `rejected_candidates.txt`, `subdomains_detailed.tsv`, and optional `--json` (`report.json`) with discovery sources, validation status, DNS status, wildcard status, `first_seen`, HTTP status, and confidence level.
- **Safe auto-updater (`--update`, `--check-update`, `--version`)**: supports Git checkouts (fast-forward only, never discards uncommitted local changes), pip installations (upgrades via active interpreter's `pip` from latest GitHub release and verifies version), and safe recovery instructions for non-git source archives.
- **Environment health check (`--doctor`)**: verifies Python version, required/optional Python dependencies, Go toolchain, optional external reconnaissance tools, API-key configuration status (without exposing values), wordlists, writable output directory, DNS, and API reachability.
- **Scan resumption (`--resume`) and structured logging**: atomic phase checkpoints (`scan_state.json`), `-o/--output`, `--no-color`, `-q/--quiet`, `-v/--verbose`, `--debug` (with secret redaction), and `--log-file`.
- **Redesigned aligned `--help` output**: organized into 12 logical option groups, terminal-width aware, and free of ANSI escape codes when output is redirected.
- **Automated test suite & GitHub Actions CI**: `pytest` suite covering validation, DNS/wildcards, discovery sources, endpoints, CLI, updater, doctor, resumption, and packaging across Windows and Linux.

### Fixed
- Fixed false-positive invalid/out-of-scope domains from `crt.sh`, `certspotter`, `bufferover`, `alienvault`, `censys`, `rapiddns`, `viewdns`, `massdns`, and `theHarvester` (including substring scope bypasses like `domain in host`).
- Fixed `fetch_robots_and_sitemaps` querying out-of-scope third-party hosts discovered in OTX/URLScan results; added recursive `<sitemapindex>` support and `#` comment stripping.
- Fixed `fetch_otx_full` and `fetch_urlscan` filling item limits with self/external URLs before scope filtering.
- Fixed `verify_with_dnsx` returning all unverified subdomains when 0 hosts resolved.
- Fixed `extract_host` misparsing `user:pass@host:port` credentials and non-standard ports.
- Fixed Windows subprocess decoding errors (`UTF-8` with `errors="replace"`), piped non-UTF-8 `--help` output, temp file locking, and non-TTY Unicode banner / ANSI escape leaks.
- Fixed `httpx` HTTP `HEAD` 405/501 failures by falling back to `GET` and sharing clients cleanly.
- Fixed CLI startup crashes when third-party dependencies are missing during `--help`, `--version`, `--doctor`, or `--update`.
- Updated CommonCrawl index lookup to query `collinfo.json` dynamically with current fallback indices.

### Changed
- Default `subdomains.txt` contains verified/resolved subdomains while unresolved, wildcard, and rejected entries are separated transparently (`--include-unresolved` restores legacy inclusion).
- Removed broken `endpoint_galaxy_v3.py` references and placeholder `YOUR_USERNAME` URLs from installer and documentation.

## [4.0] - 2026-03-03

### Added
- 8-phase subdomain discovery engine, company-name discovery, zone transfers, wildcard check, DNS bruteforce, ASN enrichment, permutations, and DNSX verification.

## [3.0] - 2026-03-03

### Added
- Initial stable release of passive subdomain and endpoint discovery pipeline.
