# Changelog

All notable changes to EndpointGalaxy (`endpointgalaxy`) are documented in this file.

The format follows [Semantic Versioning](https://semver.org/).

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
