<div align="center">

```
███████╗███╗   ██╗██████╗ ██████╗  ██████╗ ██╗███╗   ██╗████████╗ ██████╗  █████╗ ██╗      █████╗ ██╗  ██╗██╗   ██╗
██╔════╝████╗  ██║██╔══██╗██╔══██╗██╔═══██╗██║████╗  ██║╚══██╔══╝██╔════╝ ██╔══██╗██║     ██╔══██╗╚██╗██╔╝╚██╗ ██╔╝
█████╗  ██╔██╗ ██║██║  ██║██████╔╝██║   ██║██║██╔██╗ ██║   ██║   ██║  ███╗███████║██║     ███████║ ╚███╔╝  ╚████╔╝
██╔══╝  ██║╚████║██║  ██║██╔═══╝ ██║   ██║██║██║╚████║   ██║   ██║   ██║██╔══██║██║     ██╔══██║ ██╔██╗   ╚██╔╝
███████╗██║ ╚███║██████╔╝██║      ╚██████╔╝██║██║ ╚███║   ██║   ╚██████╔╝██║  ██║███████╗██║  ██║██╔╝ ██╗   ██║
╚══════╝╚═╝  ╚══╝╚═════╝ ╚═╝       ╚═════╝ ╚═╝╚═╝  ╚══╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝
```

**Maximum subdomain and endpoint discovery for penetration testers and bug bounty hunters**

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-purple?style=flat-square&logo=linux)](https://kali.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Version-4.0-orange?style=flat-square)]()

</div>

---

## What is EndpointGalaxy?

EndpointGalaxy is a multi-phase subdomain and endpoint discovery tool built for penetration testers and bug bounty hunters. It chains together **15+ passive sources**, active DNS techniques, and crawler tools into a single automated pipeline — and uniquely supports **company-name based discovery** to find assets you didn't even know to look for.

---

## Features

### Subdomain Discovery (8-Phase Engine)
| Phase | Technique | Sources |
|---|---|---|
| 1 | CLI tools | amass, subfinder, assetfinder, findomain |
| 2 | Free passive APIs | crt.sh, HackerTarget, CertSpotter, RapidDNS, BufferOver, ThreatMiner, ThreatCrowd, AlienVault, LeakIX |
| 3 | API-key sources | Shodan, SecurityTrails, VirusTotal, FullHunt, BinaryEdge, Censys, Chaos, ZoomEye |
| 4 | Company-name discovery | crt.sh org search, ViewDNS Reverse WHOIS, Shodan org, Censys org, theHarvester |
| 5 | Active techniques | Zone transfer (AXFR), wildcard detection, DNS bruteforce (400-word built-in + custom wordlist) |
| 6 | ASN enrichment | ipinfo → amass ASN enumeration |
| 7 | Permutations | dnsgen / altdns / Python fallback |
| 8 | Verification | DNSX live validation pass |

### Endpoint Collection
- **Wayback Machine** (CDX API + waybackurls)
- **CommonCrawl** (5 historical indices)
- **AlienVault OTX** URL lists
- **URLScan.io** results
- **gospider**, **hakrawler**, **katana**, **gau** crawlers
- **robots.txt** and **sitemap.xml** parsing
- Sensitive file detection and HTTP probing
- In-scope / out-of-scope filtering

---

## Output Files

All results are saved under a folder named after the target domain:

```
example.com/
├── subdomains.txt        # all discovered subdomains
├── domains.txt           # live hosts with HTTP status codes
├── all_endpoints.txt     # all in-scope URLs
├── excluded_endpoints.txt# out-of-scope URLs
├── sensitive_files.txt   # potentially sensitive URLs with status codes
└── alive_endpoints.txt   # live endpoints (only with --alive flag)
```

---

## Installation

### Quick install (Kali Linux)
```bash
git clone https://github.com/YOUR_USERNAME/EndpointGalaxy.git
cd EndpointGalaxy
sudo bash install_endpointgalaxy.sh
pip3 install -r requirements.txt --break-system-packages
```

### Python dependencies only
```bash
pip3 install -r requirements.txt --break-system-packages
```

The installer handles:
- Go 1.22 (auto-upgrades if older)
- All Go-based tools (subfinder, amass, dnsx, katana, etc.)
- Python packages
- SecLists wordlists → `/usr/share/endpointgalaxy/`
- Public DNS resolvers list

See [INSTALL.md](INSTALL.md) for manual installation steps.

---

## Usage

### Basic scan
```bash
python3 endpoint_galaxy.py example.com
```

### Full scan with company name (recommended)
```bash
python3 endpoint_galaxy.py example.com --company "Acme Corp" --mode both
```

### Subdomains only
```bash
python3 endpoint_galaxy.py example.com --mode subdomains
```

### With custom wordlist and DNSX verification
```bash
python3 endpoint_galaxy.py example.com \
    --wordlist /usr/share/endpointgalaxy/subdomains-5k.txt \
    --dnsx-verify
```

### Fast scan (no bruteforce, no permutations)
```bash
python3 endpoint_galaxy.py example.com --no-bruteforce --no-permutations
```

### With API keys
```bash
python3 endpoint_galaxy.py example.com --company "Acme Corp" \
    --shodan-key YOUR_KEY \
    --securitytrails-key YOUR_KEY \
    --virustotal-key YOUR_KEY \
    --chaos-key YOUR_KEY \
    --censys-id YOUR_ID --censys-secret YOUR_SECRET \
    --mode both
```

---

## All Options

```
positional arguments:
  domain                        Target domain (e.g. example.com)

optional arguments:
  --company NAME                Company/org name for reverse WHOIS, CT org search, Shodan org
  --mode {subdomains,endpoints,both}
                                What to run (default: both)
  --alive                       Probe all endpoints for HTTP status codes
  --threads N                   Concurrency for probes (default: 20)
  --timeout SECS                HTTP timeout in seconds (default: 12)
  --wordlist PATH               Custom wordlist for DNS bruteforce (merged with built-in)
  --dnsx-verify                 Run DNSX verification to strip dead subdomains

  --no-bruteforce               Skip DNS bruteforce phase
  --no-permutations             Skip permutation scanning
  --no-zone-transfer            Skip AXFR zone transfer attempts
  --no-amass-passive            Skip amass passive enumeration
  --no-amass-active             Skip amass active enumeration
  --no-assetfinder              Skip assetfinder
  --no-subfinder                Skip subfinder
  --no-external-tools           Skip all local CLI tools

API keys (also readable from environment variables):
  --otx-key KEY                 AlienVault OTX          (env: OTX_API_KEY)
  --urlscan-key KEY             URLScan.io              (env: URLSCAN_API_KEY)
  --shodan-key KEY              Shodan                  (env: SHODAN_API_KEY)
  --securitytrails-key KEY      SecurityTrails          (env: SECURITYTRAILS_API_KEY)
  --virustotal-key KEY          VirusTotal v3           (env: VIRUSTOTAL_API_KEY)
  --fullhunt-key KEY            FullHunt.io             (env: FULLHUNT_API_KEY)
  --binaryedge-key KEY          BinaryEdge              (env: BINARYEDGE_API_KEY)
  --chaos-key KEY               ProjectDiscovery Chaos  (env: CHAOS_API_KEY)
  --censys-id ID                Censys API ID           (env: CENSYS_API_ID)
  --censys-secret SECRET        Censys API secret       (env: CENSYS_API_SECRET)
  --zoomeye-key KEY             ZoomEye                 (env: ZOOMEYE_API_KEY)
  --leakix-key KEY              LeakIX                  (env: LEAKIX_API_KEY)
```

### Using environment variables
```bash
export SHODAN_API_KEY="your_key_here"
export SECURITYTRAILS_API_KEY="your_key_here"
export VIRUSTOTAL_API_KEY="your_key_here"
export CHAOS_API_KEY="your_key_here"
export IPINFO_TOKEN="your_token_here"   # for ASN enrichment
python3 endpoint_galaxy.py example.com --company "Acme Corp"
```

---

## Tool Versions

| File | Description |
|---|---|
| `endpoint_galaxy.py` | **v4.0** — Full feature set including company discovery, bruteforce, permutations |
| `endpoint_galaxy_v3.py` | **v3.0** — Stable version without active DNS features |

---

## Recommended External Tools

These are automatically installed by `install_endpointgalaxy.sh`:

| Tool | Purpose | Install |
|---|---|---|
| subfinder | Passive subdomain discovery | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| assetfinder | Fast subdomain finder | `go install github.com/tomnomnom/assetfinder@latest` |
| findomain | Multi-source subdomain finder | Prebuilt binary download |
| amass | Deep subdomain + ASN enumeration | `apt install amass` |
| dnsx | DNS resolution verifier | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| puredns | Mass DNS bruteforcer | `go install github.com/d3mondev/puredns/v2@latest` |
| shuffledns | DNS resolver with wildcards | `go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest` |
| massdns | Ultra-fast DNS resolver | Build from source |
| waybackurls | Wayback Machine URL fetcher | `go install github.com/tomnomnom/waybackurls@latest` |
| gau | Multi-source URL fetcher | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| gospider | Web spider | `go install github.com/jaeles-project/gospider@latest` |
| hakrawler | Fast Go crawler | `go install github.com/hakluke/hakrawler@latest` |
| katana | Next-gen crawler | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| dnsgen | Subdomain permutation generator | `pip3 install dnsgen` |
| theHarvester | Multi-source OSINT | `apt install theharvester` |

---

## Legal Disclaimer

> **EndpointGalaxy is intended for authorized security testing only.**
> Only use this tool against systems you own or have explicit written permission to test.
> Unauthorized scanning may be illegal in your jurisdiction.
> The authors accept no liability for misuse.

---

## License

MIT License — see [LICENSE](LICENSE)

---

## Contributing

Pull requests are welcome. For major changes, please open an issue first.

1. Fork the repo
2. Create your feature branch (`git checkout -b feature/new-source`)
3. Commit your changes (`git commit -m 'Add new passive source'`)
4. Push to the branch (`git push origin feature/new-source`)
5. Open a Pull Request
