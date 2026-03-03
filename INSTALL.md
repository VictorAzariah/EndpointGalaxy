# Installation Guide

## Quick Install (Recommended)

```bash
git clone https://github.com/YOUR_USERNAME/EndpointGalaxy.git
cd EndpointGalaxy
sudo bash install_endpointgalaxy.sh
pip3 install -r requirements.txt --break-system-packages
```

---

## Manual Installation

### 1. Python requirements

```bash
pip3 install httpx tldextract colorama dnspython requests --break-system-packages
```

### 2. Go tools (subdomain discovery)

```bash
# subfinder
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# assetfinder
go install github.com/tomnomnom/assetfinder@latest

# amass (or: apt install amass on Kali)
go install github.com/owasp-amass/amass/v4/...@master

# findomain (prebuilt Rust binary)
wget https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux \
     -O /usr/local/bin/findomain && chmod +x /usr/local/bin/findomain
```

### 3. DNS tools

```bash
# dnsx
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest

# shuffledns
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest

# puredns
go install github.com/d3mondev/puredns/v2@latest

# massdns (build from source)
git clone https://github.com/blechschmidt/massdns.git
cd massdns && make && cp bin/massdns /usr/local/bin/ && cd ..

# dnsgen (Python)
pip3 install dnsgen --break-system-packages

# altdns (Python)
pip3 install py-altdns --break-system-packages
```

### 4. URL and endpoint tools

```bash
# waybackurls
go install github.com/tomnomnom/waybackurls@latest

# gau (get all urls)
go install github.com/lc/gau/v2/cmd/gau@latest
ln -sf $(which gau) /usr/local/bin/getallurls

# gospider
go install github.com/jaeles-project/gospider@latest

# katana
go install github.com/projectdiscovery/katana/cmd/katana@latest

# hakrawler
go install github.com/hakluke/hakrawler@latest
```

### 5. Wordlists and resolvers

```bash
# SecLists (Kali)
apt install seclists

# Or download the 5k subdomain wordlist directly
mkdir -p /usr/share/endpointgalaxy
wget https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt \
     -O /usr/share/endpointgalaxy/subdomains-5k.txt

# Public DNS resolvers (for massdns/shuffledns/puredns)
wget https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
     -O /usr/share/endpointgalaxy/resolvers.txt
```

### 6. PATH

Add to your `~/.bashrc` or `~/.zshrc`:

```bash
export PATH="$PATH:/usr/local/go/bin:/root/go/bin:/usr/local/bin"
```

Then reload: `source ~/.bashrc`

---

## API Keys

Set these as environment variables for maximum coverage:

```bash
export SHODAN_API_KEY=""
export SECURITYTRAILS_API_KEY=""
export VIRUSTOTAL_API_KEY=""
export FULLHUNT_API_KEY=""
export BINARYEDGE_API_KEY=""
export CHAOS_API_KEY=""
export CENSYS_API_ID=""
export CENSYS_API_SECRET=""
export ZOOMEYE_API_KEY=""
export OTX_API_KEY=""
export URLSCAN_API_KEY=""
export LEAKIX_API_KEY=""
export IPINFO_TOKEN=""    # for ASN enrichment
```

Or pass them as flags — see `python3 endpoint_galaxy.py --help`.

---

## Verify Installation

After running the installer, verify everything is working:

```bash
python3 endpoint_galaxy.py --help
```

Run a test against a domain you own:

```bash
python3 endpoint_galaxy.py yourdomain.com --mode subdomains --no-bruteforce
```
