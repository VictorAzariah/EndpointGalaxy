# Installation Guide

EndpointGalaxy (`endpointgalaxy` / `endpoint-galaxy` / `endpoint_galaxy.py`) works out of the box with Python 3.9+ on **Windows 10/11**, **Kali Linux**, **Ubuntu**, **Debian**, and other standard Linux distributions.

---

## 1. Core Python Installation (Cross-Platform)

### Windows (PowerShell / CMD)

#### Option A: Install as CLI command (`endpointgalaxy`)
```powershell
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
endpointgalaxy --help
```

*(If using the Windows Python Launcher `py`, substitute `py` for `python`.)*

#### Option B: Direct execution from repository
```powershell
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python endpoint_galaxy.py --help
```

### Linux (Kali / Ubuntu / Debian)

#### Option A: Install as CLI command (`endpointgalaxy`)
```bash
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install .
endpointgalaxy --help
```

#### Option B: Direct execution from repository
```bash
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 endpoint_galaxy.py --help
```

> **Note on PEP 668 (Debian/Kali/Ubuntu)**: Using a virtual environment (`python3 -m venv .venv`) is recommended for initial installation so `pip` works cleanly without administrator privileges or `--break-system-packages`. When running `endpointgalaxy --update` later outside a virtual environment on PEP 668 Linux systems, EndpointGalaxy automatically supplies `--break-system-packages`.
> Legacy `python setup.py install` is also supported where `setuptools` is installed, though `python -m pip install .` is recommended.

---

## 2. Optional External Tools

EndpointGalaxy works with zero external tools installed (using built-in Python DNS, passive APIs, and archive engines). Installing optional external binaries unlocks additional coverage.

### Managed Tools Directory & `--update-tools`

EndpointGalaxy checks an isolated managed tools directory before falling back to `PATH`:

- **Windows**: `%LOCALAPPDATA%\endpointgalaxy\tools`
- **Linux**: `~/.endpointgalaxy/tools`
- **Custom override**: set `ENDPOINTGALAXY_TOOLS_DIR`

When Go (or Python tooling) is installed, you can verify or safely install/update supported tools inside the managed directory without modifying system binaries or requiring administrator privileges:

```bash
endpoint-galaxy --check-tools
endpoint-galaxy --update-tools
```

### Manual Optional Tool Installation (Windows & Linux)

If [Go 1.21+](https://go.dev/dl/) is installed, most ProjectDiscovery and TomNomNom tools build natively on both Windows and Linux:

```bash
# Subdomain discovery
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest

# DNS verification & bruteforce
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
go install github.com/d3mondev/puredns/v2@latest

# URL & endpoint crawlers
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/jaeles-project/gospider@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/hakluke/hakrawler@latest
```

Ensure your Go `bin` directory (`%USERPROFILE%\go\bin` on Windows or `~/go/bin` on Linux) is in `PATH`.

#### Additional Linux-only / Python optional tools
```bash
# Amass (Kali/Ubuntu)
sudo apt install amass

# Findomain (Linux prebuilt)
wget https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux \
     -O /usr/local/bin/findomain && chmod +x /usr/local/bin/findomain

# Findomain (Windows prebuilt)
# Download findomain-windows.exe from https://github.com/Findomain/Findomain/releases/latest
# Rename to findomain.exe and place in a directory on your PATH.

# Python permutation helpers (inside your virtualenv)
pip install dnsgen py-altdns
```

---

## 3. Wordlists and Resolvers

EndpointGalaxy includes a built-in 488-word subdomain list and default public DNS resolvers. You can also store custom lists in:

- **Windows**: `%LOCALAPPDATA%\endpointgalaxy\wordlists\` or `%USERPROFILE%\.endpointgalaxy\wordlists\`
- **Linux**: `/usr/share/endpointgalaxy/` or `~/.endpointgalaxy/wordlists/`

Pass custom files explicitly via:
```bash
endpointgalaxy example.com --wordlist path/to/subdomains.txt --resolvers path/to/resolvers.txt
```

---

## 4. Verify Installation

Run the built-in health diagnostics and API credential preflight:

```bash
endpointgalaxy --version
endpoint-galaxy --check-tools
endpoint-galaxy --preflight
endpointgalaxy --doctor
```
