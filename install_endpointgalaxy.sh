#!/usr/bin/env bash
# EndpointGalaxy - Tool Installer for Kali Linux
# Usage: sudo bash install_endpointgalaxy.sh

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; MAGENTA='\033[0;35m'; BOLD='\033[1m'; RESET='\033[0m'
INSTALLED=(); FAILED=(); SKIPPED=()

info()    { echo -e "${CYAN}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
err()     { echo -e "${RED}[x]${RESET} $*"; }
section() { echo -e "\n${BOLD}${MAGENTA}======== $* ========${RESET}"; }
cmd_exists() { command -v "$1" &>/dev/null; }

check_root() {
    [[ $EUID -eq 0 ]] || { err "Run as root: sudo bash install_endpointgalaxy.sh"; exit 1; }
}

install_go_tool() {
    local binary="$1" module="$2"
    if cmd_exists "$binary"; then
        success "$binary already installed — skipping"; SKIPPED+=("$binary"); return 0
    fi
    info "go install $binary ..."
    if GOPATH=/root/go GOBIN=/usr/local/bin go install "$module" 2>/dev/null; then
        if ! cmd_exists "$binary" && [[ -f "/root/go/bin/$binary" ]]; then
            cp "/root/go/bin/$binary" /usr/local/bin/ && chmod +x "/usr/local/bin/$binary"
        fi
        cmd_exists "$binary" \
            && { success "$binary installed"; INSTALLED+=("$binary"); } \
            || { err "$binary not found after go install"; FAILED+=("$binary"); }
    else
        err "go install failed: $binary"; FAILED+=("$binary")
    fi
}

install_pip() {
    local pkg="$1"
    info "pip install $pkg ..."
    pip3 install --break-system-packages -q "$pkg" 2>/dev/null \
    || pip3 install -q "$pkg" 2>/dev/null \
    && { success "pip: $pkg"; INSTALLED+=("pip:$pkg"); } \
    || { err "pip failed: $pkg"; FAILED+=("pip:$pkg"); }
}

print_summary() {
    section "Summary"
    echo -e "${GREEN}Installed (${#INSTALLED[@]}):${RESET}"
    for t in "${INSTALLED[@]:-}"; do [[ -n "$t" ]] && echo "  + $t"; done
    echo -e "${YELLOW}Skipped / already present (${#SKIPPED[@]}):${RESET}"
    for t in "${SKIPPED[@]:-}"; do [[ -n "$t" ]] && echo "  ~ $t"; done
    if [[ ${#FAILED[@]} -gt 0 ]]; then
        echo -e "${RED}Failed (${#FAILED[@]}):${RESET}"
        for t in "${FAILED[@]}"; do echo "  x $t"; done
        echo -e "${YELLOW}[!] Install failed tools manually — see INSTALL.md${RESET}"
    else
        echo -e "${GREEN}[+] All tools installed!${RESET}"
    fi
}

check_root

echo -e "${MAGENTA}"
echo "  EndpointGalaxy — Kali Linux Installer"
echo "  Covers all tools for v3.0 + v4.0"
echo -e "${RESET}"

section "Phase 1: System Packages"
info "apt-get update ..."
apt-get update -qq 2>/dev/null || warn "apt update failed"
for pkg in curl wget git python3 python3-pip golang-go dnsutils build-essential libssl-dev unzip jq; do
    if dpkg -s "$pkg" &>/dev/null 2>&1; then
        success "$pkg present"; SKIPPED+=("$pkg")
    else
        apt-get install -y -qq "$pkg" 2>/dev/null \
            && { success "$pkg installed"; INSTALLED+=("$pkg"); } \
            || warn "$pkg not in apt"
    fi
done

section "Phase 2: Go Environment"
export GOPATH=/root/go GOBIN=/usr/local/bin
export PATH="$PATH:/usr/local/go/bin:$GOPATH/bin:/usr/local/bin"
GO_MAJOR=$(go version 2>/dev/null | grep -oP 'go1\.\K[0-9]+' || echo "0")
info "Go major: $GO_MAJOR"
if [[ "$GO_MAJOR" -lt 19 ]]; then
    warn "Upgrading Go to 1.22.4 ..."
    TMP=$(mktemp -d)
    wget -q "https://go.dev/dl/go1.22.4.linux-amd64.tar.gz" -O "$TMP/go.tar.gz"
    rm -rf /usr/local/go && tar -C /usr/local -xzf "$TMP/go.tar.gz"
    export PATH="$PATH:/usr/local/go/bin"; rm -rf "$TMP"
    success "Go upgraded: $(go version | awk '{print $3}')"
else
    success "Go OK: $(go version | awk '{print $3}')"
fi
mkdir -p "$GOPATH/bin"

section "Phase 3: Python Packages"
for pkg in httpx tldextract colorama dnspython requests; do install_pip "$pkg"; done

section "Phase 4: Subdomain Discovery Tools"
install_go_tool "subfinder"   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_go_tool "assetfinder" "github.com/tomnomnom/assetfinder@latest"

if cmd_exists "findomain"; then
    success "findomain present"; SKIPPED+=("findomain")
else
    wget -q "https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux" \
         -O /usr/local/bin/findomain 2>/dev/null \
    && { chmod +x /usr/local/bin/findomain; success "findomain installed"; INSTALLED+=("findomain"); } \
    || { err "findomain download failed"; FAILED+=("findomain"); }
fi

if cmd_exists "amass"; then
    success "amass present"; SKIPPED+=("amass")
else
    apt-get install -y -qq amass 2>/dev/null \
        && { success "amass via apt"; INSTALLED+=("amass"); } \
        || install_go_tool "amass" "github.com/owasp-amass/amass/v4/...@master"
fi

if cmd_exists "theHarvester" || cmd_exists "theharvester"; then
    success "theHarvester present"; SKIPPED+=("theHarvester")
else
    if apt-get install -y -qq theharvester 2>/dev/null; then
        success "theHarvester via apt"; INSTALLED+=("theHarvester")
    else
        git clone -q https://github.com/laramies/theHarvester.git /opt/theHarvester 2>/dev/null || true
        if [[ -d /opt/theHarvester ]]; then
            pip3 install --break-system-packages -q -r /opt/theHarvester/requirements/base.txt 2>/dev/null || true
            ln -sf /opt/theHarvester/theHarvester.py /usr/local/bin/theHarvester
            chmod +x /opt/theHarvester/theHarvester.py
            success "theHarvester from GitHub"; INSTALLED+=("theHarvester")
        else
            err "theHarvester failed"; FAILED+=("theHarvester")
        fi
    fi
fi

section "Phase 5: DNS Tools"
install_go_tool "dnsx"       "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
install_go_tool "shuffledns" "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
install_go_tool "puredns"    "github.com/d3mondev/puredns/v2@latest"

if cmd_exists "massdns"; then
    success "massdns present"; SKIPPED+=("massdns")
else
    TMP=$(mktemp -d)
    if git clone -q https://github.com/blechschmidt/massdns.git "$TMP/massdns" 2>/dev/null; then
        cd "$TMP/massdns"
        if make -s 2>/dev/null; then
            cp bin/massdns /usr/local/bin/ && chmod +x /usr/local/bin/massdns
            success "massdns built"; INSTALLED+=("massdns")
        else
            err "massdns build failed"; FAILED+=("massdns")
        fi
        cd - >/dev/null
    else
        err "massdns clone failed"; FAILED+=("massdns")
    fi
    rm -rf "$TMP"
fi

cmd_exists "dnsgen" && { success "dnsgen present"; SKIPPED+=("dnsgen"); } || install_pip "dnsgen"
cmd_exists "altdns" && { success "altdns present"; SKIPPED+=("altdns"); } || install_pip "py-altdns"

section "Phase 6: URL and Endpoint Tools"
install_go_tool "waybackurls" "github.com/tomnomnom/waybackurls@latest"
install_go_tool "gau"         "github.com/lc/gau/v2/cmd/gau@latest"
install_go_tool "gospider"    "github.com/jaeles-project/gospider@latest"
install_go_tool "katana"      "github.com/projectdiscovery/katana/cmd/katana@latest"

! cmd_exists "getallurls" && cmd_exists "gau" \
    && { ln -sf "$(command -v gau)" /usr/local/bin/getallurls; success "getallurls -> gau"; } || true

if cmd_exists "hakrawler"; then
    success "hakrawler present"; SKIPPED+=("hakrawler")
else
    if GOPATH=/root/go GOBIN=/usr/local/bin go install github.com/hakluke/hakrawler@latest 2>/dev/null; then
        [[ -f /root/go/bin/hakrawler ]] && ! cmd_exists "hakrawler" \
            && cp /root/go/bin/hakrawler /usr/local/bin/ && chmod +x /usr/local/bin/hakrawler || true
        cmd_exists "hakrawler" \
            && { success "hakrawler installed"; INSTALLED+=("hakrawler"); } \
            || { err "hakrawler not found"; FAILED+=("hakrawler"); }
    else
        err "hakrawler go install failed"; FAILED+=("hakrawler")
    fi
fi

section "Phase 7: Wordlists and DNS Resolvers"
WORDLIST_DIR="/usr/share/endpointgalaxy"
mkdir -p "$WORDLIST_DIR"
SECLISTS_DNS="/usr/share/seclists/Discovery/DNS"

if [[ -f "$SECLISTS_DNS/subdomains-top1million-5000.txt" ]]; then
    success "SecLists present"; SKIPPED+=("seclists")
    ln -sf "$SECLISTS_DNS/subdomains-top1million-5000.txt"  "$WORDLIST_DIR/subdomains-5k.txt"  2>/dev/null || true
    ln -sf "$SECLISTS_DNS/subdomains-top1million-20000.txt" "$WORDLIST_DIR/subdomains-20k.txt" 2>/dev/null || true
    ln -sf "$SECLISTS_DNS/dns-Jhaddix.txt"                  "$WORDLIST_DIR/subdomains-jhaddix.txt" 2>/dev/null || true
else
    if apt-get install -y -qq seclists 2>/dev/null; then
        success "SecLists via apt"; INSTALLED+=("seclists")
        ln -sf "$SECLISTS_DNS/subdomains-top1million-5000.txt"  "$WORDLIST_DIR/subdomains-5k.txt"  2>/dev/null || true
        ln -sf "$SECLISTS_DNS/subdomains-top1million-20000.txt" "$WORDLIST_DIR/subdomains-20k.txt" 2>/dev/null || true
        ln -sf "$SECLISTS_DNS/dns-Jhaddix.txt"                  "$WORDLIST_DIR/subdomains-jhaddix.txt" 2>/dev/null || true
    else
        warn "Downloading 5k wordlist directly ..."
        wget -q "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt" \
             -O "$WORDLIST_DIR/subdomains-5k.txt" 2>/dev/null \
        && { success "subdomains-5k.txt saved"; INSTALLED+=("subdomains-5k.txt"); } \
        || warn "Download failed — built-in 400-word list will be used"
    fi
fi

RESOLVERS_FILE="$WORDLIST_DIR/resolvers.txt"
if [[ -f "$RESOLVERS_FILE" ]]; then
    success "resolvers.txt present ($(wc -l < "$RESOLVERS_FILE") entries)"; SKIPPED+=("resolvers.txt")
else
    wget -q "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt" \
         -O "$RESOLVERS_FILE" 2>/dev/null \
    && { success "resolvers.txt downloaded ($(wc -l < "$RESOLVERS_FILE") entries)"; INSTALLED+=("resolvers.txt"); } \
    || {
        warn "Download failed — writing minimal resolver list ..."
        printf '8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n149.112.112.112\n208.67.222.222\n208.67.220.220\n64.6.64.6\n64.6.65.6\n' > "$RESOLVERS_FILE"
        success "Minimal resolvers.txt written (10 entries)"; INSTALLED+=("resolvers-minimal")
    }
fi

section "Phase 8: Verification"
echo -e "\n${BOLD}Required tools:${RESET}"
for tool in python3 pip3 go dig git subfinder assetfinder findomain amass \
            dnsx shuffledns puredns massdns waybackurls gau gospider hakrawler katana dnsgen; do
    cmd_exists "$tool" \
        && echo -e "  ${GREEN}[ok]${RESET}      $tool  ->  $(command -v "$tool")" \
        || echo -e "  ${RED}[MISSING]${RESET} $tool"
done

echo -e "\n${BOLD}Optional tools:${RESET}"
for tool in theHarvester altdns getallurls; do
    cmd_exists "$tool" \
        && echo -e "  ${GREEN}[ok]${RESET} $tool" \
        || echo -e "  ${YELLOW}[--]${RESET} $tool  (not installed — related features skipped)"
done

echo -e "\n${BOLD}Python packages:${RESET}"
for pkg in httpx tldextract colorama dnspython; do
    python3 -c "import $pkg" 2>/dev/null \
        && echo -e "  ${GREEN}[ok]${RESET} $pkg  ($(python3 -c "import $pkg; print(getattr($pkg,'__version__','ok'))" 2>/dev/null))" \
        || echo -e "  ${RED}[MISSING]${RESET} $pkg"
done

echo -e "\n${BOLD}Wordlists:${RESET}"
for f in "$WORDLIST_DIR/subdomains-5k.txt" "$WORDLIST_DIR/subdomains-20k.txt" "$WORDLIST_DIR/resolvers.txt"; do
    [[ -f "$f" ]] \
        && echo -e "  ${GREEN}[ok]${RESET} $f  ($(wc -l < "$f") lines)" \
        || echo -e "  ${YELLOW}[--]${RESET} $f"
done

section "Phase 9: Shell PATH"
PATH_LINE='export PATH="$PATH:/usr/local/go/bin:/root/go/bin:/usr/local/bin"'
for RC in /root/.bashrc /root/.zshrc; do
    [[ -f "$RC" ]] || continue
    grep -q "go/bin" "$RC" 2>/dev/null \
        && success "PATH already set in $RC" \
        || { echo "$PATH_LINE" >> "$RC"; success "PATH added to $RC"; }
done

print_summary

echo ""
echo -e "${BOLD}${CYAN}Quick usage:${RESET}"
echo ""
echo -e "  ${GREEN}# v3.0 full scan${RESET}"
echo "  python3 endpoint_galaxy_v3.py example.com --mode both"
echo ""
echo -e "  ${GREEN}# v4.0 with company name${RESET}"
echo "  python3 endpoint_galaxy.py example.com --company \"Acme Corp\" --mode both"
echo ""
echo -e "  ${GREEN}# v4.0 with wordlist + DNSX verify${RESET}"
echo "  python3 endpoint_galaxy.py example.com --wordlist /usr/share/endpointgalaxy/subdomains-5k.txt --dnsx-verify"
echo ""
echo -e "${YELLOW}[!] Reload shell: source ~/.bashrc${RESET}"
echo -e "${GREEN}[+] EndpointGalaxy install complete! Happy hunting.${RESET}"
