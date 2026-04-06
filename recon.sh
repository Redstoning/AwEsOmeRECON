#!/bin/bash

#===============================================================================
#
#          FILE: recon.sh
#
#         USAGE: ./recon.sh <domain> [wordlist]
#
#   DESCRIPTION: Automated reconnaissance script for pentesting & bug bounties
#                Tools: ffuf, subfinder, httpx, nuclei, amass, gau, waybackurls
#
#       OPTIONS: See usage below
#  REQUIREMENTS: Arch Linux with blackarch or custom tools installed
#
#===============================================================================

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

#===============================================================================
# CONFIGURATION
#===============================================================================

# Default wordlist paths (adjust to your setup)
FFUF_WORDLIST="${2:-/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt}"
DIR_WORDLIST="/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt"
RESPONSE_CODES="200,204,301,302,307,401,403,405,500"

# Concurrency settings
THREADS=40
FFUF_RATE=500

# Output directory
OUTPUT_DIR=""

#===============================================================================
# FUNCTIONS
#===============================================================================

usage() {
    echo -e "${BLUE}Bug Bounty Recon Script${NC}"
    echo ""
    echo "Usage: $0 <domain> [subdomain-wordlist]"
    echo ""
    echo "Examples:"
    echo "  $0 example.com"
    echo "  $0 example.com /path/to/custom-wordlist.txt"
    echo ""
    echo "Requirements (install via pacman/aura/yay):"
    echo "  ffuf subfinder httpx nuclei amass gau waybackurls jq"
    echo ""
    exit 1
}

log() {
    echo -e "${GREEN}[+]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[!]${NC} $1"
}

error() {
    echo -e "${RED}[-]${NC} $1"
}

check_tools() {
    local tools=("ffuf" "subfinder" "httpx" "nuclei" "amass" "gau" "waybackurls" "jq")
    local missing=()
    
    for tool in "${tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            missing+=("$tool")
        fi
    done
    
    if [ ${#missing[@]} -ne 0 ]; then
        error "Missing tools: ${missing[*]}"
        echo "Install with: yay -S ${missing[*]} (or use blackarch repo)"
        exit 1
    fi
}

setup_dirs() {
    local domain="$1"
    OUTPUT_DIR="recon-$(date +%Y%m%d)-${domain}"
    
    mkdir -p "$OUTPUT_DIR"/{subdomains,urls,ffuf,nuclei,screenshots,reports}
    log "Output directory: $OUTPUT_DIR"
}

#===============================================================================
# RECON MODULES
#===============================================================================

subdomain_enum() {
    local domain="$1"
    log "Starting subdomain enumeration for: $domain"
    
    # 1. subfinder
    log "Running subfinder..."
    subfinder -d "$domain" -all -recursive -o "$OUTPUT_DIR/subdomains/subfinder.txt" 2>/dev/null
    
    # 2. amass (passive)
    log "Running amass passive..."
    timeout 300 amass enum -passive -d "$domain" -o "$OUTPUT_DIR/subdomains/amass.txt" 2>/dev/null || \
        warn "Amass timed out or failed"
    
    # 3. assetfinder (if available)
    if command -v assetfinder &> /dev/null; then
        log "Running assetfinder..."
        assetfinder --subs-only "$domain" 2>/dev/null | tee "$OUTPUT_DIR/subdomains/assetfinder.txt" >/dev/null
    fi
    
    # Merge and deduplicate
    cat "$OUTPUT_DIR"/subdomains/*.txt 2>/dev/null | \
        grep -E "^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$" | \
        sort -u > "$OUTPUT_DIR/subdomains/all.txt"
    
    local count=$(wc -l < "$OUTPUT_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
    log "Found $count unique subdomains"
}

probe_http() {
    log "Probing subdomains with httpx..."
    
    cat "$OUTPUT_DIR/subdomains/all.txt" | \
        httpx -threads "$THREADS" -status-code -title -tech-detect -follow-redirects -o "$OUTPUT_DIR/subdomains/live.txt"
    
    local count=$(wc -l < "$OUTPUT_DIR/subdomains/live.txt" 2>/dev/null || echo 0)
    log "Found $count live hosts"
    
    # Extract just the URLs for next steps
    cut -d' ' -f1 "$OUTPUT_DIR/subdomains/live.txt" > "$OUTPUT_DIR/subdomains/urls.txt"
}

url_discovery() {
    log "Discovering URLs from Wayback Machine and GAU..."
    
    # waybackurls
    cat "$OUTPUT_DIR/subdomains/urls.txt" | waybackurls > "$OUTPUT_DIR/urls/wayback.txt" 2>/dev/null &
    local pid1=$!
    
    # gau
    cat "$OUTPUT_DIR/subdomains/urls.txt" | gau --providers wayback,commoncrawl,otx > "$OUTPUT_DIR/urls/gau.txt" 2>/dev/null &
    local pid2=$!
    
    # Wait for both
    wait $pid1 $pid2 2>/dev/null || true
    
    # Merge, dedupe, and filter interesting extensions
    cat "$OUTPUT_DIR"/urls/*.txt 2>/dev/null | \
        sort -u | \
        grep -E "\.(js|json|xml|php|asp|aspx|jsp|action|do|txt|bak|old|zip|tar|gz|rar)$" > "$OUTPUT_DIR/urls/interesting.txt"
    
    # All unique URLs
    cat "$OUTPUT_DIR"/urls/*.txt 2>/dev/null | sort -u > "$OUTPUT_DIR/urls/all.txt"
    
    local count=$(wc -l < "$OUTPUT_DIR/urls/all.txt" 2>/dev/null || echo 0)
    log "Found $count unique URLs"
}

ffuf_fuzzing() {
    log "Starting ffuf directory fuzzing on live hosts..."
    
    # Create a file for quick testing (top 20 hosts)
    head -20 "$OUTPUT_DIR/subdomains/urls.txt" > "$OUTPUT_DIR/ffuf/top-targets.txt"
    
    while read -r url; do
        local host=$(echo "$url" | sed 's|https\?://||g' | cut -d'/' -f1)
        
        ffuf -u "${url}/FUZZ" \
            -w "$DIR_WORDLIST" \
            -mc "$RESPONSE_CODES" \
            -t "$THREADS" \
            -rate "$FFUF_RATE" \
            -o "$OUTPUT_DIR/ffuf/${host}.json" \
            -s 2>/dev/null &
        
        # Limit concurrent ffuf processes
        [ $(jobs -r | wc -l) -ge 5 ] && wait -n
        
    done < "$OUTPUT_DIR/ffuf/top-targets.txt"
    
    wait
    
    # Convert JSON results to readable format
    for f in "$OUTPUT_DIR/ffuf"/*.json; do
        [ -f "$f" ] || continue
        jq -r '.results[] | "\(.status) \(.length) \(.url)"' "$f" 2>/dev/null >> "$OUTPUT_DIR/ffuf/summary.txt"
    done
    
    log "Fuzzing complete. Results in $OUTPUT_DIR/ffuf/"
}

nuclei_scan() {
    log "Running nuclei vulnerability scan..."
    
    # Update templates first (optional, comment out if offline)
    # nuclei -ut 2>/dev/null || warn "Nuclei template update failed"
    
    cat "$OUTPUT_DIR/subdomains/urls.txt" | \
        nuclei -t ~/nuclei-templates/ \
               -severity low,medium,high,critical \
               -c "$THREADS" \
               -o "$OUTPUT_DIR/nuclei/results.txt" \
               2>/dev/null || warn "Nuclei scan had issues"
    
    local count=$(wc -l < "$OUTPUT_DIR/nuclei/results.txt" 2>/dev/null || echo 0)
    log "Nuclei found $count potential issues"
}

js_analysis() {
    log "Analyzing JavaScript files..."
    
    # Extract JS URLs
    grep "\.js" "$OUTPUT_DIR/urls/all.txt" 2>/dev/null | \
        sort -u > "$OUTPUT_DIR/urls/js-files.txt"
    
    # Download and analyze JS for endpoints/secrets
    mkdir -p "$OUTPUT_DIR/urls/js-downloaded"
    
    while read -r jsurl; do
        local filename=$(echo "$jsurl" | md5sum | cut -d' ' -f1).js
        curl -sL "$jsurl" -o "$OUTPUT_DIR/urls/js-downloaded/$filename" 2>/dev/null &
        
        [ $(jobs -r | wc -l) -ge 10 ] && wait -n
    done < <(head -50 "$OUTPUT_DIR/urls/js-files.txt" 2>/dev/null || true)
    
    wait
    
    # Extract endpoints from JS
    grep -r -h "https\?://\|/api/\|/v[0-9]/\|\.endpoint\|axios\|fetch(" \
        "$OUTPUT_DIR/urls/js-downloaded/" 2>/dev/null | \
        sort -u > "$OUTPUT_DIR/urls/js-endpoints.txt" || true
    
    log "JS analysis complete"
}

generate_report() {
    log "Generating report..."
    
    cat > "$OUTPUT_DIR/reports/summary.md" << EOF
# Recon Report: ${DOMAIN}

**Date:** $(date)
**Output Directory:** $OUTPUT_DIR

## Summary

| Category | Count |
|----------|-------|
| Subdomains | $(wc -l < "$OUTPUT_DIR/subdomains/all.txt" 2>/dev/null || echo 0) |
| Live Hosts | $(wc -l < "$OUTPUT_DIR/subdomains/live.txt" 2>/dev/null || echo 0) |
| URLs (Wayback+GAU) | $(wc -l < "$OUTPUT_DIR/urls/all.txt" 2>/dev/null || echo 0) |
| Vulnerabilities | $(wc -l < "$OUTPUT_DIR/nuclei/results.txt" 2>/dev/null || echo 0) |

## Quick Links

- [Live Hosts](../subdomains/live.txt)
- [Interesting URLs](../urls/interesting.txt)
- [Nuclei Findings](../nuclei/results.txt)
- [FFuf Results](../ffuf/summary.txt)

## Next Steps

1. Manual review of nuclei findings: \`cat $OUTPUT_DIR/nuclei/results.txt\`
2. Deep dive on interesting URLs: \`cat $OUTPUT_DIR/urls/interesting.txt\`
3. Check ffuf results for hidden directories
4. Analyze JS endpoints for API documentation

EOF

    log "Report saved to $OUTPUT_DIR/reports/summary.md"
}

#===============================================================================
# MAIN
#===============================================================================

main() {
    if [ $# -lt 1 ]; then
        usage
    fi
    
    DOMAIN="$1"
    
    # Validate domain format
    if [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$ ]]; then
        error "Invalid domain format: $DOMAIN"
        exit 1
    fi
    
    # Check dependencies
    check_tools
    
    # Setup
    setup_dirs "$DOMAIN"
    
    echo -e "${BLUE}"
    echo "╔════════════════════════════════════════╗"
    echo "║     Bug Bounty Recon Automation        ║"
    echo "║     Target: $DOMAIN                    "
    echo "╚════════════════════════════════════════╝"
    echo -e "${NC}"
    
    # Run recon modules
    subdomain_enum "$DOMAIN"
    probe_http
    url_discovery &
    URL_PID=$!
    
    # ffuf runs in parallel with url discovery
    ffuf_fuzzing
    
    # Wait for URL discovery to finish
    wait $URL_PID 2>/dev/null || true
    
    # Continue with remaining modules
    js_analysis &
    JS_PID=$!
    
    nuclei_scan
    
    wait $JS_PID 2>/dev/null || true
    
    # Generate final report
    generate_report
    
    echo ""
    log "Recon complete! Results in: ${GREEN}$OUTPUT_DIR/${NC}"
    log "Quick view: ${BLUE}cat $OUTPUT_DIR/nuclei/results.txt${NC}"
}

# Handle interruption
trap 'echo ""; error "Interrupted by user"; exit 130' INT

main "$@"
