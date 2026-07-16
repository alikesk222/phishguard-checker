# phishguard-checker

> URL and email phishing detection toolkit — no ML required, just smart heuristics + VirusTotal.

[![CI](https://github.com/alikesk222/phishguard-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/alikesk222/phishguard-checker/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/phishguard-checker.svg)](https://pypi.org/project/phishguard-checker/)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

Analyze suspicious URLs and emails for phishing indicators using entropy analysis, domain intelligence, WHOIS lookups, and optional VirusTotal integration. Works offline for most checks.

---

## Features

- **URL Analysis** — 14 heuristic checks including entropy, brand impersonation, homoglyph attacks, redirect chains, suspicious TLDs
- **Email Analysis** — Extract URLs from `.eml` files, detect urgency/fear language, Reply-To spoofing
- **VirusTotal Integration** — Check URL reputation across 90+ antivirus engines (free API key)
- **WHOIS / Domain Age** — Flag newly registered domains (< 30 days old = high risk)
- **Batch Mode** — Analyze hundreds of URLs from a file
- **Rich Terminal Output** — Color-coded risk scores, indicator tables, verdict panels
- **JSON Export** — Machine-readable output for integration with other tools

---

## Install

```bash
git clone https://github.com/alikesk222/phishguard-checker.git
cd phishguard-checker
pip install -e .
```

---

## Usage

### Analyze a URL

```bash
# Basic (offline heuristics + WHOIS)
phishguard url https://paypa1-secure-login.xyz/account/verify

# With VirusTotal
phishguard url https://bit.ly/suspicious -k YOUR_VT_KEY

# JSON output
phishguard url https://example.com --json

# Skip WHOIS (faster)
phishguard url https://example.com --no-whois

# Set API key via environment variable
export VT_API_KEY=your_key_here
phishguard url https://example.com
```

### Batch URL Analysis

```bash
# Analyze all URLs in a file (one per line)
phishguard batch urls.txt

# With VT + save JSON output
phishguard batch urls.txt -k YOUR_VT_KEY -o results.json
```

### Analyze an Email

```bash
# Analyze .eml file
phishguard email suspicious.eml

# Plain text email
phishguard email email.txt -k YOUR_VT_KEY

# JSON output
phishguard email suspicious.eml --json
```

---

## Example Output

```
+--------------------------------------------------+
| PhishGuard Analysis                              |
| URL: http://paypa1-secure.login.xyz/verify/now   |
| Verdict: PHISHING / MALICIOUS                    |
| Risk Score: 85/100                               |
+--------------------------------------------------+

URL Indicators
+-------------------------------+----------+------------------------------------------+
| Indicator                     | Severity | Details                                  |
+-------------------------------+----------+------------------------------------------+
| No HTTPS                      | MEDIUM   | Connection is not encrypted              |
| Brand Impersonation           | HIGH     | 'paypal' found in domain                 |
| Suspicious TLD                | MEDIUM   | .xyz is frequently abused for phishing   |
| Suspicious Path Keywords      | MEDIUM   | Found: verify                            |
| High URL Entropy              | MEDIUM   | Entropy=3.91 - domain looks generated    |
| Excessive Subdomains          | MEDIUM   | 2 subdomains detected                    |
+-------------------------------+----------+------------------------------------------+

WHOIS / Domain Age
| Domain Age: 3 days  (HIGH RISK - newly registered)
| Registrar: NameCheap, Inc.
```

---

## Risk Score

| Score | Verdict |
|-------|---------|
| 70-100 | PHISHING / MALICIOUS |
| 40-69 | SUSPICIOUS |
| 15-39 | LOW RISK |
| 0-14 | LIKELY SAFE |

---

## Checks Performed

### URL Heuristics (offline, instant)
- Protocol (HTTP vs HTTPS)
- IP address instead of domain name
- Suspicious TLDs (`.xyz`, `.top`, `.click`, `.tk`, etc.)
- URL shortener detection (bit.ly, tinyurl, etc.)
- Brand impersonation (PayPal, Apple, Google, etc.)
- Suspicious path keywords (login, verify, secure, etc.)
- URL entropy (randomly-generated domain detection)
- Excessive subdomains
- URL length
- URL encoding tricks
- @ symbol abuse
- Homoglyph attacks (`paypa1` instead of `paypal`)
- Multiple hyphens in domain
- Redirect chain analysis

### Domain Intelligence
- WHOIS domain age (newly registered domains are high risk)
- Registrar information

### VirusTotal (requires free API key)
- 90+ antivirus engine verdicts
- Historical URL reputation

---

## VirusTotal API Key

Get a free API key at [virustotal.com](https://www.virustotal.com). Free tier allows 4 requests/minute.

```bash
export VT_API_KEY=your_key_here
```

---

## Requirements

- Python 3.11+
- See [requirements.txt](requirements.txt)

---

## Legal Notice

For educational and authorized use only. Only analyze URLs/emails you have permission to test.

---

## License

[MIT](LICENSE)
