# Predat0r v1
### Web Crawler + Active Recon Framework

---

## What is Predat0r?

Predat0r is a professional web reconnaissance and active discovery framework
built for penetration testers and security researchers.

It crawls web applications systematically to map attack surface,
find hidden pages, detect technologies, and identify potential vulnerabilities.

---

## Legal Disclaimer

> **Predat0r is for authorized security testing only.**
>
> You are solely responsible for how you use this tool.
> The author accepts no liability for unauthorized or illegal use.
> Always obtain written permission before testing any system.
> Unauthorized use may violate computer crime laws in your country.

---

## Features

| Feature | Description |
|---|---|
| Passive recon mode | Quiet crawl — no attack traffic |
| Full active mode | Recon + probing + mutation engine |
| WAF detection | Detects Cloudflare, Akamai, Wordfence, F5, etc |
| CMS-specific checks | WordPress, Joomla, Drupal, Laravel, Django |
| CVSS severity scores | Every finding rated with CVSS score |
| HTML report | Professional pentest report generated automatically |
| Screenshot capture | Screenshots of interesting pages |
| Output encryption | AES-256 encryption for client data protection |
| Engagement logging | Timestamped log for legal protection |
| Slack/Discord alerts | Real-time notifications on critical findings |
| Interactive wizard | No flags needed — just run it |

---

## Installation

```bash
# Clone
git clone https://github.com/morgan/predat0r.git
cd predat0r

# Install required dependencies
pip install requests beautifulsoup4 lxml

# Optional — for screenshots
pip install playwright
playwright install chromium

# Optional — for output encryption
pip install cryptography

# Make executable
chmod +x predat0r.py
```

---

## Usage

### Interactive Mode — Recommended
```bash
./predat0r.py
```
The wizard will ask you everything it needs.

### CLI Mode — For Scripting
```bash
# Passive recon only
./predat0r.py https://target.com --authorized --recon-only

# Full active scan
./predat0r.py https://target.com \
  --authorized \
  --mutate \
  --probe-sensitive \
  --engagement-id ENG-001 \
  --client "Client Name"

# With screenshots + notifications
./predat0r.py https://target.com \
  --authorized \
  --recon-only \
  --screenshots \
  --webhook https://hooks.slack.com/YOUR_WEBHOOK
```

---

## Output Files

Every scan creates an output directory containing:

| File | Contents |
|---|---|
| `report.html` | Professional HTML pentest report |
| `results.json` | Full findings in JSON format |
| `urls.txt` | All discovered URLs |
| `nuclei_targets.txt` | Feed directly into Nuclei |
| `ffuf_wordlist.txt` | Feed directly into ffuf |
| `js_endpoints.txt` | Hidden API endpoints from JS |
| `curl_commands.sh` | Auto-generated curl test commands |
| `engagement_log.txt` | Timestamped engagement log |

---

## Scan Modes

### Recon Only (Safe — Recommended First)
- Crawls all pages
- Extracts links, forms, comments, JS endpoints
- Detects technologies and WAF
- Runs CMS-specific checks
- Does NOT send attack payloads
- Does NOT trigger WAF

### Full Active (After WAF Evasion Confirmed)
- Everything in recon mode PLUS:
- Parameter mutation engine (SQLi, LFI, RCE, XSS, IDOR)
- Sensitive path probing
- API endpoint discovery
- Differential response analysis

---

## Ethical Use

Predat0r includes multiple safeguards:

1. Legal disclaimer shown on every run
2. User must type `I AGREE` to continue
3. Written permission confirmation required
4. Engagement details logged with timestamps
5. Output encryption available for client data protection

---

## Dependencies

```
requests          — HTTP client
beautifulsoup4    — HTML parsing
lxml              — XML parser
cryptography      — Output encryption (optional)
playwright        — Screenshots (optional)
```

---

## Author

Coded by Morgan  
For authorized security testing only

---

## License

See LICENSE file.
