"""Frontend security scanning for ShellHunt-Pro (v5.6 + v5.7).

Two layers, both read-only and never executing scanned code:

* Remote URL scan (v5.6): fetches a page over HTTP(S) with a size cap,
  timeout and no JavaScript execution, records the redirect chain and
  checks status, security headers, TLS, cookies, mixed content, hidden
  spam/SEO injection, defacement indicators and the external
  script/iframe inventory.
* JavaScript deep scan (v5.7): static analysis of local ``.js`` files and
  of inline/external scripts found by the remote scan — obfuscation,
  crypto miners, card skimmers (Magecart-style), suspicious redirects and
  data exfiltration.  High severity requires combination signals so
  benign minified libraries stay low-noise.

Blocklist lookups (Google Safe Browsing / PhishTank) need API keys, so
they are intentionally NOT included and never faked; the report states
this limitation explicitly.
"""

from __future__ import annotations

import json
import math
import re
import socket
import ssl
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler

from . import __version__

USER_AGENT = f"ShellHunt-Pro/{__version__} (+https://github.com/zohaibanwar77/ShellHunt-Pro)"
MAX_BYTES = 2_000_000
MAX_REDIRECTS = 10
TIMEOUT = 15

SEVERITIES = ("Info", "Low", "Medium", "High", "Critical")


@dataclass
class FrontendFinding:
    category: str
    severity: str
    title: str
    evidence: str = ""
    line: int | None = None
    source: str = ""
    why: str = ""
    fix: str = ""
    # Scan-report rule: damage, possible attacks, defense, benefit.
    impact: str = ""
    attacks: list = field(default_factory=list)
    defense: str = ""
    benefit: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int
    headers: dict
    body: str
    redirect_chain: list = field(default_factory=list)
    truncated: bool = False


# --- report guidance: damage, attacks, defense, benefit for every finding ---
# Zohaib's scan-report rule (2026-12-30): a finding must not only name the
# vulnerability, it must explain the harm, the attacks it enables, how to
# defend, and the benefit of defending.
_GUIDANCE = [
    # (category, title keywords, impact, attacks, defense, benefit)
    ("weak_header", ("unsafe-inline",),
     "Your Content-Security-Policy lets inline scripts run, so the browser cannot tell your own scripts from an attacker's injected script. One XSS hole anywhere on the page becomes full script execution in your visitors' browsers.",
     ["Cross-Site Scripting (XSS): injected script runs as your site", "Session/cookie theft and account hijack", "Fake login forms and phishing inside your real page", "Visitor redirects to scam or malware sites, page defacement"],
     "Remove 'unsafe-inline' from script-src. Move inline scripts into files, or allow only trusted inline code with a per-response nonce or hash. Escape all user input, test first with Content-Security-Policy-Report-Only, then enforce.",
     "CSP becomes a real safety net: even if an attacker finds an injection point, the browser blocks their script, protecting visitors, accounts and your reputation."),
    ("missing_header", ("hsts", "strict-transport"),
     "Without HSTS, a visitor's first request can go over plain HTTP and be intercepted before the redirect to HTTPS, exposing cookies and page content on public Wi-Fi.",
     ["SSL stripping: attacker forces the HTTP version and reads/modifies traffic", "Session hijacking on café/hotel Wi-Fi", "Injected content or fake pages over the unencrypted hop"],
     "Add Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response (add preload only after testing).",
     "Browsers always use HTTPS for your site, closing the downgrade window and protecting logins and cookies on untrusted networks."),
    ("missing_header", ("content-security-policy",),
     "Without a Content-Security-Policy, the browser runs scripts from anywhere. Any XSS or injected script faces no second line of defence.",
     ["XSS payloads execute without restriction", "Injected miners/skimmers load from attacker servers", "Data exfiltration to arbitrary external hosts"],
     "Add a Content-Security-Policy that only allows scripts/styles/images from hosts you trust (start with default-src 'self', test in Report-Only mode, then enforce).",
     "Even if a script is injected, the browser refuses to run or connect to untrusted code — defence in depth for every visitor."),
    ("missing_header", ("clickjacking", "x-frame"),
     "Your pages can be embedded invisibly inside an attacker's page, so visitors think they are clicking the attacker's buttons while actually clicking yours.",
     ["Clickjacking: tricked clicks on Like/Transfer/Delete/Allow buttons", "UI redressing to approve permissions or payments", "Credential entry into a framed real login page"],
     "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self' (use DENY if the page never needs framing).",
     "Attacker sites can no longer frame your pages, so clicks on your site are really your visitors' own choices."),
    ("missing_header", ("x-content-type",),
     "Without nosniff, browsers may guess a file's type. An uploaded image or text file containing script can be treated as JavaScript/HTML and executed.",
     ["MIME-sniffing XSS via uploaded files", "Stored XSS through avatars/attachments served from your domain"],
     "Add X-Content-Type-Options: nosniff and serve uploads with correct Content-Type (ideally from a separate domain).",
     "Browsers respect the declared file type, closing a classic upload-to-XSS path."),
    ("missing_header", ("referrer",),
     "Full page URLs leak to every external site your visitors click through to — including URLs containing tokens, search terms or private paths.",
     ["Password-reset/session tokens in URLs leaked via Referer", "Privacy leakage of internal paths and user activity to third parties"],
     "Add Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for sensitive areas).",
     "External sites only see your domain name, keeping tokens and private URLs private."),
    ("missing_header", ("permissions-policy",),
     "Any script on the page — including a compromised third-party script — can ask for camera, microphone or location access in your site's name.",
     ["Camera/microphone spying prompts abused by injected scripts", "Geolocation tracking of visitors without need"],
     "Add Permissions-Policy disabling features you do not use, e.g. camera=(), microphone=(), geolocation=().",
     "Powerful device features stay off unless you deliberately enable them, shrinking what injected code can abuse."),
    ("no_https", (),
     "Everything visitors send and receive — passwords, cookies, form data — travels in plain text that anyone on the network path can read or change.",
     ["Password and session theft on public Wi-Fi", "Man-in-the-middle content injection (ads, miners, fake forms)", "Search engines and browsers mark the site Not Secure"],
     "Install a free TLS certificate (e.g. Let's Encrypt), redirect all HTTP to HTTPS, then add HSTS.",
     "Traffic becomes private and tamper-proof, browsers show the padlock, and visitor trust and SEO improve."),
    ("info_disclosure", (),
     "The exact server software version tells attackers precisely which known exploits to try against you.",
     ["Targeted exploitation of known CVEs for that version", "Faster automated scanning and fingerprinting of your stack"],
     "Hide version numbers in the Server header and error pages; keep the software patched.",
     "Attackers must guess your stack, and automated exploit kits skip you more often."),
    ("cookie_flags", (),
     "Cookies without Secure/HttpOnly/SameSite can leak over HTTP, be read by injected JavaScript, or be sent on cross-site requests — each path can hand an attacker a logged-in session.",
     ["Session hijacking via stolen cookie (XSS or network sniffing)", "Cross-Site Request Forgery (CSRF) riding the cookie", "Account takeover without knowing the password"],
     "Set Secure; HttpOnly; SameSite=Lax (Strict for admin) on session cookies, and rotate session IDs after login.",
     "Even if a script is injected or traffic is sniffed, the session cookie stays out of reach and accounts stay safe."),
    ("tls", ("expired",),
     "Browsers block visitors with a full-page warning, so real users leave and any who click through have no guarantee they reached your real server.",
     ["Man-in-the-middle interception behind the warning", "Lost customers, trust and search ranking"],
     "Renew the certificate immediately and enable auto-renewal with expiry alerts.",
     "Visitors reach you without warnings and the encrypted connection is trustworthy again."),
    ("tls", ("expires in",),
     "The certificate will expire soon; if renewal is missed, the site breaks for every visitor at once.",
     ["Sudden browser blocking and downtime at expiry", "Emergency fixes under pressure, mistakes and lost sales"],
     "Renew now, enable auto-renewal, and monitor expiry with alerts at 30/14/7 days.",
     "No surprise outage, no warning pages, continuous visitor trust."),
    ("tls", ("weak tls",),
     "Old TLS versions have known cryptographic attacks and are rejected by modern browsers and compliance standards (PCI DSS).",
     ["Downgrade/POODLE-style decryption attacks", "Failed PCI/compliance scans, payment-provider penalties"],
     "Disable TLS below 1.2 on the server; prefer TLS 1.3 with strong ciphers.",
     "Modern encryption only, compliance passes, and browsers connect without warnings."),
    ("tls", ("could not be verified",),
     "The certificate chain, hostname or expiry could not be verified, so visitors cannot be sure they are talking to your real server.",
     ["Man-in-the-middle interception with a fake certificate", "Browser warnings driving visitors away"],
     "Fix the certificate chain/hostname on the server and test with an SSL checker until the chain validates cleanly.",
     "Every browser can verify your identity, restoring the padlock and visitor confidence."),
    ("redirect_chain", ("downgrade",),
     "Visitors start on encrypted HTTPS and are sent down to plain HTTP, where their data and cookies can be read or modified.",
     ["Session theft after the downgrade hop", "Content injection into the HTTP page"],
     "Keep every redirect on HTTPS and add HSTS so browsers refuse the downgrade.",
     "The whole journey stays encrypted; no weak hop for attackers to exploit."),
    ("redirect_chain", ("leaves your domain",),
     "Visitors to your site are sent to a different domain. If you did not set this up, your site is likely hacked and feeding traffic to spam or phishing.",
     ["Phishing: your trusted link lands on a fake login page", "Malware/scam redirects destroying your reputation and SEO"],
     "Confirm every redirect target is intentional; if not, remove it and audit .htaccess, plugins and theme files for the injection.",
     "Your visitors land where you intend, protecting trust, SEO and your brand."),
    ("redirect_chain", ("long redirect",),
     "Many redirect hops slow every visit and can hide one malicious hop in the middle of the chain.",
     ["Hidden malicious hop among legitimate redirects", "Slow pages, lost visitors and weaker SEO"],
     "Link directly to the final URL and remove unnecessary hops.",
     "Faster loading, cleaner SEO, and a chain you can audit at a glance."),
    ("http_status", (),
     "The page returns an error, so visitors and search engines see a broken site; error pages can also leak server details.",
     ["Lost visitors/customers and SEO ranking", "Information leakage from detailed error pages"],
     "Check the URL and server logs, fix the cause, and serve a clean custom error page without technical details.",
     "Visitors reach working pages and attackers learn nothing from errors."),
    ("mixed_content", (),
     "An HTTPS page loading HTTP resources lets a network attacker modify those resources — a tampered script owns the whole page despite the padlock.",
     ["Man-in-the-middle script replacement leading to XSS", "Cookie/data leakage through the HTTP resource"],
     "Serve every script, style and image over HTTPS (or remove it), then add CSP upgrade-insecure-requests as a safety net.",
     "The padlock means the whole page is protected, not just part of it."),
    ("hidden_iframe", (),
     "An invisible iframe silently loads external content in your visitors' browsers — a classic sign the site is compromised.",
     ["Drive-by exploit kits and malware downloads", "Crypto mining and click-fraud using visitor devices", "Phishing content loaded under your domain's trust"],
     "Remove the iframe immediately and audit how it was injected (plugins, theme, uploads, credentials); restore clean files if unsure.",
     "Visitors are no longer exposed to hidden payloads and your domain stops serving attacker content."),
    ("external_iframe", (),
     "Third-party iframes can change their content at any time without your knowledge, showing anything inside your page frame.",
     ["Swapped ad/widget content: scams or phishing in your layout", "Tracking of your visitors by the third party"],
     "Keep only iframes you recognise, load them over HTTPS, and add sandbox attributes where possible.",
     "You control what appears on your pages and limit third-party tracking."),
    ("external_script", ("could not be fetched",),
     "A script your page loads could not be checked — it may be dead, blocked, or changed, and unaudited code runs with full page privileges.",
     ["Broken features for visitors", "Hijacked/expired script domain serving attacker code"],
     "Verify the script URL is alive and intended; self-host critical scripts or add SRI hashes.",
     "Every script on the page is known, alive and integrity-checked."),
    ("external_script", (),
     "Every external script runs with full privileges on your page: it can read forms, cookies (non-HttpOnly) and page content. If that provider is breached, your visitors are too.",
     ["Supply-chain attack: compromised CDN/provider script steals data", "Card skimming or credential theft via a trusted-looking script"],
     "Keep only scripts you recognise, prefer self-hosting, and add Subresource Integrity (SRI) hashes plus a strict CSP.",
     "A third-party breach cannot silently turn into your breach; changed scripts are blocked by the browser."),
    ("spam_injection", (),
     "Hidden spam text/links mean someone injected content into your site. Search engines penalise it and it proves an entry point exists for worse payloads.",
     ["SEO poisoning: your domain ranks for pharma/casino spam", "The same hole used next for skimmers, miners or redirects", "Google Safe Browsing blacklist warnings"],
     "Remove the injected content, find and patch the vulnerable plugin/theme/upload path, update everything and rotate credentials.",
     "Your SEO and reputation recover, and the entry point is closed before it is used for theft."),
    ("defacement", (),
     "Your page content was replaced by an attacker. Beyond embarrassment, defacement proves full write access — data theft may already have happened.",
     ["Visitor trust destroyed, possible malware served from your domain", "Stolen database/credentials behind the scenes"],
     "Take the site offline or restore from a clean backup, patch the entry point, rotate all passwords/keys, and check for backdoors.",
     "You regain control, stop serving attacker content, and close the hole they used."),
    ("crypto_miner", (),
     "Visitors' CPUs are being used to mine cryptocurrency for someone else: devices slow down, batteries drain, and it proves injected code is running on your site.",
     ["Resource theft from every visitor", "The same injection channel delivering skimmers or malware next"],
     "Remove the miner script, find how it was injected, audit plugins/themes/uploads and rotate credentials.",
     "Visitors get a fast site again and the compromise channel is closed."),
    ("js_obfuscation", (),
     "Deliberately hidden code cannot be reviewed, so neither you nor security tools can tell what it really does until it acts.",
     ["Hidden skimmers, miners or backdoors inside unreadable code", "Payloads that activate only for real visitors/checkout pages"],
     "Decode/unpack the code offline and review it; replace anything you cannot explain with readable code you control.",
     "All code on your site is auditable, so malicious behaviour has nowhere to hide."),
    ("card_skimmer", (),
     "This is the Magecart pattern: customers' card numbers are copied at checkout and sent to an attacker. Every transaction is being stolen in real time.",
     ["Payment card theft and fraudulent charges for customers", "PCI DSS fines, payment-provider termination, legal liability"],
     "Take checkout offline now, remove the script, preserve evidence, notify your payment provider and affected customers per PCI rules, then find the injection path.",
     "Card theft stops immediately and you limit legal/financial damage by acting fast and transparently."),
    ("data_exfiltration", (),
     "User input, keystrokes or cookies are being sent to an external server — credentials and personal data are leaving your site as visitors type.",
     ["Password theft and account takeover", "Personal/financial data breach with legal notification duties"],
     "Remove the script immediately, audit how it was added, force password resets if credentials may be affected, and set HttpOnly on session cookies.",
     "Visitor data stays on your site and stolen-credential risk is cut off."),
    ("suspicious_redirect", (),
     "Your visitors are being sent to an external site by script. Injected redirects are how hacked sites monetise traffic through scams.",
     ["Phishing pages that harvest your visitors' logins", "Malware/scam sites damaging your reputation and SEO"],
     "Remove the redirect if you did not add it; check .htaccess, theme and plugin files for the injection.",
     "Visitors stay on your site and your traffic stops feeding attackers."),
    ("js_injection", (),
     "Scripts written dynamically into the page bypass normal source review, so malicious code can appear only at runtime.",
     ["Runtime-only skimmers/miners invisible in page source", "Bypassing CSP and code-review checks"],
     "Load scripts with normal tags from hosts you control, with SRI hashes and a strict CSP.",
     "Every script is visible, reviewable and integrity-checked before it runs."),
]

def _guidance(category: str, title: str, why: str = "", fix: str = ""):
    """Return (impact, attacks, defense, benefit) for a finding."""
    t = (title or "").lower()
    for cat, keys, impact, attacks, defense, benefit in _GUIDANCE:
        if cat == category and (not keys or any(k in t for k in keys)):
            return impact, list(attacks), defense, benefit
    # Generic fallback so no finding ever ships without the four parts.
    impact = why or "This weakness can be abused against your visitors or your site if left unfixed."
    return (impact,
            ["Attackers probe for exactly this weakness with automated scanners"],
            fix or "Review and fix this finding, then rescan to confirm.",
            "Fixing it removes an attack path and keeps visitor trust in your site.")


def _finding(category, severity, title, evidence="", line=None, source="",
             why="", fix=""):
    impact, attacks, defense, benefit = _guidance(category, title, why, fix)
    return FrontendFinding(category, severity, title,
                           " ".join(str(evidence).split())[:240], line,
                           source, why, fix, impact, attacks, defense, benefit)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _same_site(a: str, b: str) -> bool:
    ha, hb = _host(a), _host(b)
    if not ha or not hb:
        return True
    return ha == hb or ha.endswith("." + hb) or hb.endswith("." + ha)


# ---------------------------------------------------------------- JS scan

MINER_PATTERNS = [
    (r"coinhive|coinimp|cryptoloot|deepminer|webminer|mineralt|"
     r"jsecoin|authedmine|cryptonight", "Known browser-miner library/pool name"),
    (r"stratum\+tcp://|wss?://[^\"'\s]*(?:pool|mine|miner)[^\"'\s]*",
     "Mining pool connection endpoint"),
    (r"\bCoinHive\.Anonymous\b|\bminer\.start\s*\(", "Miner start call"),
]
SKIMMER_PAYMENT = re.compile(
    r"(?:card[_-]?number|cc[_-]?num|creditcard|cvv|cvc|expiry|"
    r"cardholder|payment[_-]?form|checkout)", re.I)
EXFIL_SINK = re.compile(
    r"(?:fetch|XMLHttpRequest|navigator\.sendBeacon|\$\.ajax|"
    r"\$\.post|axios\.post|new\s+Image\s*\([^)]*\)\s*\.src)", re.I)
FORM_READ = re.compile(
    r"(?:querySelectorAll?\s*\(\s*[\"']input|getElementsByTagName\s*\(\s*[\"']input|"
    r"form\.elements|addEventListener\s*\(\s*[\"'](?:submit|input|change|keyup|keydown))",
    re.I)
KEYLOGGER = re.compile(
    r"addEventListener\s*\(\s*[\"'](?:keydown|keypress|keyup)[\"']", re.I)
COOKIE_READ = re.compile(r"document\.cookie", re.I)
EXTERNAL_URL = re.compile(r"https?://([A-Za-z0-9.-]+)(?:[/:?#][^\"'\s]*)?")
SUSPICIOUS_TLDS = (".top", ".xyz", ".click", ".loan", ".work", ".gq",
                   ".tk", ".ml", ".cf", ".buzz", ".rest", ".quest")


def analyze_js(source: str, origin: str = "", base_url: str = "") -> list[FrontendFinding]:
    """Deep static analysis of one JavaScript source (never executed)."""
    findings: list[FrontendFinding] = []
    src = origin or "script"
    text = source or ""

    def add(cat, sev, title, match=None, evidence="", why="", fix=""):
        line = _line(text, match.start()) if match else None
        ev = evidence or (match.group(0) if match else "")
        findings.append(_finding(cat, sev, title, ev, line, src, why, fix))

    # --- crypto miners (strong single signal) ---
    for pattern, desc in MINER_PATTERNS:
        for m in re.finditer(pattern, text, re.I):
            add("crypto_miner", "Critical", f"Crypto miner indicator: {desc}", m,
                why="Browser miners steal visitor CPU and are a classic injected-script payload.",
                fix="Remove the script, find how it was injected, audit plugins/themes and rotate credentials.")
    if re.search(r"WebAssembly\.(?:instantiate|compile)", text) and \
            re.search(r"worker|hash|nonce|stratum", text, re.I):
        m = re.search(r"WebAssembly\.(?:instantiate|compile)", text)
        add("crypto_miner", "High", "WebAssembly + worker/hash pattern (possible WASM miner)", m,
            why="WASM miners hide hashing in compiled modules with worker threads.",
            fix="Verify this WASM module is yours; remove it if unexplained.")

    # --- obfuscation signals ---
    eval_hits = list(re.finditer(r"\beval\s*\(", text))
    func_hits = list(re.finditer(r"\bnew\s+Function\s*\(", text))
    atob_eval = re.search(r"(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(", text)
    if atob_eval:
        add("js_obfuscation", "High", "eval/Function of decoded data (atob/unescape)", atob_eval,
            why="Decoding then executing hides the real payload from review.",
            fix="Decode the payload offline, review it, and remove if it is not your code.")
    escape_density = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}", text))
    packed = re.search(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e", text)
    if packed:
        add("js_obfuscation", "High", "Packed (eval(function(p,a,c,k,e...))) code", packed,
            why="Packer-obfuscated code is a top hiding place for skimmers and miners.",
            fix="Unpack offline and review; replace with readable source you control.")
    long_lines = [ln for ln in text.splitlines() if len(ln) > 2000]
    entropy = shannon_entropy(text[:20000]) if len(text) > 500 else 0.0
    signals = 0
    if eval_hits:
        signals += 1
    if func_hits:
        signals += 1
    if escape_density > 50:
        signals += 1
    if long_lines and entropy > 5.2:
        signals += 1
    if re.search(r"String\.fromCharCode\s*\([^)]{40,}\)", text):
        signals += 1
    if signals >= 3 and not atob_eval and not packed:
        add("js_obfuscation", "Medium",
            f"Multiple obfuscation signals ({signals}: eval/Function/escapes/entropy)",
            evidence=f"eval={len(eval_hits)} Function={len(func_hits)} escapes={escape_density} entropy={entropy:.2f}",
            why="Several hiding techniques together rarely appear in hand-written code.",
            fix="Review the script origin; minified libraries from known CDNs are usually fine.")
    elif escape_density > 200:
        add("js_obfuscation", "Low", "Very high escape-sequence density",
            evidence=f"escapes={escape_density}",
            why="Heavy \\x/\\u escaping can hide strings from simple searches.",
            fix="Check what the escaped strings decode to.")

    # --- skimmers / exfiltration (combination signals) ---
    external_hosts = {h.lower() for h in EXTERNAL_URL.findall(text)
                      if base_url and not _same_site("https://" + h, base_url)}
    if not base_url:
        external_hosts = {h.lower() for h in EXTERNAL_URL.findall(text)}
    has_sink = bool(EXFIL_SINK.search(text))
    has_form_read = bool(FORM_READ.search(text))
    has_payment = bool(SKIMMER_PAYMENT.search(text))
    has_keylog = bool(KEYLOGGER.search(text))
    has_cookie = bool(COOKIE_READ.search(text))
    if has_payment and has_form_read and has_sink and external_hosts:
        m = SKIMMER_PAYMENT.search(text)
        add("card_skimmer", "Critical",
            "Payment-field harvesting + form reading + external exfiltration",
            m, evidence=f"external hosts: {', '.join(sorted(external_hosts)[:4])}",
            why="This is the Magecart pattern: card data copied from checkout and sent to an attacker server.",
            fix="Take checkout offline, remove the script, preserve evidence, notify your payment provider and affected customers per PCI rules.")
    elif has_form_read and has_sink and external_hosts and (has_keylog or has_cookie):
        add("data_exfiltration", "High",
            "Form/keystroke data sent to an external host",
            evidence=f"external hosts: {', '.join(sorted(external_hosts)[:4])} keylogger={has_keylog} cookie={has_cookie}",
            why="Reading user input and posting it off-site is credential/data theft behaviour.",
            fix="Remove the script and audit how it was added; force password resets if credentials may be affected.")
    elif has_keylog and has_sink and external_hosts:
        add("data_exfiltration", "High", "Keylogger pattern with external exfiltration",
            KEYLOGGER.search(text),
            why="Capturing every keystroke and sending it out steals passwords as they are typed.",
            fix="Remove immediately and audit the injection path.")
    elif has_cookie and has_sink and external_hosts:
        add("data_exfiltration", "Medium", "document.cookie read with external request sink",
            COOKIE_READ.search(text),
            why="Session cookies sent off-site allow session hijacking.",
            fix="Verify the destination is yours; set HttpOnly on session cookies.")

    # --- suspicious redirects ---
    for m in re.finditer(r"(?:window\.)?location(?:\.href)?\s*=\s*[\"'](https?://[^\"']+)", text):
        target = m.group(1)
        if base_url and not _same_site(target, base_url):
            sev = "High" if _host(target).endswith(SUSPICIOUS_TLDS) else "Medium"
            add("suspicious_redirect", sev, "Script redirects visitors to an external site",
                m, evidence=target,
                why="Injected redirects send visitors to spam, phishing or exploit kits.",
                fix="Remove the redirect if you did not add it; check .htaccess and theme files too.")
    if re.search(r"document\.write\s*\(\s*[\"']<script", text, re.I):
        add("js_injection", "Medium", "document.write injects a script tag",
            re.search(r"document\.write\s*\(\s*[\"']<script", text, re.I),
            why="Dynamically written scripts bypass simple source review.",
            fix="Load scripts with normal tags from hosts you control, with SRI where possible.")
    return findings


# ------------------------------------------------------------- HTML checks

SPAM_KEYWORDS = ("viagra", "cialis", "casino", "poker", "payday loan",
                 "cheap pills", "essay writing", "buy followers",
                 "replica watches", "crypto giveaway")
DEFACEMENT = ("hacked by", "defaced by", "owned by", "hacked!", "pwned")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts = []       # (src or None, inline text, line)
        self.iframes = []
        self.links = []         # (href, hidden, text)
        self.resources = []     # (tag, url)
        self.title = ""
        self._script = None
        self._link = None
        self._hidden_depth = 0
        self.hidden_text = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        style = (a.get("style") or "").replace(" ", "").lower()
        hidden = ("display:none" in style or "visibility:hidden" in style
                  or "font-size:0" in style or "opacity:0" in style
                  or "hidden" in a)
        if hidden:
            self._hidden_depth += 1
        if tag == "script":
            self._script = [a.get("src"), [], self.getpos()[0]]
            if a.get("src"):
                self.resources.append(("script", a["src"]))
        elif tag == "iframe" and a.get("src"):
            self.iframes.append((a["src"], self.getpos()[0], hidden))
            self.resources.append(("iframe", a["src"]))
        elif tag == "a" and a.get("href"):
            self._link = [a["href"], hidden or self._hidden_depth > 0, []]
        elif tag in ("img", "link", "source", "video", "audio"):
            url = a.get("src") or a.get("href")
            if url:
                self.resources.append((tag, url))

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            src, chunks, line = self._script
            self.scripts.append((src, "".join(chunks), line))
            self._script = None
        elif tag == "a" and self._link is not None:
            href, hidden, chunks = self._link
            self.links.append((href, hidden, "".join(chunks).strip()))
            self._link = None

    def handle_data(self, data):
        if self._script is not None:
            self._script[1].append(data)
            return
        if self._link is not None:
            self._link[2].append(data)
        if self._hidden_depth > 0 and data.strip():
            self.hidden_text.append(data.strip())
        self.text.append(data)


def analyze_html(html: str, base_url: str) -> tuple[list[FrontendFinding], _PageParser]:
    findings = []
    parser = _PageParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    page_text = " ".join(parser.text).lower()
    hidden_text = " ".join(parser.hidden_text).lower()

    for word in DEFACEMENT:
        if word in page_text:
            findings.append(_finding(
                "defacement", "Critical", f"Defacement indicator: '{word}'",
                word, source=base_url,
                why="Defacement slogans mean the page content was replaced by an attacker.",
                fix="Restore from a clean backup, patch the entry point, rotate all credentials."))
            break
    spam_hidden = [w for w in SPAM_KEYWORDS if w in hidden_text]
    hidden_links = [h for h, hid, _ in parser.links if hid]
    if spam_hidden:
        findings.append(_finding(
            "spam_injection", "High", "Hidden spam/SEO text injected in page",
            ", ".join(spam_hidden), source=base_url,
            why="Hidden pharma/casino text is injected SEO spam that also signals a compromise.",
            fix="Remove the injected content and find the vulnerable plugin/theme/upload path."))
    elif len(hidden_links) >= 3:
        findings.append(_finding(
            "spam_injection", "Medium", f"{len(hidden_links)} hidden links in page",
            ", ".join(hidden_links[:4]), source=base_url,
            why="Clusters of hidden links are usually injected SEO spam.",
            fix="Review each hidden link; remove any you did not add."))
    for src, line, hidden in parser.iframes:
        absolute = urljoin(base_url, src)
        if hidden:
            findings.append(_finding(
                "hidden_iframe", "High", "Hidden iframe loads external content",
                absolute, line, base_url,
                why="Hidden iframes silently load exploit kits, miners or click-fraud.",
                fix="Remove the iframe and audit how it was injected."))
        elif not _same_site(absolute, base_url):
            findings.append(_finding(
                "external_iframe", "Info", "External iframe inventory",
                absolute, line, base_url,
                why="Third-party iframes can change content without your knowledge.",
                fix="Keep only iframes you recognise; sandbox them where possible."))
    for tag, url in parser.resources:
        absolute = urljoin(base_url, url)
        if base_url.startswith("https://") and absolute.startswith("http://"):
            findings.append(_finding(
                "mixed_content", "Medium", f"Mixed content: {tag} loaded over HTTP on HTTPS page",
                absolute, source=base_url,
                why="HTTP resources on an HTTPS page can be modified in transit.",
                fix="Serve every resource over HTTPS or remove it."))
        if tag == "script" and not _same_site(absolute, base_url):
            host = _host(absolute)
            sev = "Medium" if host.endswith(SUSPICIOUS_TLDS) else "Info"
            findings.append(_finding(
                "external_script", sev, "External script inventory",
                absolute, source=base_url,
                why="Every external script runs with full page privileges.",
                fix="Keep only scripts you recognise; add Subresource Integrity (SRI) hashes."))
    # Inline scripts get the deep JS analysis.
    for src, inline, line in parser.scripts:
        if inline and inline.strip():
            for f in analyze_js(inline, origin=f"{base_url} (inline script line {line})",
                                base_url=base_url):
                if f.line:
                    f.line += line - 1
                findings.append(f)
    return findings, parser


# ----------------------------------------------------------- header checks

HEADER_CHECKS = [
    ("strict-transport-security", "HSTS", "Medium",
     "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Content-Security-Policy", "Medium",
     "Add a Content-Security-Policy that only allows scripts from hosts you trust."),
    ("x-content-type-options", "X-Content-Type-Options", "Low",
     "Add X-Content-Type-Options: nosniff"),
    ("referrer-policy", "Referrer-Policy", "Low",
     "Add Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy", "Low",
     "Add Permissions-Policy to disable camera/microphone/geolocation you do not use."),
]


def analyze_headers(headers: dict, url: str) -> list[FrontendFinding]:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    findings = []
    is_https = url.startswith("https://")
    for name, label, sev, fix in HEADER_CHECKS:
        if name == "strict-transport-security" and not is_https:
            continue
        if name not in h:
            findings.append(_finding(
                "missing_header", sev, f"Missing security header: {label}",
                f"{label} not present", source=url,
                why=f"Without {label}, browsers apply weaker defaults that attackers abuse.",
                fix=fix))
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        findings.append(_finding(
            "missing_header", "Medium", "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
            "Neither header present", source=url,
            why="Your pages can be framed by attacker sites for clickjacking.",
            fix="Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'."))
    if csp and ("'unsafe-inline'" in csp and "script-src" in csp):
        findings.append(_finding(
            "weak_header", "Low", "CSP allows unsafe-inline scripts",
            csp[:160], source=url,
            why="unsafe-inline largely defeats CSP protection against XSS.",
            fix="Move inline scripts to files or use nonces/hashes."))
    if not is_https:
        findings.append(_finding(
            "no_https", "High", "Page served over plain HTTP",
            url, source=url,
            why="HTTP traffic can be read and modified by anyone on the network path.",
            fix="Install a TLS certificate (e.g. Let's Encrypt) and redirect HTTP to HTTPS."))
    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        findings.append(_finding(
            "info_disclosure", "Low", "Server header reveals version",
            server, source=url,
            why="Exact versions help attackers pick known exploits.",
            fix="Hide version numbers in server configuration."))
    return findings


def analyze_cookies(headers: dict, url: str) -> list[FrontendFinding]:
    findings = []
    raw = []
    for k, v in (headers or {}).items():
        if k.lower() == "set-cookie":
            raw = v if isinstance(v, list) else [v]
    for cookie in raw:
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        missing = []
        if url.startswith("https://") and "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            sev = "Medium" if "HttpOnly" in missing else "Low"
            findings.append(_finding(
                "cookie_flags", sev, f"Cookie '{name}' missing flags: {', '.join(missing)}",
                cookie[:160], source=url,
                why="Missing flags let cookies leak over HTTP, be read by XSS, or ride cross-site requests.",
                fix="Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."))
    return findings


def analyze_tls(info: dict | None, url: str) -> list[FrontendFinding]:
    if not url.startswith("https://"):
        return []
    if not info:
        return [_finding("tls", "Medium", "TLS certificate could not be verified",
                         url, source=url,
                         why="Certificate problems break trust and may indicate misconfiguration or interception.",
                         fix="Check the certificate chain, hostname and expiry on the server.")]
    findings = []
    days = info.get("days_left")
    if days is not None:
        if days < 0:
            findings.append(_finding("tls", "Critical", "TLS certificate expired",
                                     f"expired {-days} days ago, issuer {info.get('issuer','?')}",
                                     source=url,
                                     why="Expired certificates block visitors and destroy trust.",
                                     fix="Renew the certificate immediately and enable auto-renewal."))
        elif days < 21:
            findings.append(_finding("tls", "Medium", f"TLS certificate expires in {days} days",
                                     f"issuer {info.get('issuer','?')}", source=url,
                                     why="Short expiry risks an outage and browser warnings.",
                                     fix="Renew now and enable auto-renewal."))
    proto = info.get("protocol", "")
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(_finding("tls", "High", f"Weak TLS protocol negotiated: {proto}",
                                 proto, source=url,
                                 why="Old TLS versions have known attacks and fail compliance checks.",
                                 fix="Disable TLS below 1.2 on the server."))
    return findings


def analyze_redirects(chain: list, final_url: str) -> list[FrontendFinding]:
    findings = []
    urls = [c.get("url", "") for c in chain] + [final_url]
    hosts = [_host(u) for u in urls if u]
    if len(chain) > 5:
        findings.append(_finding("redirect_chain", "Low",
                                 f"Long redirect chain ({len(chain)} hops)",
                                 " -> ".join(urls[:6]), source=final_url,
                                 why="Long chains slow visitors and can hide a malicious hop.",
                                 fix="Link directly to the final URL."))
    for i in range(1, len(urls)):
        if urls[i - 1].startswith("https://") and urls[i].startswith("http://"):
            findings.append(_finding("redirect_chain", "High",
                                     "Redirect downgrades HTTPS to HTTP",
                                     f"{urls[i-1]} -> {urls[i]}", source=final_url,
                                     why="Downgrading strips encryption mid-journey.",
                                     fix="Keep every redirect on HTTPS."))
    external = [h for h in hosts[1:] if hosts and h and h != hosts[0]
                and not _same_site("https://" + h, urls[0])]
    if external:
        sev = "High" if any(h.endswith(SUSPICIOUS_TLDS) for h in external) else "Medium"
        findings.append(_finding("redirect_chain", sev,
                                 "Redirect leaves your domain",
                                 ", ".join(sorted(set(external))), source=final_url,
                                 why="Off-domain redirects are how hacked sites send visitors to spam/phishing.",
                                 fix="Confirm every redirect target is intentional."))
    return findings


# ---------------------------------------------------------------- fetching

class _RedirectRecorder(HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append({"url": req.full_url, "status": code,
                           "location": newurl})
        if len(self.chain) > MAX_REDIRECTS:
            raise URLError("Too many redirects")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_url(url: str, timeout: int = TIMEOUT, max_bytes: int = MAX_BYTES) -> FetchResult:
    if not re.match(r"https?://", url, re.I):
        url = "https://" + url
    recorder = _RedirectRecorder()
    opener = build_opener(recorder)
    request = Request(url, headers={"User-Agent": USER_AGENT,
                                    "Accept": "text/html,*/*"})
    try:
        response = opener.open(request, timeout=timeout)
        status = response.status
        final_url = response.geturl()
        raw_headers = response.headers
        data = response.read(max_bytes + 1)
    except HTTPError as exc:
        status = exc.code
        final_url = exc.geturl() or url
        raw_headers = exc.headers
        data = exc.read(max_bytes + 1) if exc.fp else b""
    headers: dict = {}
    for key in raw_headers.keys():
        values = raw_headers.get_all(key)
        headers[key] = values if len(values) > 1 else values[0]
    truncated = len(data) > max_bytes
    body = data[:max_bytes].decode("utf-8", errors="replace")
    return FetchResult(url, final_url, status, headers, body,
                       recorder.chain, truncated)


def check_tls(url: str, timeout: int = TIMEOUT) -> dict | None:
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return None
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, parsed.port or 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                protocol = tls.version()
    except (OSError, ssl.SSLError):
        return None
    expiry = cert.get("notAfter", "")
    days_left = None
    try:
        expires = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
        expiry = expires.strftime("%d %b %Y")
    except ValueError:
        pass
    issuer = ", ".join(f"{k}={v}" for part in cert.get("issuer", ())
                       for k, v in part)
    return {"issuer": issuer, "expires": expiry, "days_left": days_left,
            "protocol": protocol}


def _registrable_domain(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def parse_rdap_expiry(payload: dict, now=None) -> dict | None:
    """Extract registration expiry + registrar from an RDAP response."""
    if not isinstance(payload, dict):
        return None
    expires = ""
    for event in payload.get("events") or []:
        if str(event.get("eventAction", "")).lower() == "expiration":
            expires = str(event.get("eventDate", ""))
            break
    if not expires:
        return None
    registrar = ""
    for entity in payload.get("entities") or []:
        if "registrar" in [str(r).lower() for r in entity.get("roles") or []]:
            for item in (entity.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = str(item[3])
                    break
            if registrar:
                break
    days_left = None
    try:
        when = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        days_left = (when - (now or datetime.now(timezone.utc))).days
        expires = when.strftime("%d %b %Y")
    except ValueError:
        pass
    return {"expires": expires, "days_left": days_left,
            "registrar": registrar}


def check_domain_expiry(url: str, opener=None) -> dict | None:
    """Domain registration expiry via RDAP (rdap.org bootstrap).

    Read-only public lookup; any failure (private TLD, no RDAP,
    offline) returns None so the report degrades gracefully.
    """
    host = _registrable_domain(urlparse(url).hostname or "")
    if not host or "." not in host or not re.fullmatch(
            r"[a-z0-9.-]+", host):
        return None
    tld = host.rsplit(".", 1)[-1]
    urls = []
    if tld in ("com", "net", "cc", "tv", "name"):
        urls.append(f"https://rdap.verisign.com/{tld}/v1/domain/{host}")
    urls.append(f"https://rdap.org/domain/{host}")
    payload = None
    for url in urls:
        try:
            req = Request(url, headers={"User-Agent": USER_AGENT,
                                        "Accept": "application/rdap+json"})
            open_fn = opener or (lambda r: __import__(
                "urllib.request", fromlist=["urlopen"]).urlopen(r, timeout=8))
            with open_fn(req) as resp:
                payload = json.loads(resp.read(1_000_000).decode(
                    "utf-8", "replace"))
            break
        except Exception:
            continue
    if payload is None:
        return None
    info = parse_rdap_expiry(payload)
    if info:
        info["domain"] = host
    return info


def scan_url(url: str, fetcher=fetch_url, tls_checker=check_tls,
             domain_checker=check_domain_expiry,
             fetch_external_scripts: bool = True,
             max_external_scripts: int = 10) -> dict:
    """Full remote frontend scan.  Returns a JSON-ready report dict."""
    if not re.match(r"https?://", url, re.I):
        url = "https://" + url
    result = fetcher(url)
    findings: list[FrontendFinding] = []
    if result.status >= 400:
        findings.append(_finding("http_status", "Medium",
                                 f"Page returned HTTP {result.status}",
                                 result.final_url, source=result.final_url,
                                 why="Error pages may hide a broken or removed site.",
                                 fix="Check the URL and server logs."))
    findings += analyze_redirects(result.redirect_chain, result.final_url)
    findings += analyze_headers(result.headers, result.final_url)
    findings += analyze_cookies(result.headers, result.final_url)
    tls_info = tls_checker(result.final_url) if result.final_url.startswith("https://") else None
    findings += analyze_tls(tls_info, result.final_url)
    html_findings, parser = analyze_html(result.body, result.final_url)
    findings += html_findings
    external_scripts = []
    if fetch_external_scripts:
        seen = set()
        for src, _inline, _line_no in parser.scripts:
            if not src or len(external_scripts) >= max_external_scripts:
                continue
            absolute = urljoin(result.final_url, src)
            if absolute in seen or not absolute.startswith(("http://", "https://")):
                continue
            seen.add(absolute)
            external_scripts.append(absolute)
            try:
                script = fetcher(absolute)
            except Exception as exc:  # network errors are reported, not hidden
                findings.append(_finding("external_script", "Low",
                                         "External script could not be fetched",
                                         f"{absolute} ({exc})", source=absolute,
                                         why="Unfetchable scripts cannot be audited.",
                                         fix="Check the script URL is alive and intended."))
                continue
            findings += analyze_js(script.body, origin=absolute,
                                   base_url=result.final_url)
    summary = {sev.lower(): sum(1 for f in findings if f.severity == sev)
               for sev in SEVERITIES}
    headers_l = {k.lower(): (v[0] if isinstance(v, list) and v else v)
                 for k, v in (result.headers or {}).items()}
    try:
        domain_info = domain_checker(result.final_url)
    except Exception:
        domain_info = None
    return {
        "tool": "ShellHunt-Pro",
        "version": __version__,
        "scan_type": "frontend_url",
        "url": url,
        "final_url": result.final_url,
        "status": result.status,
        "redirect_chain": result.redirect_chain,
        "tls": tls_info,
        "domain": domain_info,
        "server": str(headers_l.get("server", "") or ""),
        "powered_by": str(headers_l.get("x-powered-by", "") or ""),
        "external_scripts_checked": external_scripts,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
        "limitations": [
            "No JavaScript execution: scripts are analysed statically, "
            "runtime-only behaviour is not observed.",
            "Blocklist checks (Google Safe Browsing/PhishTank) are not "
            "included because they require API keys.",
        ],
    }


def format_frontend_text(report: dict) -> str:
    lines = [
        "SHELLHUNT-PRO FRONTEND SCAN",
        "=" * 48,
        f"URL:        {report['url']}",
        f"Final URL:  {report['final_url']}",
        f"HTTP:       {report['status']}",
    ]
    if report.get("tls"):
        tls = report["tls"]
        lines.append(f"TLS:        {tls.get('protocol','?')}, expires "
                     f"{tls.get('expires','?')} ({tls.get('days_left','?')} days)")
    if report.get("domain"):
        d = report["domain"]
        lines.append(f"Domain:     {d.get('domain','')} expires "
                     f"{d.get('expires','?')} ({d.get('days_left','?')} days)"
                     + (f" via {d['registrar']}" if d.get("registrar") else ""))
    if report.get("server") or report.get("powered_by"):
        lines.append("Server:     " + " · ".join(
            x for x in (report.get("server"), report.get("powered_by")) if x))
    s = report["summary"]
    lines.append(f"Critical/High/Medium/Low/Info: {s['critical']}/{s['high']}/"
                 f"{s['medium']}/{s['low']}/{s['info']}")
    lines.append("")
    for f in report["findings"]:
        loc = f" line {f['line']}" if f.get("line") else ""
        lines.append(f"[{f['severity'].upper()}] {f['title']}{loc}")
        if f.get("evidence"):
            lines.append(f"  Evidence: {f['evidence']}")
        if f.get("why"):
            lines.append(f"  Why: {f['why']}")
        if f.get("fix"):
            lines.append(f"  Fix: {f['fix']}")
        if f.get("impact"):
            lines.append(f"  Damage / risk: {f['impact']}")
        if f.get("attacks"):
            lines.append("  Possible attacks:")
            for attack in f["attacks"]:
                lines.append(f"    - {attack}")
        if f.get("defense"):
            lines.append(f"  How to defend: {f['defense']}")
        if f.get("benefit"):
            lines.append(f"  Benefit of fixing: {f['benefit']}")
    lines.append("")
    lines.append("Limitations: " + " ".join(report["limitations"]))
    return "\n".join(lines) + "\n"
