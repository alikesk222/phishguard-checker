import math
import re
import socket
from typing import Optional
from urllib.parse import urlparse, unquote

import aiohttp
from rich.console import Console

console = Console(force_terminal=True)

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "loan", "work", "gq", "ml", "cf", "tk", "ga",
    "bid", "win", "date", "faith", "review", "trade", "party", "racing",
    "stream", "download", "accountant", "science", "webcam", "men",
    "online", "site", "website", "tech", "space", "fun", "icu", "cyou",
}

# Known URL shorteners
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "tiny.cc", "rebrand.ly", "cutt.ly", "short.io",
    "rb.gy", "shorturl.at", "v.gd", "clck.ru",
}

# Brands commonly impersonated in phishing
IMPERSONATED_BRANDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "twitter", "linkedin", "dropbox", "icloud", "outlook",
    "office365", "wellsfargo", "bankofamerica", "chase", "citibank", "hsbc",
    "dhl", "fedex", "ups", "usps", "irs", "covid", "bitcoin", "coinbase",
    "binance", "metamask", "opensea", "steam", "ebay", "shopify",
]

# Suspicious keywords in URL path
SUSPICIOUS_PATH_KEYWORDS = [
    "login", "signin", "account", "verify", "secure", "update", "confirm",
    "password", "credential", "banking", "invoice", "payment", "wallet",
    "suspended", "unusual", "activity", "validate", "authenticate",
    "webscr", "cmd=_login", "phish", "recover", "unlock",
]

# Homoglyph lookalike characters
HOMOGLYPHS = {
    "0": "o", "1": "l", "rn": "m", "vv": "w",
}


class URLAnalyzer:
    def __init__(self, follow_redirects: bool = True, timeout: float = 10.0):
        self.follow_redirects = follow_redirects
        self.timeout = timeout

    async def analyze(self, url: str) -> dict:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        parsed = urlparse(url)
        domain = parsed.netloc.lower().lstrip("www.")
        tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
        path = parsed.path + ("?" + parsed.query if parsed.query else "")

        indicators = []
        risk_score = 0

        # --- 1. Protocol ---
        if parsed.scheme == "http":
            indicators.append({"name": "No HTTPS", "severity": "medium",
                                "detail": "Connection is not encrypted"})
            risk_score += 10

        # --- 2. IP address instead of domain ---
        if self._is_ip(parsed.netloc):
            indicators.append({"name": "IP Address in URL", "severity": "high",
                                "detail": f"Direct IP used: {parsed.netloc}"})
            risk_score += 25

        # --- 3. Suspicious TLD ---
        if tld in SUSPICIOUS_TLDS:
            indicators.append({"name": "Suspicious TLD", "severity": "medium",
                                "detail": f".{tld} is frequently abused for phishing"})
            risk_score += 15

        # --- 4. URL Shortener ---
        if self._is_shortener(domain):
            indicators.append({"name": "URL Shortener", "severity": "medium",
                                "detail": f"Shortened URL hides the real destination"})
            risk_score += 10

        # --- 5. Brand impersonation in domain ---
        brand_hit = self._check_brand_impersonation(domain)
        if brand_hit:
            indicators.append({"name": "Brand Impersonation", "severity": "high",
                                "detail": f"'{brand_hit}' found in domain but not official site"})
            risk_score += 30

        # --- 6. Suspicious path keywords ---
        path_lower = path.lower()
        path_hits = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in path_lower]
        if path_hits:
            indicators.append({"name": "Suspicious Path Keywords", "severity": "medium",
                                "detail": f"Found: {', '.join(path_hits)}"})
            risk_score += 10

        # --- 7. URL entropy ---
        entropy = self._entropy(domain)
        if entropy > 4.0:
            indicators.append({"name": "High URL Entropy", "severity": "medium",
                                "detail": f"Entropy={entropy:.2f} — domain looks randomly generated"})
            risk_score += 15
        elif entropy > 3.5:
            indicators.append({"name": "Moderate URL Entropy", "severity": "low",
                                "detail": f"Entropy={entropy:.2f}"})
            risk_score += 5

        # --- 8. Excessive subdomains ---
        subdomain_count = len(parsed.netloc.split(".")) - 2
        if subdomain_count >= 3:
            indicators.append({"name": "Excessive Subdomains", "severity": "medium",
                                "detail": f"{subdomain_count} subdomains detected"})
            risk_score += 15
        elif subdomain_count == 2:
            indicators.append({"name": "Multiple Subdomains", "severity": "low",
                                "detail": f"{subdomain_count} subdomains"})
            risk_score += 5

        # --- 9. Long URL ---
        url_len = len(url)
        if url_len > 100:
            indicators.append({"name": "Excessively Long URL", "severity": "low",
                                "detail": f"{url_len} characters"})
            risk_score += 5

        # --- 10. URL-encoded tricks ---
        if "%20" in url or "%40" in url or "%" in url:
            decoded = unquote(url)
            if decoded != url:
                indicators.append({"name": "URL Encoding Tricks", "severity": "low",
                                    "detail": "URL contains encoded characters"})
                risk_score += 5

        # --- 11. @ symbol in URL (user info trick) ---
        if "@" in parsed.netloc:
            indicators.append({"name": "@ Symbol in URL", "severity": "high",
                                "detail": "Browser may ignore everything before @"})
            risk_score += 20

        # --- 12. Homoglyph detection ---
        homoglyph_hit = self._check_homoglyphs(domain)
        if homoglyph_hit:
            indicators.append({"name": "Homoglyph Attack", "severity": "high",
                                "detail": f"Lookalike characters detected: {homoglyph_hit}"})
            risk_score += 25

        # --- 13. Multiple dashes in domain ---
        dash_count = domain.count("-")
        if dash_count >= 3:
            indicators.append({"name": "Multiple Hyphens in Domain", "severity": "low",
                                "detail": f"{dash_count} hyphens — common in fake domains"})
            risk_score += 5

        # --- 14. Redirect chain ---
        redirect_chain = []
        if self.follow_redirects:
            redirect_chain = await self._follow_redirects(url)
            if len(redirect_chain) > 2:
                indicators.append({"name": "Redirect Chain", "severity": "medium",
                                    "detail": f"{len(redirect_chain)} hops detected"})
                risk_score += 10
            if redirect_chain and redirect_chain[-1] != url:
                final = urlparse(redirect_chain[-1])
                final_domain = final.netloc.lower().lstrip("www.")
                if final_domain != domain:
                    indicators.append({"name": "Redirects to Different Domain", "severity": "high",
                                        "detail": f"Final destination: {final_domain}"})
                    risk_score += 20

        risk_score = min(risk_score, 100)

        if not indicators:
            indicators.append({"name": "No suspicious indicators found", "severity": "info",
                                "detail": "URL appears clean based on heuristics"})

        return {
            "url": url,
            "domain": domain,
            "tld": tld,
            "scheme": parsed.scheme,
            "risk_score": risk_score,
            "indicators": indicators,
            "redirect_chain": redirect_chain or [url],
            "url_length": url_len,
            "entropy": round(entropy, 3),
        }

    def _is_ip(self, host: str) -> bool:
        host = host.split(":")[0]
        try:
            socket.inet_aton(host)
            return True
        except socket.error:
            return False

    def _is_shortener(self, domain: str) -> bool:
        return domain.lstrip("www.") in URL_SHORTENERS

    def _entropy(self, text: str) -> float:
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        n = len(text)
        return -sum((f / n) * math.log2(f / n) for f in freq.values())

    def _check_brand_impersonation(self, domain: str) -> Optional[str]:
        domain_clean = domain.lstrip("www.").split(".")[0]
        for brand in IMPERSONATED_BRANDS:
            if brand in domain and not domain.endswith(f"{brand}.com") \
                    and not domain.endswith(f"{brand}.org") \
                    and not domain.endswith(f"{brand}.net"):
                return brand
        return None

    def _check_homoglyphs(self, domain: str) -> Optional[str]:
        found = []
        for fake, real in HOMOGLYPHS.items():
            if fake in domain:
                found.append(f"'{fake}' looks like '{real}'")
        return ", ".join(found) if found else None

    async def _follow_redirects(self, url: str) -> list[str]:
        chain = [url]
        try:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                current = url
                for _ in range(10):
                    async with session.get(
                        current,
                        allow_redirects=False,
                        ssl=False,
                        headers={"User-Agent": "Mozilla/5.0"},
                    ) as resp:
                        if resp.status in (301, 302, 303, 307, 308):
                            location = resp.headers.get("Location", "")
                            if location and location != current:
                                if location.startswith("/"):
                                    parsed = urlparse(current)
                                    location = f"{parsed.scheme}://{parsed.netloc}{location}"
                                chain.append(location)
                                current = location
                            else:
                                break
                        else:
                            break
        except Exception:
            pass
        return chain
