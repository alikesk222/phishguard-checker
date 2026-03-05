import email
import re
from email import policy
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from .url_analyzer import URLAnalyzer

console = Console(force_terminal=True)

# Urgency / fear language patterns used in phishing
URGENCY_PATTERNS = [
    r"urgent", r"immediately", r"account.*suspended", r"verify.*now",
    r"within\s+\d+\s+hours?", r"click\s+here", r"confirm.*identity",
    r"unusual.*activity", r"limited\s+time", r"act\s+now", r"do\s+not\s+ignore",
    r"your\s+account\s+will\s+be", r"security\s+alert", r"password\s+expired",
    r"update\s+your\s+(payment|billing|account)", r"you\s+have\s+won",
    r"congratulations", r"wire\s+transfer", r"gift\s+card", r"bank\s+transfer",
    r"nigerian\s+prince", r"inheritance", r"lottery",
]

# Spoofing indicators in headers
SPOOFING_PATTERNS = [
    r"reply-to.*@(?!.*\.(com|org|net|gov|edu))\S+",
]

URL_REGEX = re.compile(
    r"https?://[^\s\"\'\<\>]+|"
    r"www\.[^\s\"\'\<\>]+",
    re.IGNORECASE,
)


class EmailAnalyzer:
    async def analyze(self, file_path: str, vt_key: Optional[str] = None) -> dict:
        content = Path(file_path).read_text(encoding="utf-8", errors="ignore")

        # Try parsing as proper .eml
        try:
            msg = email.message_from_string(content, policy=policy.default)
            is_eml = True
        except Exception:
            msg = None
            is_eml = False

        result = {
            "file": file_path,
            "headers": {},
            "body_text": "",
            "urls": [],
            "urgency_hits": [],
            "spoofing_indicators": [],
            "risk_score": 0,
            "summary": [],
        }

        if is_eml and msg:
            result["headers"] = self._extract_headers(msg)
            body = self._extract_body(msg)
        else:
            body = content

        result["body_text"] = body[:2000]

        # Extract URLs from body
        raw_urls = URL_REGEX.findall(body)
        urls = list(dict.fromkeys(raw_urls))[:20]  # dedup, max 20

        # Analyze each URL
        url_results = []
        analyzer = URLAnalyzer(follow_redirects=False)
        for u in urls:
            try:
                r = await analyzer.analyze(u)
                url_results.append(r)
            except Exception:
                pass

        result["urls"] = url_results
        result["url_count"] = len(urls)

        # Urgency detection
        body_lower = body.lower()
        urgency_hits = []
        for pattern in URGENCY_PATTERNS:
            matches = re.findall(pattern, body_lower)
            if matches:
                urgency_hits.append({"pattern": pattern, "match": matches[0]})

        result["urgency_hits"] = urgency_hits

        # Score calculation
        risk_score = 0

        if urgency_hits:
            risk_score += min(len(urgency_hits) * 8, 30)
            result["summary"].append(f"{len(urgency_hits)} urgency/fear patterns detected")

        high_risk_urls = [u for u in url_results if u.get("risk_score", 0) >= 40]
        if high_risk_urls:
            risk_score += min(len(high_risk_urls) * 15, 45)
            result["summary"].append(f"{len(high_risk_urls)} suspicious URL(s) found")

        if len(urls) > 5:
            risk_score += 10
            result["summary"].append(f"{len(urls)} URLs in email body")

        # Header checks
        headers = result["headers"]
        if headers.get("reply_to") and headers.get("from"):
            from_domain = self._extract_domain(headers["from"])
            reply_domain = self._extract_domain(headers["reply_to"])
            if from_domain and reply_domain and from_domain != reply_domain:
                risk_score += 20
                result["spoofing_indicators"].append(
                    f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})"
                )
                result["summary"].append("Reply-To/From domain mismatch (spoofing indicator)")

        if headers.get("x_mailer") and "php" in headers.get("x_mailer", "").lower():
            risk_score += 10
            result["spoofing_indicators"].append("X-Mailer header indicates PHP script (common in spam)")

        result["risk_score"] = min(risk_score, 100)

        self._print_email_report(result)
        return result

    def _extract_headers(self, msg) -> dict:
        headers = {}
        for key in ["From", "To", "Subject", "Reply-To", "X-Mailer", "Return-Path", "Received"]:
            val = msg.get(key, "")
            if val:
                headers[key.lower().replace("-", "_")] = str(val)
        return headers

    def _extract_body(self, msg) -> str:
        body_parts = []
        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                if ct in ("text/plain", "text/html"):
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        pass
        else:
            try:
                body_parts.append(msg.get_content())
            except Exception:
                body_parts.append(msg.get_payload(decode=True).decode("utf-8", errors="ignore"))
        return "\n".join(body_parts)

    def _extract_domain(self, address: str) -> Optional[str]:
        match = re.search(r"@([\w.\-]+)", address)
        return match.group(1).lower() if match else None

    def _print_email_report(self, result: dict):
        risk_score = result["risk_score"]
        verdict_map = {
            70: ("PHISHING / MALICIOUS", "bold red"),
            40: ("SUSPICIOUS", "yellow"),
            15: ("LOW RISK", "cyan"),
            0: ("LIKELY SAFE", "green"),
        }
        verdict, verdict_color = "LIKELY SAFE", "green"
        for threshold, (v, c) in sorted(verdict_map.items(), reverse=True):
            if risk_score >= threshold:
                verdict, verdict_color = v, c
                break

        headers = result["headers"]
        header_text = "\n".join(
            f"[bold white]{k.upper().replace('_', '-')}:[/bold white] {v}"
            for k, v in headers.items()
            if k in ("from", "to", "subject", "reply_to", "return_path")
        ) or "[dim]No headers extracted[/dim]"

        console.print(Panel(
            f"{header_text}\n\n"
            f"[bold white]Verdict:[/bold white] [{verdict_color}][bold]{verdict}[/bold][/{verdict_color}]\n"
            f"[bold white]Risk Score:[/bold white] [{verdict_color}]{risk_score}/100[/{verdict_color}]\n"
            f"[bold white]URLs Found:[/bold white] {result['url_count']}",
            title="[bold cyan]Email Analysis[/bold cyan]",
            box=box.ASCII,
            border_style=verdict_color,
        ))

        # Urgency hits
        if result["urgency_hits"]:
            t = Table(title="Urgency / Social Engineering Patterns", box=box.ASCII,
                      border_style="yellow", show_lines=True)
            t.add_column("Pattern", style="yellow")
            t.add_column("Matched Text", style="white")
            for hit in result["urgency_hits"][:15]:
                t.add_row(hit["pattern"], hit["match"])
            console.print(t)

        # Spoofing
        if result["spoofing_indicators"]:
            for s in result["spoofing_indicators"]:
                console.print(f"[bold red]  [SPOOFING][/bold red] {s}")

        # URL summary
        if result["urls"]:
            t2 = Table(title="URLs in Email", box=box.ASCII, border_style="cyan", show_lines=True)
            t2.add_column("URL", style="white", max_width=60)
            t2.add_column("Risk", width=8)
            t2.add_column("Top Indicator", style="dim")
            for u in result["urls"]:
                score = u.get("risk_score", 0)
                color = "red" if score >= 70 else "yellow" if score >= 40 else "green"
                top = u.get("indicators", [{}])[0].get("name", "") if u.get("indicators") else ""
                t2.add_row(u["url"][:60], f"[{color}]{score}[/{color}]", top)
            console.print(t2)

        console.print()
