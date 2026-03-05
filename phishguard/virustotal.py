import base64
from typing import Optional

import aiohttp
from rich.console import Console

console = Console(force_terminal=True)

VT_API_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalChecker:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {"x-apikey": api_key}

    def _url_id(self, url: str) -> str:
        return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    async def check_url(self, url: str) -> Optional[dict]:
        console.print("[dim]>> Querying VirusTotal...[/dim]")
        timeout = aiohttp.ClientTimeout(total=20)
        try:
            async with aiohttp.ClientSession(timeout=timeout, headers=self.headers) as session:
                url_id = self._url_id(url)
                endpoint = f"{VT_API_BASE}/urls/{url_id}"

                async with session.get(endpoint) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return self._parse_url_report(data, url)
                    elif resp.status == 404:
                        # URL not in VT database — submit it
                        return await self._submit_url(session, url)
                    elif resp.status == 401:
                        console.print("[red]VirusTotal: Invalid API key[/red]")
                    elif resp.status == 429:
                        console.print("[yellow]VirusTotal: Rate limit reached (free tier: 4 req/min)[/yellow]")
                    else:
                        console.print(f"[yellow]VirusTotal API error: HTTP {resp.status}[/yellow]")
        except aiohttp.ClientError as e:
            console.print(f"[red]VirusTotal request failed: {e}[/red]")
        return None

    async def _submit_url(self, session: aiohttp.ClientSession, url: str) -> Optional[dict]:
        console.print("[dim]   URL not cached, submitting for analysis...[/dim]")
        try:
            async with session.post(f"{VT_API_BASE}/urls", data={"url": url}) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    analysis_id = data.get("data", {}).get("id", "")
                    if analysis_id:
                        return await self._get_analysis(session, analysis_id)
        except aiohttp.ClientError:
            pass
        return None

    async def _get_analysis(self, session: aiohttp.ClientSession, analysis_id: str) -> Optional[dict]:
        import asyncio
        for _ in range(5):
            await asyncio.sleep(3)
            async with session.get(f"{VT_API_BASE}/analyses/{analysis_id}") as resp:
                if resp.status == 200:
                    data = await resp.json()
                    status = data.get("data", {}).get("attributes", {}).get("status", "")
                    if status == "completed":
                        stats = data.get("data", {}).get("attributes", {}).get("stats", {})
                        return {
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "undetected": stats.get("undetected", 0),
                            "total_engines": sum(stats.values()),
                            "permalink": f"https://www.virustotal.com/gui/url/{analysis_id}",
                        }
        return None

    def _parse_url_report(self, data: dict, url: str) -> dict:
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        url_id = self._url_id(url)
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total_engines": sum(stats.values()),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "reputation": attrs.get("reputation", 0),
            "permalink": f"https://www.virustotal.com/gui/url/{url_id}",
        }

    async def check_domain(self, domain: str) -> Optional[dict]:
        timeout = aiohttp.ClientTimeout(total=15)
        try:
            async with aiohttp.ClientSession(timeout=timeout, headers=self.headers) as session:
                async with session.get(f"{VT_API_BASE}/domains/{domain}") as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        attrs = data.get("data", {}).get("attributes", {})
                        stats = attrs.get("last_analysis_stats", {})
                        return {
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "reputation": attrs.get("reputation", 0),
                            "total_engines": sum(stats.values()),
                            "permalink": f"https://www.virustotal.com/gui/domain/{domain}",
                        }
        except aiohttp.ClientError:
            pass
        return None
