import asyncio
from datetime import datetime, timezone
from typing import Optional

from rich.console import Console

console = Console(force_terminal=True)


class WhoisChecker:
    async def check(self, domain: str) -> Optional[dict]:
        console.print(f"[dim]>> WHOIS lookup: {domain}[/dim]")
        try:
            import whois as python_whois
            loop = asyncio.get_event_loop()
            data = await loop.run_in_executor(None, python_whois.whois, domain)
            return self._parse(domain, data)
        except ImportError:
            console.print("[yellow]python-whois not installed, skipping WHOIS[/yellow]")
            return None
        except Exception as e:
            console.print(f"[yellow]WHOIS lookup failed: {e}[/yellow]")
            return None

    def _parse(self, domain: str, data) -> dict:
        creation = data.creation_date
        if isinstance(creation, list):
            creation = creation[0]

        expiration = data.expiration_date
        if isinstance(expiration, list):
            expiration = expiration[0]

        now = datetime.now(timezone.utc)
        age_days = None
        if creation:
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            age_days = (now - creation).days

        registrar = data.registrar or "N/A"
        country = data.country or "N/A"
        if isinstance(country, list):
            country = country[0]

        return {
            "domain": domain,
            "creation_date": str(creation.date()) if creation else "N/A",
            "expiration_date": str(expiration.date()) if expiration else "N/A",
            "age_days": age_days,
            "registrar": registrar,
            "country": country,
            "is_new_domain": age_days is not None and age_days < 30,
            "is_recent_domain": age_days is not None and age_days < 180,
        }
