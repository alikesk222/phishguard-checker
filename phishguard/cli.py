import asyncio
import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import box

from .url_analyzer import URLAnalyzer
from .virustotal import VirusTotalChecker
from .whois_check import WhoisChecker
from .email_analyzer import EmailAnalyzer

console = Console(force_terminal=True)

BANNER = r"""
  ____  _     _     _     ____  _____  _   _    _    ____  ____
 |  _ \| |__ (_)___| |__ / ___||_   _|| | | |  / \  |  _ \|  _ \
 | |_) | '_ \| / __| '_ \| |  _  | |  | | | | / _ \ | |_) | | | |
 |  __/| | | | \__ \ | | | |_| | | |  | |_| |/ ___ \|  _ <| |_| |
 |_|   |_| |_|_|___/_| |_|\____| |_|   \___/_/     \_\_| \_\____/
"""


@click.group()
@click.version_option("1.0.0", prog_name="phishguard")
def cli():
    """PhishGuard - URL and email phishing detection toolkit."""
    pass


@cli.command()
@click.argument("url")
@click.option("--vt-key", "-k", envvar="VT_API_KEY", default=None,
              help="VirusTotal API key (or set VT_API_KEY env var)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output results as JSON")
@click.option("--no-whois", is_flag=True, default=False, help="Skip WHOIS domain age lookup")
@click.option("--no-redirect", is_flag=True, default=False, help="Skip redirect chain following")
def url(url, vt_key, as_json, no_whois, no_redirect):
    """Analyze a URL for phishing indicators.

    \b
    Examples:
      phishguard url https://example.com
      phishguard url http://suspicious-site.xyz -k YOUR_VT_KEY
      phishguard url https://bit.ly/abc123 --json
    """
    _print_banner()
    result = asyncio.run(_analyze_url(url, vt_key, no_whois, no_redirect))
    if as_json:
        click.echo(json.dumps(result, indent=2, default=str))


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.option("--vt-key", "-k", envvar="VT_API_KEY", default=None,
              help="VirusTotal API key (or set VT_API_KEY env var)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output results as JSON")
@click.option("--output", "-o", default=None, help="Save JSON results to file")
def batch(file, vt_key, as_json, output):
    """Analyze multiple URLs from a file (one per line).

    \b
    Examples:
      phishguard batch urls.txt
      phishguard batch urls.txt -k YOUR_VT_KEY -o results.json
    """
    _print_banner()
    urls = [line.strip() for line in Path(file).read_text().splitlines() if line.strip()]
    console.print(f"[cyan]Loaded [bold]{len(urls)}[/bold] URLs from {file}[/cyan]\n")
    results = asyncio.run(_analyze_batch(urls, vt_key))

    if output or as_json:
        out = json.dumps(results, indent=2, default=str)
        if output:
            Path(output).write_text(out)
            console.print(f"\n[green]Results saved to[/green] [bold]{output}[/bold]")
        if as_json:
            click.echo(out)


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.option("--vt-key", "-k", envvar="VT_API_KEY", default=None,
              help="VirusTotal API key (optional)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output results as JSON")
def email(file, vt_key, as_json):
    """Analyze an email file (.eml or plain text) for phishing indicators.

    \b
    Examples:
      phishguard email suspicious.eml
      phishguard email email.txt -k YOUR_VT_KEY
    """
    _print_banner()
    result = asyncio.run(_analyze_email(file, vt_key))
    if as_json:
        click.echo(json.dumps(result, indent=2, default=str))


def _print_banner():
    text = Text(BANNER, style="bold cyan")
    console.print(text)
    console.print(
        Panel.fit(
            "[bold white]Phishing Detection Toolkit[/bold white] - [dim]v1.0.0[/dim]",
            box=box.ASCII,
            border_style="cyan",
        )
    )
    console.print()


async def _analyze_url(target_url: str, vt_key, no_whois: bool, no_redirect: bool) -> dict:
    analyzer = URLAnalyzer(follow_redirects=not no_redirect)
    url_result = await analyzer.analyze(target_url)

    whois_result = None
    if not no_whois and url_result.get("domain"):
        checker = WhoisChecker()
        whois_result = await checker.check(url_result["domain"])

    vt_result = None
    if vt_key:
        vt = VirusTotalChecker(vt_key)
        vt_result = await vt.check_url(target_url)

    _print_url_report(target_url, url_result, whois_result, vt_result)

    return {
        "url": target_url,
        "url_analysis": url_result,
        "whois": whois_result,
        "virustotal": vt_result,
    }


async def _analyze_batch(urls: list, vt_key) -> list:
    results = []
    for i, u in enumerate(urls, 1):
        console.rule(f"[cyan]URL {i}/{len(urls)}[/cyan]")
        try:
            r = await _analyze_url(u, vt_key, no_whois=False, no_redirect=True)
            results.append(r)
        except Exception as e:
            console.print(f"[red]Error analyzing {u}: {e}[/red]")
            results.append({"url": u, "error": str(e)})
        console.print()
    return results


async def _analyze_email(file_path: str, vt_key) -> dict:
    analyzer = EmailAnalyzer()
    result = await analyzer.analyze(file_path, vt_key=vt_key)
    return result


def _print_url_report(url: str, url_result: dict, whois_result, vt_result):
    from rich.table import Table

    risk_score = url_result.get("risk_score", 0)
    verdict = _verdict(risk_score)
    verdict_color = _verdict_color(risk_score)

    console.print(Panel(
        f"[bold white]URL:[/bold white] {url}\n"
        f"[bold white]Verdict:[/bold white] [{verdict_color}][bold]{verdict}[/bold][/{verdict_color}]\n"
        f"[bold white]Risk Score:[/bold white] [{verdict_color}]{risk_score}/100[/{verdict_color}]",
        title="[bold cyan]PhishGuard Analysis[/bold cyan]",
        box=box.ASCII,
        border_style=verdict_color,
    ))

    # URL indicators table
    indicators = url_result.get("indicators", [])
    if indicators:
        t = Table(title="URL Indicators", box=box.ASCII, border_style="cyan", show_lines=True)
        t.add_column("Indicator", style="white")
        t.add_column("Severity", width=12)
        t.add_column("Details", style="dim")
        for ind in indicators:
            sev = ind.get("severity", "info")
            sev_color = {"high": "bold red", "medium": "yellow", "low": "green", "info": "dim"}.get(sev, "white")
            t.add_row(ind["name"], f"[{sev_color}]{sev.upper()}[/{sev_color}]", ind.get("detail", ""))
        console.print(t)

    # Redirect chain
    redirects = url_result.get("redirect_chain", [])
    if len(redirects) > 1:
        t2 = Table(title="Redirect Chain", box=box.ASCII, border_style="yellow", show_lines=True)
        t2.add_column("#", width=4, style="dim")
        t2.add_column("URL", style="white")
        for i, r in enumerate(redirects, 1):
            t2.add_row(str(i), r)
        console.print(t2)

    # WHOIS
    if whois_result:
        age_color = "red" if whois_result.get("age_days", 999) < 30 else \
                    "yellow" if whois_result.get("age_days", 999) < 180 else "green"
        console.print(Panel(
            f"[bold white]Domain:[/bold white] {whois_result.get('domain', 'N/A')}\n"
            f"[bold white]Registered:[/bold white] {whois_result.get('creation_date', 'N/A')}\n"
            f"[bold white]Domain Age:[/bold white] [{age_color}]{whois_result.get('age_days', 'N/A')} days[/{age_color}]\n"
            f"[bold white]Registrar:[/bold white] {whois_result.get('registrar', 'N/A')}\n"
            f"[bold white]Country:[/bold white] {whois_result.get('country', 'N/A')}",
            title="[bold cyan]WHOIS / Domain Age[/bold cyan]",
            box=box.ASCII,
            border_style=age_color,
        ))

    # VirusTotal
    if vt_result:
        malicious = vt_result.get("malicious", 0)
        total = vt_result.get("total_engines", 0)
        vt_color = "red" if malicious > 0 else "green"
        console.print(Panel(
            f"[bold white]Malicious:[/bold white] [{vt_color}]{malicious}[/{vt_color}] / {total} engines\n"
            f"[bold white]Suspicious:[/bold white] {vt_result.get('suspicious', 0)}\n"
            f"[bold white]Harmless:[/bold white] {vt_result.get('harmless', 0)}\n"
            f"[bold white]VT Link:[/bold white] {vt_result.get('permalink', 'N/A')}",
            title="[bold cyan]VirusTotal[/bold cyan]",
            box=box.ASCII,
            border_style=vt_color,
        ))


def _verdict(score: int) -> str:
    if score >= 70:
        return "PHISHING / MALICIOUS"
    if score >= 40:
        return "SUSPICIOUS"
    if score >= 15:
        return "LOW RISK"
    return "LIKELY SAFE"


def _verdict_color(score: int) -> str:
    if score >= 70:
        return "bold red"
    if score >= 40:
        return "yellow"
    if score >= 15:
        return "cyan"
    return "green"


def main():
    cli()


if __name__ == "__main__":
    main()
