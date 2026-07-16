import pytest

from phishguard.url_analyzer import URLAnalyzer


@pytest.mark.asyncio
async def test_flags_ip_address_url():
    analyzer = URLAnalyzer(follow_redirects=False)
    result = await analyzer.analyze("http://192.168.1.1/login")
    names = [i["name"] for i in result["indicators"]]
    assert "IP Address in URL" in names
    assert "No HTTPS" in names


@pytest.mark.asyncio
async def test_flags_suspicious_tld():
    analyzer = URLAnalyzer(follow_redirects=False)
    result = await analyzer.analyze("https://free-prize.xyz")
    names = [i["name"] for i in result["indicators"]]
    assert "Suspicious TLD" in names


@pytest.mark.asyncio
async def test_flags_url_shortener():
    analyzer = URLAnalyzer(follow_redirects=False)
    result = await analyzer.analyze("https://bit.ly/abc123")
    names = [i["name"] for i in result["indicators"]]
    assert "URL Shortener" in names


@pytest.mark.asyncio
async def test_clean_https_url_has_low_risk():
    analyzer = URLAnalyzer(follow_redirects=False)
    result = await analyzer.analyze("https://example.com/about")
    assert result["risk_score"] < 25
