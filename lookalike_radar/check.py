"""Check which lookalike domains are actually registered, live and mail-capable.

For each candidate we observe facts that matter for phishing triage:
  * resolves   - has an A record -> real infrastructure exists
  * has_mx     - has MX records   -> can receive mail (credential phishing / BEC)
  * http_status/title - a live web server and its page title

From those facts we compute a transparent 0-10 risk score. The score is a
triage aid, not a verdict: a high score means "look at this now", not
"this is malicious". Observed facts are always reported alongside the score.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict

try:
    import dns.resolver  # type: ignore
    _HAVE_DNS = True
except ImportError:  # degrade gracefully; MX checks become unavailable
    _HAVE_DNS = False

try:
    import requests  # type: ignore
    _HAVE_REQUESTS = True
except ImportError:
    _HAVE_REQUESTS = False

# "Near-miss" families look almost identical to the real brand -> extra weight.
_HIGH_SIMILARITY = {"homoglyph", "transposition", "replacement", "tld-swap"}


@dataclass
class Finding:
    domain: str
    kind: str
    resolves: bool = False
    ip: str | None = None
    has_mx: bool = False
    http_status: int | None = None
    title: str | None = None
    risk: int = 0
    band: str = "LOW"

    def as_dict(self) -> dict:
        return asdict(self)


def _resolve_a(domain: str, timeout: float) -> str | None:
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyname(domain)
    except (socket.gaierror, socket.timeout, OSError):
        return None


def _has_mx(domain: str, timeout: float) -> bool:
    if not _HAVE_DNS:
        return False
    resolver = dns.resolver.Resolver()
    resolver.lifetime = resolver.timeout = timeout
    try:
        return len(resolver.resolve(domain, "MX")) > 0
    except Exception:
        return False


def _http_probe(domain: str, timeout: float) -> tuple[int | None, str | None]:
    if not _HAVE_REQUESTS:
        return None, None
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", timeout=timeout,
                             allow_redirects=True,
                             headers={"User-Agent": "lookalike-radar/0.1"})
            title = None
            if "text/html" in r.headers.get("Content-Type", ""):
                lower = r.text.lower()
                if "<title" in lower:
                    start = lower.index("<title")
                    start = r.text.index(">", start) + 1
                    end = lower.index("</title>", start)
                    title = r.text[start:end].strip()[:120]
            return r.status_code, title
        except Exception:
            continue
    return None, None


def _score(f: Finding) -> tuple[int, str]:
    score = 0
    if f.resolves:
        score += 2                       # live infrastructure exists
    if f.has_mx:
        score += 3                       # can harvest credentials via email / BEC
    if f.http_status and f.http_status < 400:
        score += 2                       # a web server is actually answering
    if f.kind in _HIGH_SIMILARITY:
        score += 1                       # visually close to the real brand
    if f.resolves and f.has_mx and f.http_status and f.http_status < 400:
        score += 2                       # the full phishing kit: web + mail + DNS
    score = min(score, 10)
    band = "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    return score, band


def check_one(candidate: dict, *, timeout: float = 3.0, http: bool = True) -> Finding:
    f = Finding(domain=candidate["domain"], kind=candidate["kind"])
    f.ip = _resolve_a(f.domain, timeout)
    f.resolves = f.ip is not None
    if f.resolves:
        f.has_mx = _has_mx(f.domain, timeout)
        if http:
            f.http_status, f.title = _http_probe(f.domain, timeout)
    f.risk, f.band = _score(f)
    return f


def check_many(candidates: list[dict], *, timeout: float = 3.0,
               workers: int = 40, http: bool = True,
               progress=None) -> list[Finding]:
    """Check candidates concurrently; return findings sorted by risk (desc)."""
    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(check_one, c, timeout=timeout, http=http)
                   for c in candidates]
        for i, fut in enumerate(futures, 1):
            findings.append(fut.result())
            if progress:
                progress(i, len(futures))
    findings.sort(key=lambda x: (x.risk, x.resolves, x.has_mx), reverse=True)
    return findings
