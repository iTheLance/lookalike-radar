# lookalike-radar

**Find the registered, live, mail-capable lookalikes of a domain — before an attacker uses one against your brand.**

Phishing against a bank or fintech usually starts with a domain: `paypa1.com`, `secure-paypal.com`, `paypal.com.ng`. By the time a malicious link reaches a victim, the lookalike has often been registered for weeks. This tool works the other way round — you give it the domain you want to protect, and it hunts the lookalikes *first*: generating the variants an attacker would pick, then checking which ones actually exist, resolve, and can send or receive mail.

I built it from the CTI desk, where mapping attacker infrastructure around a brand is a weekly job. It pairs with my [phishing-url-detector](https://github.com/iTheLance/phishing-url-detector): that project *scores a URL you already have*; this one *finds the domains worth scoring in the first place*.

---

## What it does

1. **Generate** — produce plausible lookalikes of `example.com` using eight families of attack: character omission, repetition, transposition, keyboard-adjacent replacement and insertion, homoglyphs (`o→0`, `m→rn`), hyphenation, TLD swaps, and common combosquats (`secure-example.com`).
2. **Check** — for each candidate, concurrently observe the facts that matter for triage:
   - **resolves** — has an A record → real infrastructure exists
   - **has_mx** — has MX records → can receive mail (credential phishing / BEC)
   - **http_status / title** — a live web server is answering, and its page title
3. **Score & rank** — turn those facts into a transparent 0–10 risk score and sort the worst first.

## Install

```bash
git clone https://github.com/iTheLance/lookalike-radar
cd lookalike-radar
pip install -r requirements.txt   # dnspython + requests
```

Python 3.10+. The tool degrades gracefully: without `dnspython` it skips MX checks, without `requests` it skips HTTP — DNS resolution still works with the standard library alone.

## Usage

```bash
# Full scan (DNS + MX + HTTP), ranked worst-first
python -m lookalike_radar paypal.com

# Fast pass — DNS + MX only, no web probing
python -m lookalike_radar yourbank.com --no-http

# Only show domains that actually exist, and save the full result
python -m lookalike_radar yourbank.com --registered-only --out report.csv

# JSON for piping into other tooling
python -m lookalike_radar yourbank.com --out report.json --format json
```

Key flags: `--registered-only`, `--no-http`, `--no-combosquat`, `--timeout`, `--workers`, `--limit`.

## How the score works

The score is a **triage aid, not a verdict** — a high number means *"look at this now"*, not *"this is malicious"*. Observed facts are always reported next to it.

| Signal | Points | Why it matters |
|---|---|---|
| Resolves (A record) | +2 | Someone built live infrastructure on it |
| Has MX records | +3 | It can harvest credentials by email / run BEC |
| Live web server (HTTP < 400) | +2 | A page is actually being served |
| Visually close variant (homoglyph, transposition, replacement, TLD swap) | +1 | Harder for a human to spot |
| Full kit (web **+** mail **+** DNS together) | +2 | The complete phishing setup |

Bands: **HIGH ≥ 7**, **MEDIUM ≥ 4**, **LOW** otherwise.

## Sample run

A scan of `paypal.com` (a well-defended brand, so most hits are protective registrations or sinkholes — exactly what the score is meant to help you sort):

```
RISK  BAND    DOMAIN                IP               MX   HTTP  TYPE
10    HIGH    a****l.com            104.21.x.x       yes  200   replacement
10    HIGH    paypal.org           198.185.x.x      yes  200   tld-swap
10    HIGH    payp*a.com           185.158.x.x      yes  200   transposition
 9    HIGH    pa**l.com            216.198.x.x      yes  200   omission
 5    MEDIUM  q*****l.com          172.67.x.x       yes   -    insertion
--------------------------------------------------------------------------
Summary: 104 checked | 18 registered | 12 mail-capable | 10 HIGH risk
```

Out of 104 generated lookalikes, 18 were registered and 12 could receive mail — the kind of shortlist a brand-protection analyst actually wants on a Monday morning. (Full output in [`examples/`](examples/); exact results change as domains come and go.)

## How it's built

```
lookalike_radar/
  generate.py   # the eight lookalike families — clean-room, no deps
  check.py      # concurrent DNS / MX / HTTP checks + the scoring model
  cli.py        # argument parsing, ranked table, CSV/JSON export
```

The generator is intentionally dependency-free and readable; the checker uses a thread pool so a full 100-candidate scan finishes in seconds.

## Limitations (read these)

- **TLD splitting isn't a full Public Suffix List** — it handles common two-level suffixes (`co.uk`, `com.ng`) but not every edge case.
- **No WHOIS/age by default** — registration age is a strong signal, but WHOIS is rate-limited and inconsistent, so it's deliberately left out of the core.
- **DNS-based liveness** — a domain with no A record may still be parked or weaponised later; absence of a signal isn't absence of risk.
- **The homoglyph set is representative, not exhaustive** — it covers the common Latin confusables, not the full Unicode IDN space.
- **The score is a heuristic for triage**, tuned by hand, not a trained classifier. It is meant to order your work, not to make decisions for you.

## Ethical use

This is a **defensive** tool. Use it on domains you own or are authorised to protect. It performs only read-only DNS lookups and ordinary HTTP GETs — the same traffic a browser makes — and registers nothing. Don't use it to build target lists.

## Roadmap

- WHOIS registration age as a scoring signal
- TLS certificate SAN / issuer comparison against the real brand
- Feed live candidates into [phishing-url-detector](https://github.com/iTheLance/phishing-url-detector) for content-level scoring
- Continuous monitoring mode with diff alerts

## License

MIT © AbdulAzeez Abiola AbdulHakeem ([iTheLance](https://github.com/iTheLance)) · [Medium](https://ithelance.medium.com)
