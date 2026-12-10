# lookalike-radar

**Find the registered, live, mail-capable lookalikes of a domain before an attacker turns one against your brand.**

Phishing against a bank or a fintech almost always starts with a domain: `paypa1.com`, `secure-paypal.com`, `paypal.com.ng`. And by the time one of those links actually lands in front of a victim, the lookalike has usually been sitting registered for weeks. This tool runs the problem backwards. You hand it the domain you want to protect, and it goes hunting the lookalikes *first*. It generates the variants an attacker would reach for, then checks which ones actually exist, resolve, and can send or receive mail.

I built it off the CTI desk, where mapping the infrastructure around a brand is a weekly job. It pairs with my [phishing-url-detector](https://github.com/iTheLance/phishing-url-detector): that project scores a URL you already have. This one finds the domains worth scoring in the first place.

---

## What it does

1. **Generate.** Produce plausible lookalikes of `example.com` from eight families of attack: character omission, repetition, transposition, keyboard-adjacent replacement and insertion, homoglyphs (`o→0`, `m→rn`), hyphenation, TLD swaps, and the common combosquats like `secure-example.com`.
2. **Check.** For each candidate, go and observe the facts that actually matter for triage, all at once:
   - **resolves**: has an A record, so real infrastructure exists
   - **has_mx**: has MX records, so it can receive mail (credential phishing, BEC)
   - **http_status / title**: a live web server is answering, and what its page title says
3. **Score and rank.** Turn those facts into a plain 0-to-10 risk score and push the worst ones to the top.

## Install

```bash
git clone https://github.com/iTheLance/lookalike-radar
cd lookalike-radar
pip install -r requirements.txt   # dnspython + requests
```

Python 3.10+. It degrades gracefully. Without `dnspython` it skips the MX checks, without `requests` it skips HTTP, and DNS resolution still works on the standard library alone.

## Usage

```bash
# Full scan (DNS + MX + HTTP), ranked worst-first
python -m lookalike_radar paypal.com

# Fast pass, DNS + MX only, no web probing
python -m lookalike_radar yourbank.com --no-http

# Only show domains that actually exist, and save the full result
python -m lookalike_radar yourbank.com --registered-only --out report.csv

# JSON for piping into other tooling
python -m lookalike_radar yourbank.com --out report.json --format json
```

Key flags: `--registered-only`, `--no-http`, `--no-combosquat`, `--timeout`, `--workers`, `--limit`.

## How the score works

Treat the score as a **triage aid, not a verdict.** A high number means "look at this one now", not "this is malicious". The observed facts always sit right next to it so you can check its working.

| Signal | Points | Why it matters |
|---|---|---|
| Resolves (A record) | +2 | Someone built live infrastructure on it |
| Has MX records | +3 | It can harvest credentials by email or run BEC |
| Live web server (HTTP < 400) | +2 | A page is actually being served |
| Visually close variant (homoglyph, transposition, replacement, TLD swap) | +1 | Harder for a human to spot |
| Full kit (web and mail and DNS together) | +2 | The complete phishing setup |

Bands: **HIGH ≥ 7**, **MEDIUM ≥ 4**, **LOW** otherwise.

## Sample run

Here's a scan of `paypal.com`. It's a very well-defended brand, so most of the hits are protective registrations or sinkholes, which is exactly the kind of mess the score is meant to help you sort through:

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

Out of 104 generated lookalikes, 18 were registered and 12 could receive mail. That's the kind of shortlist a brand-protection analyst actually wants in front of them on a Monday morning. (Full output lives in [`examples/`](examples/), and the exact results shift as domains come and go.)

## How it's built

```
lookalike_radar/
  generate.py   # the eight lookalike families, clean-room, no deps
  check.py      # concurrent DNS / MX / HTTP checks + the scoring model
  cli.py        # argument parsing, ranked table, CSV/JSON export
```

The generator is deliberately dependency-free and easy to read. The checker runs on a thread pool, so a full 100-candidate scan finishes in seconds.

## Limitations (read these)

- **TLD splitting isn't a full Public Suffix List.** It handles the common two-level suffixes like `co.uk` and `com.ng`, not every edge case out there.
- **No WHOIS or age by default.** Registration age is a strong signal, but WHOIS is rate-limited and flaky, so I left it out of the core on purpose.
- **Liveness is DNS-based.** A domain with no A record might still be parked, or weaponised next week. No signal now isn't the same as no risk.
- **The homoglyph set is representative, not exhaustive.** It covers the common Latin confusables, not the whole Unicode IDN space.
- **The score is a hand-tuned heuristic, not a trained classifier.** It's there to order your work, not to make the call for you.

## Ethical use

This is a **defensive** tool. Point it at domains you own or are authorised to protect. All it does is read-only DNS lookups and ordinary HTTP GETs, the same traffic a browser makes, and it registers nothing. Don't go using it to build target lists.

## Roadmap

- WHOIS registration age as a scoring signal
- TLS certificate SAN and issuer comparison against the real brand
- Feed live candidates into [phishing-url-detector](https://github.com/iTheLance/phishing-url-detector) for content-level scoring
- Continuous monitoring mode with diff alerts

## License

MIT © AbdulAzeez Abiola AbdulHakeem ([iTheLance](https://github.com/iTheLance)) · [Medium](https://ithelance.medium.com)
