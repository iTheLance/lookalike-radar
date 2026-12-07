"""Generate lookalike / typosquat variants of a domain.

Given ``example.com`` this produces plausible domains an attacker might register
to impersonate it: character typos, keyboard slips, homoglyphs, hyphenations,
TLD swaps and a few common phishing combosquats (``secure-example.com``).

The goal is recall with sane volume: enough candidates to catch real abuse,
few enough to resolve in seconds. Prior art: dnstwist, urlcrazy. This is a
clean-room, dependency-light implementation written for readability.
"""
from __future__ import annotations

import itertools

# QWERTY horizontal neighbours — a fat-finger lands on an adjacent key.
_KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh",
    "u": "yij", "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "awdz",
    "d": "serfc", "f": "drtgv", "g": "ftyhb", "h": "gyujn", "j": "huikm",
    "k": "jiol", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv",
    "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}

# Visually confusable substitutions (single char -> replacements, some multi-char).
_HOMOGLYPHS = {
    "a": ["4", "@"], "b": ["d", "lb"], "c": ["("], "d": ["cl", "b"],
    "e": ["3"], "g": ["9", "q"], "i": ["1", "l", "!"], "l": ["1", "i", "|"],
    "m": ["rn", "nn"], "n": ["m"], "o": ["0"], "q": ["g"], "s": ["5", "$"],
    "t": ["7"], "u": ["v"], "v": ["u"], "w": ["vv"], "z": ["2"],
}

# TLDs attackers reach for when the real brand is a .com (plus local Nigerian ones).
_COMMON_TLDS = [
    "com", "net", "org", "co", "io", "info", "online", "site", "app",
    "ng", "com.ng", "africa", "live", "support", "security",
]

# Combosquat tokens — words bolted on to look official.
_PREFIXES = ["secure", "login", "account", "verify", "my", "online", "web", "portal"]
_SUFFIXES = ["secure", "login", "verify", "support", "help", "online", "account"]


def split_domain(domain: str) -> tuple[str, str]:
    """Split ``sub.example.com`` into its registrable label and the rest of the TLD.

    Handles the common two-level public suffixes we care about (``co.uk``,
    ``com.ng``). Not a full Public Suffix List — documented as a limitation.
    """
    domain = domain.strip().lower().lstrip("https://").lstrip("http://").split("/")[0]
    parts = domain.split(".")
    two_level = {"co.uk", "com.ng", "org.ng", "gov.ng", "com.au", "co.za"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_level:
        return parts[-3], ".".join(parts[-2:])
    return parts[-2], parts[-1]


def _omission(name: str):
    for i in range(len(name)):
        yield name[:i] + name[i + 1:]


def _repetition(name: str):
    for i, ch in enumerate(name):
        yield name[:i] + ch + name[i:]


def _transposition(name: str):
    for i in range(len(name) - 1):
        yield name[:i] + name[i + 1] + name[i] + name[i + 2:]


def _replacement(name: str):
    for i, ch in enumerate(name):
        for neighbour in _KEYBOARD.get(ch, ""):
            yield name[:i] + neighbour + name[i + 1:]


def _insertion(name: str):
    for i, ch in enumerate(name):
        for neighbour in _KEYBOARD.get(ch, ""):
            yield name[:i] + neighbour + name[i:]
            yield name[:i + 1] + neighbour + name[i + 1:]


def _homoglyph(name: str):
    for i, ch in enumerate(name):
        for repl in _HOMOGLYPHS.get(ch, []):
            yield name[:i] + repl + name[i + 1:]


def _hyphenation(name: str):
    for i in range(1, len(name)):
        yield name[:i] + "-" + name[i:]


def generate(domain: str, *, include_combosquat: bool = True) -> list[dict]:
    """Return a de-duplicated list of ``{"domain", "kind"}`` lookalikes.

    The original domain itself is excluded.
    """
    name, tld = split_domain(domain)
    original = f"{name}.{tld}"
    seen: dict[str, str] = {}

    def add(candidate_name: str, kind: str, candidate_tld: str = tld):
        cand = f"{candidate_name}.{candidate_tld}"
        if cand == original or not candidate_name:
            return
        seen.setdefault(cand, kind)

    generators = {
        "omission": _omission, "repetition": _repetition,
        "transposition": _transposition, "replacement": _replacement,
        "insertion": _insertion, "homoglyph": _homoglyph,
        "hyphenation": _hyphenation,
    }
    for kind, gen in generators.items():
        for variant in gen(name):
            add(variant, kind)

    # Same name, different TLD — the single most common real-world typosquat.
    for alt in _COMMON_TLDS:
        if alt != tld:
            add(name, "tld-swap", alt)

    if include_combosquat:
        for pre in _PREFIXES:
            add(f"{pre}-{name}", "combosquat")
            add(f"{pre}{name}", "combosquat")
        for suf in _SUFFIXES:
            add(f"{name}-{suf}", "combosquat")

    return [{"domain": d, "kind": k} for d, k in sorted(seen.items())]


if __name__ == "__main__":  # quick manual check
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    results = generate(target)
    print(f"{len(results)} candidates for {target}")
    for r in results[:20]:
        print(f"  {r['domain']:<35} {r['kind']}")
