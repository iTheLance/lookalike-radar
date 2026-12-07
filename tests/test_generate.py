"""Unit tests for the lookalike generator (no network required)."""
from lookalike_radar.generate import generate, split_domain


def test_split_domain_simple():
    assert split_domain("example.com") == ("example", "com")


def test_split_domain_two_level_suffix():
    assert split_domain("gtbank.com.ng") == ("gtbank", "com.ng")


def test_split_domain_strips_scheme_and_path():
    assert split_domain("https://example.com/login") == ("example", "com")


def test_generate_excludes_original():
    domains = {c["domain"] for c in generate("example.com")}
    assert "example.com" not in domains


def test_generate_is_deduplicated():
    results = generate("example.com")
    domains = [c["domain"] for c in results]
    assert len(domains) == len(set(domains))


def test_generate_includes_tld_swap():
    domains = {c["domain"] for c in generate("example.com")}
    assert "example.net" in domains
    assert "example.com.ng" in domains


def test_generate_includes_homoglyph():
    # 'o' -> '0' on the second char of "google"
    domains = {c["domain"] for c in generate("google.com")}
    assert "g00gle.com" in domains or "go0gle.com" in domains


def test_combosquat_toggle():
    with_combo = {c["domain"] for c in generate("example.com", include_combosquat=True)}
    without = {c["domain"] for c in generate("example.com", include_combosquat=False)}
    assert "secure-example.com" in with_combo
    assert "secure-example.com" not in without


def test_every_candidate_has_kind():
    for c in generate("example.com"):
        assert c["kind"] and c["domain"]
