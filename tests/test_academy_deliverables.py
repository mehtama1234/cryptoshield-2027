"""End-to-End Verification for Coffee & Cream Academy Course, Whitepaper, Slide Deck & 2.5D Assets."""

from __future__ import annotations

import re
import threading
import urllib.request

from pathlib import Path
from cryptoshield.server import ACADEMY_DIR, create_server

BANNED_PLAIN_ENGLISH_TERMS = (
    "locksmith",
    "paint can",
    "lamp post",
    "postcard",
    "shredder",
    "skybridge",
    "doorway",
    "passport",
    "war-game",
    "fire drill",
    "kill-switch",
    "bleeding",
    "crown-jewel",
    "sci-fi",
    "hype",
    "mod 3329",
    "modulo",
    "polynomial",
    "gaussian",
    "syndrome",
    "preimage",
    "periodicity",
    "monotonic",
    "iw10",
    "mtu",
    "hndl",
    "paiq",
    "cbom",
    "sarif",
    "kms",
    "pki",
    "mtc",
    "cnsa",
    "ietf",
    "fips",
    "ml-kem",
    "ml-dsa",
    "slh-dsa",
    "hqc",
    "x25519",
    "sha3-256",
    "tls 1.3",
    "sidecar",
    "proxy",
    "stateless",
    "auto-probe",
    "passive tap",
    "diff proof",
    "refactoring",
    "webhook",
    "sandbox",
    "pull request",
    "pull-request",
    "pr bot",
    "regression",
    "c/rust",
    "assembly",
    "middleware",
    "firmware",
    "sdk",
    "constant-time",
    "symmetric",
    "elliptic",
    "hash-chained",
    "downgrade",
    "replay",
    "workload",
    "3-socket",
    "loopback",
    "sniffer",
    "speed bridge",
)


def _visible_plain_text(html_or_md: str) -> str:
    txt = re.sub(r"<style.*?</style>|<script.*?</script>", " ", html_or_md, flags=re.S | re.I)
    txt = re.sub(r'<span\s+class="tech-text">.*?</span>', " ", txt, flags=re.S | re.I)
    txt = re.sub(r"<[^>]+>", " ", txt)
    return txt.lower()


def test_academy_coffee_and_cream_design_guards():
    css = (ACADEMY_DIR / "coffee-cream.css").read_text(encoding="utf-8").lower()
    # Exact coffee & cream tokens from signal-desk-ui / premium-wow-design
    assert "#f3ede2" in css
    assert "#fbf7f0" in css
    assert "#3a2e26" in css
    assert "#9a4a22" in css
    # Law 3: Zero green anywhere
    for forbidden_green in ("#22c55e", "#16a34a", "#10b981", "#00ff00", "#166534", "#dcfce7"):
        assert forbidden_green not in css


def test_strict_zero_jargon_zero_analogy_audit_across_all_academy_files():
    """Audit visible default plain-English text across ALL decks, whitepapers, and markdown files."""
    violations = {}
    repo_root = ACADEMY_DIR.parent
    targets = [
        (fname, ACADEMY_DIR / fname)
        for fname in (
            "WHITEPAPER-FIRST-PRINCIPLES-2027.md",
            "index.html",
            "whitepaper.html",
            "course.html",
            "deck.html",
            "visionary-keynote.html",
            "investor-deck.html",
            "architecture-deck.html",
            "decks/1-1-faster-quantum-factoring.html",
            "decks/1-2-ai-math-shortcuts.html",
            "decks/1-3-compressed-2027-deadlines.html",
            "decks/2-1-noisy-linear-equations.html",
            "decks/2-2-deliberate-bit-flip-codes.html",
            "decks/2-3-one-way-fingerprints.html",
            "decks/3-1-packet-splits-and-firewalls.html",
            "decks/3-2-paired-fingerprint-tree-ids.html",
            "decks/3-3-equal-timing-verified-code.html",
            "decks/4-1-finding-hidden-vendor-software.html",
            "decks/4-2-code-updaters-and-network-wrappers.html",
            "decks/4-3-rescrambling-long-term-archives.html",
            "decks/5-1-policy-driven-instant-swapping.html",
            "decks/5-2-scheduled-emergency-switch-proof.html",
            "decks/5-3-group-chats-services-and-agents.html",
            "decks/6-1-cars-grids-and-medical-devices.html",
            "decks/6-2-bank-vaults-payment-cards-and-sims.html",
            "decks/6-3-satellites-telecom-and-high-delay-links.html",
            "decks/7-1-exposed-public-keys-on-ledgers.html",
            "decks/7-2-bank-settlement-without-bloat.html",
            "decks/7-3-privacy-proofs-without-primes.html",
            "decks/8-1-boot-locks-and-software-signing.html",
            "decks/8-2-ai-media-provenance-and-trust.html",
            "decks/8-3-conflicting-national-mandates.html",
            "decks/startup-landscape-2026.html",
        )
    ]
    for repo_md in (
        "README.md",
        "ARCHITECTURE.md",
        "SECURITY.md",
        "docs/north-star.md",
        "docs/market-and-research-2026.md",
        "docs/startup-landscape-2026.md",
        "docs/outlook-2027-2031-investor-community.md",
        "docs/deep-dives/1-1-faster-quantum-factoring.md",
        "docs/deep-dives/1-2-ai-math-shortcuts.md",
        "docs/deep-dives/1-3-compressed-2027-deadlines.md",
        "docs/deep-dives/2-1-noisy-linear-equations.md",
        "docs/deep-dives/2-2-deliberate-bit-flip-codes.md",
        "docs/deep-dives/2-3-one-way-fingerprints.md",
        "docs/deep-dives/3-1-packet-splits-and-firewalls.md",
        "docs/deep-dives/3-2-paired-fingerprint-tree-ids.md",
        "docs/deep-dives/3-3-equal-timing-verified-code.md",
        "docs/deep-dives/4-1-finding-hidden-vendor-software.md",
        "docs/deep-dives/4-2-code-updaters-and-network-wrappers.md",
        "docs/deep-dives/4-3-rescrambling-long-term-archives.md",
        "docs/deep-dives/5-1-policy-driven-instant-swapping.md",
        "docs/deep-dives/5-2-scheduled-emergency-switch-proof.md",
        "docs/deep-dives/5-3-group-chats-services-and-agents.md",
        "docs/deep-dives/6-1-cars-grids-and-medical-devices.md",
        "docs/deep-dives/6-2-bank-vaults-payment-cards-and-sims.md",
        "docs/deep-dives/6-3-satellites-telecom-and-high-delay-links.md",
        "docs/deep-dives/7-1-exposed-public-keys-on-ledgers.md",
        "docs/deep-dives/7-2-bank-settlement-without-bloat.md",
        "docs/deep-dives/7-3-privacy-proofs-without-primes.md",
        "docs/deep-dives/8-1-boot-locks-and-software-signing.md",
        "docs/deep-dives/8-2-ai-media-provenance-and-trust.md",
        "docs/deep-dives/8-3-conflicting-national-mandates.md",
        "examples/generated-reports/executive-readiness-report.md",
        "examples/generated-reports/certification-2027.md",
        "examples/generated-reports/pr-migration-summary.md",
    ):
        p = repo_root / repo_md
        if p.is_file():
            targets.append((repo_md, p))

    artifact_dir = Path(r"C:\Users\mehta\.gemini\antigravity\brain\a096748e-b080-478f-b440-3e7f8b745da6")
    for art_md in (
        "first_principles_deep_dive_2027.md",
        "pqc_sota_startups_atlas_2026.md",
        "cryptoshield_2027_north_star.md",
        "future_3_to_5_years_investor_community_2027_2031.md",
    ):
        p = artifact_dir / art_md
        if p.is_file():
            targets.append((f"artifact/{art_md}", p))

    for fname, path in targets:
        raw = path.read_text(encoding="utf-8")
        plain = _visible_plain_text(raw)
        hits = [
            term
            for term in BANNED_PLAIN_ENGLISH_TERMS
            if (re.search(r"\b" + re.escape(term) + r"\b", plain) if term == "sandbox" else term in plain)
        ]
        if hits:
            violations[fname] = hits
    assert not violations, f"Plain-English audit failed with jargon/analogy hits: {violations}"


def test_step_zero_worked_examples_and_svg_visual_density():
    """Verify every deliverable builds from Step 0 with worked arithmetic and custom SVG diagrams."""
    for fname in ("WHITEPAPER-FIRST-PRINCIPLES-2027.md", "whitepaper.html", "course.html", "deck.html"):
        raw = (ACADEMY_DIR / fname).read_text(encoding="utf-8")
        assert "15" in raw and ("3 × 5" in raw or "3 x 5" in raw), f"Missing 3x5=15 Step-0 example in {fname}"
        assert "2x + 3y = 13" in raw, f"Missing 2x + 3y = 13 worked example in {fname}"

    wp_html = (ACADEMY_DIR / "whitepaper.html").read_text(encoding="utf-8")
    course_html = (ACADEMY_DIR / "course.html").read_text(encoding="utf-8")
    deck_html = (ACADEMY_DIR / "deck.html").read_text(encoding="utf-8")

    assert wp_html.lower().count("<svg") >= 4, "whitepaper.html should include at least 4 custom SVG diagrams/charts"
    assert course_html.lower().count("<svg") >= 4, "course.html should include at least 4 custom SVG diagrams/icons"
    assert deck_html.lower().count("<svg") >= 4, "deck.html should include at least 4 custom SVG diagrams/charts"


def test_six_custom_25d_illustrations_present():
    assets = ACADEMY_DIR / "assets"
    expected = [
        "hero_dual_clock_vault.jpg",
        "public_wire_exchange.jpg",
        "lattice_city_grid.jpg",
        "merkle_tree_certificates.jpg",
        "hybrid_lock_bridge.jpg",
        "platform_five_pillars.jpg",
    ]
    for name in expected:
        p = assets / name
        assert p.is_file(), f"Missing 2.5D illustration: {name}"
        assert p.stat().st_size > 100_000


def test_academy_course_whitepaper_and_deck_served_over_http():
    wp_md = (ACADEMY_DIR / "WHITEPAPER-FIRST-PRINCIPLES-2027.md").read_text(encoding="utf-8")
    assert "Five Whys" in wp_md
    assert "897,864" in wp_md

    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        for page, marker in (
            ("/academy/index.html", "Eight Everyday Building Blocks"),
            ("/academy/course.html", "Module 1 of 6"),
            ("/academy/whitepaper.html", "How Internet Encryption Works"),
            ("/academy/deck.html", "Slide 1 / 14"),
            ("/academy/investor-deck.html", "Slide 1 / 10"),
            ("/academy/architecture-deck.html", "How CryptoShield 2027 Is"),
        ):
            with opener.open(f"{base}{page}") as resp:
                assert resp.status == 200
                body = resp.read().decode("utf-8")
                assert marker in body
                assert "coffee-cream.css" in body
                assert "platform_five_pillars.jpg" in body
                assert "public_wire_exchange.jpg" in body
                assert "Plain words" in body
                low = body.lower()
                for banned in ("paint can", "lamp post", "smudged postcard", "paper shredder", "locksmith", "sci-fi hype", "egg in one"):
                    assert banned not in low, f"Found banned analogy/cliche '{banned}' in {page}"

        with opener.open(f"{base}/academy/assets/hero_dual_clock_vault.jpg") as resp:
            assert resp.status == 200
            assert resp.headers.get("Content-Type") == "image/jpeg"
            assert len(resp.read()) > 100_000
    finally:
        srv.shutdown()
        srv.server_close()


def test_site_wide_zero_green_links_and_accessibility_guards():
    """Verify zero green across all HTML/CSS, zero broken local links/images, alt text, and focus rings."""
    repo_root = ACADEMY_DIR.parent
    forbidden_greens = ("#22c55e", "#16a34a", "#10b981", "#00ff00", "#166534", "#dcfce7", "#86efac")
    style_targets = [
        ACADEMY_DIR / "coffee-cream.css",
        ACADEMY_DIR / "index.html",
        ACADEMY_DIR / "course.html",
        ACADEMY_DIR / "whitepaper.html",
        ACADEMY_DIR / "deck.html",
        ACADEMY_DIR / "investor-deck.html",
        ACADEMY_DIR / "architecture-deck.html",
        ACADEMY_DIR / "decks" / "1-1-faster-quantum-factoring.html",
        ACADEMY_DIR / "decks" / "1-2-ai-math-shortcuts.html",
        ACADEMY_DIR / "decks" / "1-3-compressed-2027-deadlines.html",
        ACADEMY_DIR / "decks" / "2-1-noisy-linear-equations.html",
        ACADEMY_DIR / "decks" / "2-2-deliberate-bit-flip-codes.html",
        ACADEMY_DIR / "decks" / "2-3-one-way-fingerprints.html",
        repo_root / "web" / "index.html",
        repo_root / "cryptoshield" / "audit" / "html_report.py",
    ]
    for path in style_targets:
        low = path.read_text(encoding="utf-8").lower()
        for g in forbidden_greens:
            assert g not in low, f"Forbidden green {g} found in {path.name}"

    css = (ACADEMY_DIR / "coffee-cream.css").read_text(encoding="utf-8")
    assert ":focus-visible" in css
    assert ".page-wrap" in css
    defined_vars = set(re.findall(r"(--[a-z0-9-]+)\s*:", css))

    for page_name in ("index.html", "course.html", "whitepaper.html", "deck.html", "investor-deck.html", "architecture-deck.html"):
        html_text = (ACADEMY_DIR / page_name).read_text(encoding="utf-8")
        used_vars = set(re.findall(r"var\((--[a-z0-9-]+)\)", html_text))
        undefined_vars = sorted(used_vars - defined_vars)
        assert not undefined_vars, f"Undefined CSS variables in {page_name}: {undefined_vars}"
        # Every <img> must have a non-empty alt attribute and resolve to an existing file
        for img_tag in re.findall(r"<img\b[^>]*>", html_text, flags=re.I):
            alt_m = re.search(r'alt="([^"]+)"', img_tag)
            assert alt_m and alt_m.group(1).strip(), f"Missing alt text in {page_name}: {img_tag}"
            src_m = re.search(r'src="([^"]+)"', img_tag)
            assert src_m, f"Missing src in {page_name}: {img_tag}"
            src = src_m.group(1)
            if not src.startswith(("http://", "https://", "/")):
                assert (ACADEMY_DIR / src).is_file(), f"Broken image {src} in {page_name}"
        # Every local href must resolve
        for href in re.findall(r'href="([^"]+)"', html_text):
            if href.startswith(("http://", "https://", "#", "/", "mailto:")):
                continue
            assert (ACADEMY_DIR / href).is_file(), f"Broken link {href} in {page_name}"
