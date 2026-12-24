# AGENTS.md — Agent-Ready Guide for `CryptoShield 2027`

This repository is organized so both human engineers and automated coding agents can understand, test, and safely extend every layer on Turn 1.

## 1. Repository Map
* `cryptoshield/crypto/` — Core encryption math (three independent families: noisy linear equations, bit-flip backup, one-way fingerprints), live network connections, compact paired-fingerprint tree server IDs, automatic internal server-ID issuer (`acme_mtc_server.py`), and fast processor-ready bridge (`native_bridge.py`).
* `cryptoshield/proxy/` — Zero-code network wrapper (`sidecar.py`), read-only live network listener (`traffic_sniffer.py`), and signed tool-call gateway (`pqc_rpc.py`).
* `cryptoshield/cbom/` — Code, settings, and binary certificate scanners (`scanner.py`, `pem_audit.py`, `portfolio.py`, `sarif.py`).
* `cryptoshield/remediate/` — Automatic code updaters (`ast_codemod.py`, `codemod.py`, `multilang.py`, `pr_orchestrator.py`, `pr_bot.py`).
* `cryptoshield/kms/` — Database key vault with batch archive re-wrapping (`vault.py`), 3-of-5 human split-key recovery (`threshold.py`), and 2-of-3 multi-person approvals (`quorum_sign.py`).
* `cryptoshield/supplychain/` — Signed software-build logs (`attest.py`) and crash-safe numbered device-software signing (`stateful_lms.py`).
* `cryptoshield/audit/` — 5-test attack checks (`adversarial.py`), 6-step emergency switch drill (`wargame.py`), scheduled continuous readiness proof (`continuous_assurance.py`), Coffee & Cream printable dossier (`html_report.py`), and 12-point live self-test (`doctor.py`).
* `cryptoshield/cli.py`, `cryptoshield/server.py`, `cryptoshield/openapi.py` — Command-line runner, HTTP server (`49` documented endpoints), and OpenAPI 3.1 schema.
* `academy/` — Sense-to-Silicon × Coffee & Cream zero-background web suite:
  - `index.html` (Start Here Landing Page + live 5-part backend console)
  - `course.html` (6-module interactive course)
  - `whitepaper.html` (printable Steps 0–6 editorial whitepaper)
  - `deck.html` (14-slide conference keynote deck)
  - `investor-deck.html` (10-slide investor, buyer & community deck)
  - `architecture-deck.html` (10-slide architecture, data structures & design patterns deck)
  - `coffee-cream.css` (shared Sense-to-Silicon × Coffee & Cream tokens)
  - `assets/*.jpg` (6 bespoke 2.5D architectural illustrations)
  - `house-kit/` (the house design kit, MIT, copied from the shared kit: tokens, components, drawing styles, served fonts)
  - `house-style.css` (this repo's layer on the kit: Coffee & Cream light palette, page layout; written partly by the build script)
  - `workbench.css` (the workbench page's styles on the kit)
  - `fonts/` (self-hosted Inter Tight, JetBrains Mono, IBM Plex Mono, IBM Plex Sans Condensed and Fraunces, SIL Open Font Licence; no page asks an outside server for a font)
* `docs/` — Plain-English strategy, 2026 research/28-company guide, and 2027–2031 investor & community roadmap (`north-star.md`, `market-and-research-2026.md`, `outlook-2027-2031-investor-community.md`).
* `examples/generated-reports/` — Sample generated audit outputs (readiness report, signed certificate, HTML dossier, CBOM, SARIF, SLSA, unified diff patch).
* `web/index.html` — Coffee & Cream 16-tab interactive engineering workbench.
* `tools/house_style/build.py` — Writes the house-style figures into `academy/index.html` and `web/index.html` and regenerates the sample report. Never edit the markup between `<!--HK:...-->` markers by hand; change the script and rerun it. `labels.txt` holds the evidence labels a figure may carry (Measured, Simulated, Planning estimate, Assumed, Not known; Illustrative for drawings only); `banned-terms.txt` is generated from the test's banned list. `tools/drawkit/` is the kit's drawing library (MIT).
* `cryptoshield/audit/house_figures.py` — The connection-size chart, built from a live run, shared by the report and the workbench.
* `tests/` — 128+ automated tests (including `test_academy_deliverables.py` guarding zero jargon, zero green, zero broken links, and zero undefined CSS variables).

## 2. Fast Verification Commands
```powershell
# Run full test suite (Pure Python 3.12, zero external packages needed)
pytest -q

# Run 12-point live production & academy self-test
python -m cryptoshield doctor

# Run strict zero-jargon, zero-green, CSS-var & broken-link guard across all docs & pages
pytest tests/test_academy_deliverables.py -v

# Start local interactive server (Landing Page at /academy/, Workbench at /)
python -m cryptoshield serve --port 8727
```

## 3. Non-Negotiable Quality Rules for Agents
1. **Zero external dependencies:** Keep core `cryptoshield/` strictly Pure Python 3.12 stdlib so any auditor or user can run it anywhere without pip installs.
2. **Design palette (Zero Green Anywhere):** Use Coffee & Cream (`#f3ede2` paper, `#fbf7f0` card, `#ece4d5` sand, `#3a2e26` espresso, `#e3b98f` warm oat) with rust (`#9a4a22`) used very occasionally for critical/conflict emphasis only. Never introduce green hex codes.
3. **Plain everyday language in all docs and `academy/` pages:** Zero analogies, zero clichés, zero unexplained insider terms. Put standard technical codes inside `<span class="tech-text">...</span>` only.
4. **Windows loopback safety:** Always use `urllib.request.build_opener(urllib.request.ProxyHandler({}))` in HTTP tests and clients so corporate/OS proxies never intercept `127.0.0.1`.
5. **Always verify before committing:** Run `pytest tests/test_academy_deliverables.py -v` and `python -m cryptoshield doctor` after any change.
