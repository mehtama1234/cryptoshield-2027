# Contributing to CryptoShield 2027

We welcome contributions from human engineers, educators, and automated coding agents.

## Before You Edit
1. Read [AGENTS.md](AGENTS.md) for exact folder ownership and non-negotiable project rules.
2. Read [ARCHITECTURE.md](ARCHITECTURE.md) to understand the four clean system layers.

## Non-Negotiable Contribution Rules
1. **Zero External Core Dependencies:** All code inside `cryptoshield/` must run on standard Python 3.12 without extra package installs.
2. **Plain Everyday Language in All Docs & Academy Pages:** No analogies, no clichés, and no unexplained insider terms in default visible prose.
3. **Coffee & Cream Visual Standard (Zero Green Anywhere):** All web UI, SVG charts, and printable reports use warm paper (`#f3ede2`), alabaster cream (`#fbf7f0`), sand (`#ece4d5`), espresso (`#3a2e26`), warm oat (`#e3b98f`), and very occasional rust (`#9a4a22`).
4. **Every Change Must Pass All Automated Gates:**
   ```powershell
   pytest -q
   python -m cryptoshield doctor
   ```

## High-Value Community Tracks
* New language upgrade rules in `cryptoshield/remediate/`
* New firewall packet-split profiles in `cryptoshield/proxy/traffic_sniffer.py`
* Translated editions of the Step-0 course and whitepaper in `academy/`
