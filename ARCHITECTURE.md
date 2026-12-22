# ARCHITECTURE.md — How CryptoShield 2027 Is Built Inside

**Simple Everyday Language • Zero Assumed Background • Zero Analogies • Zero Clichés • Zero Unexplained Jargon**

---

## 1. Big-Picture Four-Layer Architecture

Every part of `CryptoShield 2027` sits in one of four clean layers. Each layer only talks to the layer directly below it, so you can swap any math method or storage layer without rewriting the rest of the system:

```mermaid
flowchart TB
    L4["Layer 4: Human & Automated Interfaces<br/>Coffee & Cream Landing Page, Course, Whitepaper, 3 Slide Decks, Workbench & 49 HTTP Endpoints"]
    L3["Layer 3: Scanning, Automatic Repair & Proof<br/>Code Scanner, Automatic Code Updater, 6-Step Emergency Switch, Scheduled Signed Proof & 12-Point Self-Test"]
    L2["Layer 2: Live Network & Identity Systems<br/>Dual-Method Connections, Paired-Fingerprint Tree Server IDs (-96.7%), Zero-Code Wrapper & Read-Only Listener"]
    L1["Layer 1: Three Independent Math Families<br/>Noisy Linear Equations + Bit-Flip Backup + One-Way 32-Byte Fingerprints + Fast Processor-Ready Option"]

    L4 --> L3
    L3 --> L2
    L2 --> L1
```

---

## 2. Six Core System Design Decisions (And Why Each One Matters)

### Decision 1: Easy-to-Inspect Reference Math + Optional Fast Machine Code
* **Why:** Writing the math from scratch in pure Python with zero outside packages means any auditor, student, or regulator can read every single line and verify the exact byte counts with zero hidden dependencies. When a busy server needs 100× higher speed, the **Fast Math Engine** automatically detects installed processor-ready libraries and checks that both versions produce identical answers and take equal time on valid vs. tampered inputs.

### Decision 2: Policy-Driven Swapping Instead of Hardcoded Math
* **Why:** Hardcoding one math method into thousands of files is the exact reason companies face a 12-month crisis before December 31, 2027. Every connection and vault in `CryptoShield 2027` reads an active policy setting (`agility/policy.py`). If an AI or quantum computer weakens any method tomorrow, changing one policy setting disables it immediately across the system.

### Decision 3: Paired-Fingerprint Trees for Internal Server IDs
* **Why:** Signing three linked server IDs with larger new-math signatures swells a connection to **19,239 bytes**, overflowing the **14,600-byte** first network burst. Instead, we group internal server IDs into a binary tree of paired 32-byte fingerprints, sign **only the single top fingerprint once**, and send each server's tiny neighbor path (**476 bytes — 96.7% smaller** than a 14,436-byte 3-file chain; **4,909 bytes** total live connection — **74.5% smaller**).

### Decision 4: Write-Ahead Counter Locking for Numbered Device Signing
* **Why:** Numbered one-time fingerprint lists (used for 20-year satellites and power-grid devices) lose all security if a server crashes, restores yesterday's backup, and reuses the same counter number twice. Our signer writes the next counter number to permanent disk **and** checks an external counter *before* creating a signature—refusing to sign if the two counters ever disagree.

### Decision 5: Separate Test-Folder Editing Before Touching Live Code
* **Why:** Developers distrust automated tools that edit production files blindly. Our **Automatic Code Updater** copies code into an isolated temporary folder, applies syntax-aware upgrades, re-scans to confirm `0/100 → 100/100` readiness, signs the exact change file, and hands a clean human-reviewable update back without modifying the original folder until approved.

### Decision 6: Append-Only Fingerprint-Linked Proof Logs
* **Why:** A plain database table can be quietly edited later to hide a failed security test. Every entry in our key-vault log and scheduled readiness ledger includes the **32-byte one-way fingerprint of the previous entry** plus a digital signature. Changing even one character in an older row breaks every fingerprint after it and is detected immediately.

---

## 3. Exact Data Structures & Byte Sizes

| Data Structure | Exact Measured Size | Why That Size Matters |
| :--- | :--- | :--- |
| **Older Number-Curve Public Key** | `32 bytes` | Fast and tiny, but vulnerable to quantum repeat-cycle math and AI shortcuts. |
| **Noisy-Equation Public Key** | `1,184 bytes` (standard) / `1,568 bytes` (high) | 37× larger than older keys; pushes combined greetings near the 1,500-byte packet limit. |
| **Noisy-Equation Digital Signature** | `2,420 bytes` | 38× larger than older 64-byte signatures; causes 3-certificate chains to reach 14,436–19,239 bytes. |
| **Bit-Flip Backup Public Key / Ciphertext** | `704 bytes` / `1,344 bytes` | Completely unrelated binary math family kept ready if noisy equations are ever weakened. |
| **Compact Paired-Fingerprint Tree Server ID** | `476 bytes` JSON (`209 bytes` binary) | **96.7% smaller** than a 3-certificate chain; fits full connection inside 4,909 bytes (`<= 14,600 B`). |
| **One-Way Fingerprint (Hash)** | `32 bytes` | Changing 1 comma in a 500-page book scrambles all 32 bytes; reversing requires $2^{256}$ guesses. |

---

## 4. Visual Architecture Deck
For the complete 10-slide visual walkthrough with handcrafted SVG diagrams of all four layers, data structures, design patterns, and live packet flows, open [academy/architecture-deck.html](academy/architecture-deck.html) (`http://127.0.0.1:8727/academy/architecture-deck.html`).
