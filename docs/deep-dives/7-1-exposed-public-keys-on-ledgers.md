# Deep Dive 7.1: Exposed Public Keys on Permanent Public Ledgers — Why Nobody Can Quietly Patch 6 Million Bitcoin

> **Zero-Background Guide:** You do not need any background in cryptocurrencies, wallets, or blockchains to read this document. Every concept starts from one rule: on a public ledger, nobody owns a master reset button—every account holder must move their own funds before old curve math breaks.

---

## Step 0: Why a Public Ledger Is Completely Different From a Bank Website

When your bank upgrades its website encryption, you do not have to do anything—the bank swaps its server software overnight and your account stays safe.

Public digital ledgers (such as Bitcoin and Ethereum) work in the exact opposite way:
- Every coin is locked by a **public key** and can only be spent by whoever holds the matching **private key**.
- On older account formats—or any account that has ever sent a payment—the **raw public key is written permanently on the public ledger** for anyone on Earth to copy.
- Nobody can quietly swap the lock on someone else's coins. If a future quantum computer computes the private key from an exposed public key, it can drain the account immediately.

---

## 1. Why Roughly 30% of Bitcoin and Over Half of Ethereum Sit Permanently Exposed

### Five Direct Causes: Reused Addresses, Lost Early Keys, and No Master Reset Switch

1. **Why are ~6 million Bitcoin (~30% of supply) already exposed on the public ledger?**
   Two reasons: early 2009–2010 coins (including an estimated **1.1 million coins** tied to creator Satoshi Nakamoto across ~22,000 early accounts) put the raw public key directly into the address, and millions of later users reused the same address after spending from it—publishing their raw public key permanently.
2. **Why is over 50%–65% of Ethereum exposed the exact same way?**
   Because Ethereum uses reusable accounts rather than one-time addresses. The very first time an account sends a transaction, its public key becomes visible forever on the public chain.
3. **Why can't developers just push a software update to protect everyone's old coins automatically?**
   Because changing the lock requires proving you own the old private key and moving the funds into a new quantum-safe account. Neither Bitcoin developers nor the Ethereum Foundation hold your private key.
4. **What happens to lost, abandoned, or deceased owners' coins (like the 1.1 million early coins)?**
   If an owner lost their backup phrase 12 years ago, they can **never** move those coins to a quantum-safe address. That creates an unprecedented multi-billion-dollar dilemma: leave them alone and let the first quantum attacker steal and dump them onto global markets, or pass a network rule freezing old un-migrated accounts before a quantum machine arrives.
5. **Why does freezing un-migrated coins split the community down the middle?**
   Because freezing valid old accounts breaks the core promise of censorship-resistant property rights—yet leaving 1.1 million exposed coins open creates a catastrophic bounty for the first quantum computer.

---

## 2. How Bitcoin (`BIP-360` / `BIP-361`) and Ethereum (2029 Roadmap) Are Responding (2025–2026)

| Ledger | Exposed Supply | Active Migration Plan | Target Window & Hardest Debate |
| :--- | :---: | :--- | :--- |
| **Bitcoin** | ~30% (~6M BTC, incl. ~1.1M early P2PK coins) | **`BIP-360` (Pay-to-Tree-Root):** Adds a new quantum-safe destination removing vulnerable curve key paths.<br/>**`BIP-361` (Draft):** Proposes a hard cutoff sunsetting legacy curve signatures. | Multi-year rollout; intense debate over freezing vs. leaving unmoved legacy coins open. |
| **Ethereum** | ~50%–65% of active accounts + validator keys | **2029 Core Roadmap:** Programmable smart accounts (`EIP-8141`) let users switch to one-way fingerprint signatures (`leanXMSS` / `leanSPHINCS`), while consensus upgrades replace vulnerable validator pairings. | Dedicated post-quantum engineering team targeting 2029 completion across accounts and validators. |

---

## 3. Why Transaction Size Limits Turn Migration Into a Traffic Jam (2027–2031)

1. **40× larger signatures shrink block capacity:** Moving millions of accounts from `64`-byte signatures to `2,420+`-byte quantum-safe signatures fills every block far faster—requiring months of steady migration well before any emergency.
2. **Cold storage and institutional custody delays:** Exchanges, pension funds, and hardware-wallet makers must upgrade offline signing devices and coordinate multi-signature approvals across thousands of vaults before customers can move funds safely.

---

## 4. Auditing Wallet & Treasury Key Exposure Inside CryptoShield 2027

- **Public-key exposure scoring:** CryptoShield flags corporate treasury accounts, custody vaults, and signing gateways still relying on exposed curve keys (`secp256k1` / `BLS`) alongside regular web and banking servers.
- **Migration readiness tracking:** Monthly readiness reports track the exact burn-down of exposed signing accounts so finance and security teams never face a last-minute custody rush.
