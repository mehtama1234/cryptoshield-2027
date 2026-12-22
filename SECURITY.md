# Security Policy

## Scope and Honest Boundaries
`CryptoShield 2027` ships two execution tiers for its encryption math:
1. **Pure-Python Reference Engine (Default):** Written from scratch with zero outside packages so any engineer, student, or auditor can inspect every single step and verify exact byte counts. Python's runtime is **not** guaranteed to hide tiny processor-timing differences against local hardware attackers.
2. **Compiled Processor-Ready Bridge (`cryptoshield/crypto/native_bridge.py`):** For busy production servers and regulated environments, install a mathematically checked compiled math library. The bridge detects it automatically, verifies exact matching outputs against the reference engine, and checks timing symmetry on valid vs. tampered inputs.

## Key Security Guarantees Tested Automatically
* **Three Independent Math Families:** Noisy linear equations, bit-flip backup key agreement, and one-way 32-byte fingerprint signatures so a shortcut in any one method never breaks all three.
* **Write-Ahead Counter Locking:** Numbered one-time device-software signing writes the next counter to permanent disk and an outside counter before signing to prevent crash-rollback reuse.
* **Tamper-Evident Logs:** Every key-vault rotation and monthly emergency-switch run stores the 32-byte fingerprint of the previous entry plus a digital signature.

## Reporting a Security Issue
Please report suspected vulnerabilities privately to the repository maintainers with reproduction steps and affected file paths before opening a public issue.
