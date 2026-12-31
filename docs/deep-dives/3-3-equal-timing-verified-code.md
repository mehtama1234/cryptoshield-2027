# Deep Dive 3.3: Equal-Timing, Machine-Checked Code — Stopping Time, Cache & Power Leaks

> **Zero-Background Guide:** You do not need any background in computer chips, programming languages, or formal proofs to read this document. Every concept starts from a simple physical fact: a computer takes measurable time and electrical power to do math.

---

## Step 0: Why Unbreakable Math Still Leaks Secrets Through Time and Power

Suppose a bank locks a secret inside unbreakable noisy-equation math. No quantum computer on Earth can reverse the equations. Yet an attacker sitting on a shared cloud computer—or holding a tiny electrical probe near a payment card or smart lock—can sometimes steal the secret in minutes **without breaking the math at all**.

How? Because real computers are physical machines:
- **Timing leaks:** If a program contains an `if` statement that says *"if this secret bit is 1, do an extra step; if it is 0, skip it,"* the chip finishes **a few billionths of a second faster** on `0` than on `1`. Repeating the measurement thousands of times reveals every secret bit one by one.
- **Memory-lookup leaks:** If a program looks up a table entry at position `secret_number`, the chip loads that exact memory row into its fast local cache. Another program sharing the same physical processor can measure which memory row was warmed up and deduce `secret_number`.
- **Power and radio leaks:** Inside a silicon chip, flipping a wire from `0` to `1` draws a tiny spike of electrical current. Recording thousands of micro-voltage traces while a chip decrypts messages lets a neural network reconstruct secret numbers directly from the power curve.

---

## 1. Why Even an Accidental Compiler Shortcut Turns Safe Source Code Into a Timing Leak

Writing code that executes in **strictly equal timing**—zero secret-dependent branches and zero secret-dependent memory lookups—while still running fast enough for millions of web connections per second is one of the hardest engineering problems in security.

### Five Direct Causes: From Secret `if` Jumps to Speculative Chip Guesses

1. **Why do normal programmers accidentally introduce timing leaks?**
   Because standard programming habits prioritize readable shortcuts (`if`, `while`, early returns, table lookups), and modern compilers aggressively optimize code—sometimes secretly turning a carefully written branchless line *back* into a fast `if` jump during compilation.
2. **Why are noisy-equation methods especially tricky to make leak-free?**
   Because they perform thousands of structured arithmetic transforms, error checks, and rejection loops. Even a single secret-dependent rounding step or floating-point decimal operation can take different numbers of clock cycles on different inputs.
3. **Why is "we reviewed the code by hand" no longer enough?**
   Because hand-tuned processor-level machine instructions for modern server chips span thousands of dense lines. A human reviewer can easily miss a single subtle overflow, a single secret-dependent index, or a compiler optimization that breaks equal timing.
4. **Why do modern processors leak even when the program has no `if` branches on secrets?**
   Because modern chips guess which instructions come next and run them ahead of time (**speculative execution**). If the chip speculatively touches secret data before realizing it guessed wrong and throwing the result away, the leftover footprint in the chip's fast memory cache can still leak the secret.
5. **Why can pure math proofs still miss physical chip attacks?**
   Because a software proof verifies the instructions sent to the chip, not the physical electrons flowing through its transistors. On embedded cards, phones, and edge devices, an attacker with physical access can still measure voltage drops unless the chip also masks its internal numbers with fresh random noise on every run.

---

## 2. Three Production Engines Checked Line-by-Line by Automated Math Provers (2025–2026)

Between 2024 and 2026, the cryptography industry crossed a historic threshold: instead of trusting human code reviews, leading teams shipped **machine-checked, mathematically proved** implementations of noisy-equation key agreement directly into mainstream internet servers and messaging apps.

| Production Project | Where It Runs Today | How Machine-Checked Proof Works | What It Guarantees |
| :--- | :--- | :--- | :--- |
| **Portable C + Verified Machine Instructions (`mlkem-native`)** | Default engine inside major open-source and cloud security libraries (including AWS cloud libraries and Rust web servers). | Combines bounded model checking on portable C code with an automated mathematical theorem prover (`HOL-Light`) on hand-optimized server and ARM chip instructions. | Proves zero memory overflows, exact match to the official math specification, and strict equal-timing execution on every instruction. |
| **Verified High-Speed Compiler Track (`libjade` / Formosa)** | High-speed x86-64 server benchmarks and security-critical deployments. | Written in a specialized language (`Jasmin`) paired with the `EasyCrypt` proof assistant whose type system rejects secret-dependent branches and memory indices at compile time. | Proves both standard equal-timing execution **and** speculative equal-timing safety against out-of-order processor guesses. |
| **Memory-Safe Verified Rust (`libcrux`)** | Deployed in production messaging apps (such as Signal) for everyday encrypted chats. | Written in memory-safe Rust and automatically translated into formal proof obligations checked by the `F*` theorem prover. | Bridges high-level memory safety with machine-checked mathematical correctness in one maintainable codebase. |

### Software Proofs Protect Cloud Servers; Random Half-Splitting Protects Physical Chips
Leading 2025–2026 security guidance splits physical leak defense into two distinct layers:
1. **Remote / Cloud Servers (Timing & Cache Defense):** Deploy machine-checked equal-timing code (`mlkem-native`, `libcrux`, or `libjade`) so remote attackers and co-tenants on shared cloud hardware get zero timing or cache signal.
2. **Physical / Embedded Chips (Power & Radio Defense):** Pair equal-timing code with **arithmetic masking** (splitting every secret number into two random halves whose sum equals the secret, computing on each half separately, and recombining only at the end) plus lab power-trace testing against deep-learning trace classifiers.

---

## 3. Three Gaps Still Open Between Math Proofs and Physical Silicon (2027–2031)

1. **Compiler trust gap:** Unless the final compiled machine instructions themselves are proved (as `mlkem-native` does with theorem provers on the final instructions), a future compiler upgrade can re-introduce a timing branch that did not exist in the source code.
2. **Verifier coverage for auxiliary functions:** Many formal proofs still assume the underlying one-way fingerprint engine (`SHA-3` / `Keccak`) and random-number generator are already bug-free. Extending end-to-end machine checks across the entire stack is active 2026–2028 research.
3. **Hardware acceleration on mainstream chips:** Just as older encryption gained dedicated silicon instructions (`AES-NI`) that made it both 10× faster and immune to software cache timing, chipmakers are designing dedicated noisy-equation arithmetic instructions for 2027–2030 server and mobile processors.

---

## 4. Routing Live Traffic Through Audited Native Backends Instead of Slow Scripts

- **Native verified engine bridge:** CryptoShield never relies on slow, unverified pure-script math for production traffic. Its native engine bridge automatically detects and routes live operations through audited, equal-timing native compiled backends when installed, while clearly flagging any environment still running in educational simulation mode.
- **Equal-timing hygiene checks:** CryptoShield's automated code inspector flags unsafe branch-on-secret patterns, non-equal-timing comparisons, and unverified custom math routines in company repositories before they reach production.
- **Continuous verification proof:** Every monthly readiness report records the exact underlying math engine version and whether verified equal-timing execution is active on every surveyed server.
