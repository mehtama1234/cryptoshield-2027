# Deep Dive 1.1: Faster Quantum Factoring (Why 20 Million Dropped to 897,864)

**Trend 1: Two Independent Clocks Breaking Old Encryption Early • Zero Assumed Background • Zero Analogies • Zero Clichés • Zero Unexplained Jargon**

---

## Step 0: Bits, Quantum Waves, and Why Noise Forces Huge Machines

1. **How today's bank encryption locks a number:**  
   Pick two huge 300-digit prime numbers and multiply them into one 600-digit public number. Multiplying takes a computer under one thousandth of a second. Starting from the 600-digit answer and finding the two original 300-digit factors takes normal computers billions of years.
2. **What a quantum bit is (compared to a normal bit):**  
   A normal computer bit holds either `0` or `1` at a time. A **quantum bit** is a physical device (such as a cooled superconducting circuit or trapped atom) that holds a combination of `0` and `1` at the same time as overlapping waves.
3. **Why physical quantum bits are noisy:**  
   Real quantum bits lose their wave state from tiny vibrations or heat—roughly 1 error every 1,000 steps. To make one reliable **logical quantum bit**, engineers group hundreds of noisy **physical quantum bits** together to catch and fix errors continuously.

---

## 1. How Quantum Waves Break Prime Multiplication (Check `3 × 5 = 15` Yourself)

Take tiny product `15` (`3 × 5`), pick test number `2`, and divide powers of `2` by `15`, keeping only the remainder:
* `2¹ ÷ 15` leaves remainder **2**
* `2² = 4 ÷ 15` leaves remainder **4**
* `2³ = 8 ÷ 15` leaves remainder **8**
* `2⁴ = 16 ÷ 15` leaves remainder **1**
* `2⁵ = 32 ÷ 15` leaves remainder **2** *(the cycle repeats every **4 steps**)*

Once you know the repeat length is **4**, divide by 2 (getting `2`), compute `2² - 1 = 3` and `2² + 1 = 5`, and take grade-school common factors with `15`—out pop **`3` and `5`**.
* **Normal computer:** For a 600-digit number, the repeat cycle is trillions of trillions of steps long, so checking remainders one by one takes billions of years.
* **Quantum computer:** Stores all possible repeat lengths at once as overlapping waves. Wrong lengths cancel out, and the true repeat length reinforces itself and appears.

---

## 2. How May 2025 Math Shrank the Required Machine 20× Without Better Chips

For six years after 2019, most companies assumed breaking a standard 600-digit bank key required **20 million physical quantum bits** running for 8 hours—a machine far in the future.

In **May 2025**, Google researcher **Craig Gidney** published a major revision showing the exact same 600-digit number can be factored using **897,864 physical quantum bits** running for roughly **5 days**—a **20-times reduction** in hardware size.

### Three Exact Changes That Cut 20 Million Down to 897,864

| Breakthrough | Older 2019 Approach | New 2025 Approach | Measured Impact |
| :--- | :--- | :--- | :--- |
| **1. Approximate Remainder Math** *(building on Chevignard, Fouque & Schrottenloher 2024)* | Held exact 600-digit numbers in quantum memory during every multiplication step. | Computes approximate remainders in smaller pieces without holding the full 600-digit number in exact form at all times. | Cut core arithmetic steps by **over 100×** compared to the initial approximate proposal. |
| **2. Dense Idle Storage** *(Gidney, Newman, Brooks & Jones)* | Gave every waiting logical quantum bit the same large error-correction grid as active ones. | Packs idle logical quantum bits into a tightly linked storage layout while they wait their turn. | Dramatically shrank the physical chip area needed for memory. |
| **3. Cheaper Special-State Preparation** *(Gidney, Shutty & Jones 2024)* | Built huge multi-stage filtering factories taking up most of the quantum machine to prepare rare helper states. | Grows the needed helper states directly in a compact, lower-overhead procedure. | Removed the largest space bottleneck in the entire machine. |

### The Catch: A 20× Smaller Machine Runs 21× Slower (7 Days Instead of 8 Hours)
Shrinking the machine by **20×** (under 1 million physical quantum bits) increased total run time from **8 hours** to **~5 days** because the smaller machine runs more sequential arithmetic steps. For any stolen medical, banking, or government archive that must stay private for **10 to 50 years**, waiting 5 days to unlock it changes nothing.

---

## 3. Why Nobody Has Built This Machine Yet—and Why You Still Cannot Wait

1. **Why has nobody factored a 600-digit bank key today?**  
   Because today's largest laboratory quantum processors have hundreds to a few thousand noisy physical quantum bits—still hundreds of times smaller than 897,864.
2. **Why can engineers not simply copy-paste 1,000 small chips together?**  
   Because every quantum bit must stay cooled near absolute zero (or held in vacuum traps) with wiring, control pulses, and fast real-time error-decoding electronics that do not overheat the chip.
3. **Why does error rate matter so much?**  
   Gidney's 897,864 estimate assumes roughly **0.1% error per step** (1 mistake per 1,000 operations). If real hardware has 1% errors, the required physical quantum bit count explodes back upward.
4. **Why do companies still have to upgrade today if 897,864 physical quantum bits are not on sale yet?**  
   Because anyone copying scrambled internet packets onto cheap hard drives today can hold those files for 5 to 15 years and unlock them the week a machine crosses the threshold.
5. **Why could the 897,864 number drop even further before 2030?**  
   Because every major drop since 2019 came from **better math and error-correction layouts**, not just better hardware—and better error-correcting codes are still advancing every year.

---

## 4. Why 2027–2031 Upgrades Target Data Recorded Today, Not Tomorrow's Chips

* **Honest Boundary:** Quantum computers do **not** break everything. One-way 32-byte fingerprints and noisy linear equations have no repeating remainder cycle, so quantum wave interference does not break them.
* **2027–2031 Trajectory:** Expect continued paper-level drops in required physical quantum bits (potentially toward 300,000–500,000 with newer error-correcting codes) alongside 10,000+ physical quantum bit laboratory demonstrations. Any organization protecting data with a 10+ year lifespan must already be on dual-method encryption before December 31, 2027.
