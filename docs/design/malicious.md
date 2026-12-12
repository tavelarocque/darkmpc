# Milestone 4: malicious security with abort (design)

> **Planning record.** This document was written before the code, to choose a design, and is kept as written for the record. Where it differs from what was built, `docs/design-report.md` describes the system as built.

The goal: if the one corrupt server deviates from the protocol in any way that could change an output or leak an input, every honest server aborts before any fill is revealed. Corrupt traders must also be unable to break the computation with malformed or inconsistent input. Facts below are cited. Where an argument is my own extension of a published one, it says so.

## The plan in one paragraph

Compute exactly as now (semi-honest, "optimistically"), but record every multiplication and every AND gate. Before anything is opened, prove all of them correct in one batch, each against a multiplication triple $(a, b, c = ab)$ that has itself been proven correct by cut-and-choose and bucketing. Every opening sends each missing share from both servers that hold it, and the receiver compares the two copies. Traders' inputs get a consistency check and a range check, run on shares. That is Milestone 4a. Milestone 4b is the oblivious shuffle inside the sort, which needs a separate verification and is the hardest part.

## 4a.1 Verified AND gates (the comparison circuits)

This is Furukawa, Lindell, Nof and Weinstein, "High-Throughput Secure Three-Party Computation for Malicious Adversaries and an Honest Majority" (Eurocrypt 2017; ePrint 2016/944), used as published. Their protocol is stated for Boolean circuits. Our AND gates are exactly that: each 64-bit word is 64 independent Boolean gates.

- **What a cheater can do.** Their Lemma 2.4: a malicious party in the semi-honest AND protocol can at most flip the output bit; the sharing stays consistent.
- **Checking a gate against a triple.** Protocol 2.24 checks a gate $(x, y, z)$ against a correct triple $(a, b, c)$. Open $\rho = x \oplus a$ and $\sigma = y \oplus b$, compute $z \oplus c \oplus \sigma a \oplus \rho b \oplus \rho\sigma$ locally, and check that it is a sharing of 0 (Lemma 2.25).
- **Producing correct triples.** Protocol 3.2 generates $NB + C$ random triples with the semi-honest AND, shuffles them with jointly tossed coins, opens and checks $C$ of them, splits the rest into $N$ buckets of size $B$, and uses the first triple in each bucket to check the others.
- **The bound.** Theorem 5.3: if $C \ge B$, the probability that a bad triple survives is at most $N / \binom{NB+C}{B}$. Their Table 1 example: $N = 2^{20}$ and statistical security $\sigma = 40$ give $B = C = 3$.
- **When views are compared.** Gates are checked in parallel at the end (Protocol 4.2, step 3). The neighbouring servers compare hashes of their views before outputs are released.

## 4a.2 Verified multiplications over $\mathbb{Z}_{2^{64}}$

The same structure in the ring. The check of a product $(x, y, z)$ against a triple $(a, b, c)$ opens $\rho = x - a$ and $\sigma = y - b$ and computes

$$t = z - c - \sigma a - \rho b - \rho\sigma.$$

Since $x = \rho + a$ and $y = \sigma + b$, we have $xy = \rho\sigma + \rho b + \sigma a + ab$. So if both products are correct, $t = 0$ exactly. No division or inverse appears, so the algebra holds in any commutative ring.

**Soundness argument (mine, extending FLNW; ABY3 Section 5.2 builds its malicious multiplication on "a natural extension of protocol 2.24" of FLNW without, in the part I could read, giving a ring analysis).**

1. A corrupt server's messages in a multiplication are functions of its own view. Its view is independent of the secrets, because every message it receives is masked, as shown in chapter 1. So any deviation changes the product by an additive error $\delta$ that is independent of the secret inputs: $z = xy + \delta$.
2. With $z = xy + \delta_z$ and $c = ab + \delta_c$, the check gives $t = \delta_z - \delta_c$. It passes exactly when the two errors are equal.
3. In the bucketing game, a bucket passes only if every triple in it has the same error. The adversary's best strategy is the Boolean one: corrupt a set of triples with a common error and hope they land together in a bucket while avoiding the opened ones. That makes the FLNW combinatorial bound carry over unchanged.
4. A wider ring gives the adversary more error values to choose from, but no extra way to pass a check, since passing requires equality.

This argument goes into the write-up with its proof written out, not as a citation.

**Openings.** Every opening, whether of the masks $\rho$ and $\sigma$, of $t$, or of anything else, is a verified opening. Each server is missing one summand, and that summand is held by both other servers. Both send it, and the receiver aborts if the two copies differ. With at most one corrupt server, at least one copy is honest, so a wrong value is always caught. This is the replicated-sharing reveal described by Eerikson et al. ("Use your Brain!", ITC 2020; ePrint 2019/164, Section 2.4), whose servers "check that the two copies agree". The same comparison catches a server that keeps one value as its own copy of a product summand and sends a different one: the two holders of that summand then compute different shares of $t$.

**Coins.** The random permutation that assigns triples to buckets is derived from a jointly opened random sharing. That sharing is created after the triples are fixed, and its opening is verified, so no single server can predict or bias it.

## 4a.3 Inputs from traders

**Consistency.** Each summand of a trader's sharing goes to two servers, which compare their copies. If they disagree, the order is rejected for everyone (turned into a zero-size dummy). Honest limitation: a corrupt server can falsely report a mismatch and so censor an order. It cannot learn anything by doing so, but it can deny service to a trader. This is recorded in the threat model rather than hidden.

**Ranges.** A trader could share a size of $2^{63}$, which would break comparison by sign. The servers check, on shares:

- every key bit is 0 or 1, by opening $b(1 - b)$, which must be 0;
- size and minimum fill are below $2^{40}$, using the full bit decomposition the carry circuit already computes ($s + c = p \oplus (G \ll 1)$, so every bit of the sum is available at no extra cost) followed by an OR over bits 40 to 63;
- $1 \le \text{min fill} \le \text{size}$, by comparisons that are sound once the bounds above hold.

Only each order's single valid or invalid bit is opened. Invalid orders become zero-size dummies.

## 4a.4 Outputs

Each trader receives both copies of each summand of its fills from the two servers holding it and rejects on any mismatch. That is already in the threat model, and now it is implemented.

## 4b. The shuffle (the hard part)

Applying a secret permutation opens a shuffled vector. Asharov et al. (CCS 2022, Section 5) show that in the malicious setting a corrupt server can tamper during the shuffle and learn from whether the opened vector is still a permutation. That is a selective-failure leak, and it is not an additive error. Verified multiplications do not cover this, because a shuffle has no multiplications. Their fix is to authenticate shuffled data with MACs and verify them before every reveal (their Protocol 5.4, Lemma 5.5, bound $2/|F|$). Their bound is a field argument. In $\mathbb{Z}_{2^{64}}$, a MAC key can be a zero divisor, so the check must be done in a lifted ring such as $\mathbb{Z}_{2^{128}}$ (the SPDZ2k idea). The MACed copies of the shuffled columns would then be carried at 128 bits.

**Status: implemented** (crates/mpc/src/mac.rs). The design matches what is described above: a fresh key $\alpha$ per shuffle, MACs computed mod $2^{128}$, values and MACs shuffled together, and public coefficients drawn after the shuffle. The batch check uses SPDZ2k's bound (CRYPTO 2018, Theorem 1: $2^{-s+\log(s+1)}$ with $s = 64$). The values are lifted to $\mathbb{Z}_{2^{128}}$ for free and reduced back afterwards. Combining SPDZ2k's check with the honest-majority replicated shuffle is the author's construction and needs a written proof; see docs/learning/07-verified-shuffle.md.

## Order of work

1. Verified opening. Optimistic recording of every multiplication and AND. Triple generation with cut-and-choose and bucketing. A batch check before any opening. One planted cheating server for each check: a wrong product share, a flipped AND output, a bad triple, inconsistent copies, and a wrong opened copy. Each must be caught.
2. Input consistency and range checks, with planted malicious clients: inconsistent shares, a size above $2^{40}$, a key bit equal to 2, and a minimum fill above the size.
3. 4b: MAC-verified shuffle in $\mathbb{Z}_{2^{128}}$, with a planted tampering shuffle.
4. Benchmarks of the malicious version against the 2018 paper's actively secure numbers, on real machines.

## A cheater learning secrets before the abort (fixed December 2026)

Writing out the full simulation proof for malicious mode found two gaps in the published code, and an independent review of the fix found a third. All three are fixed, with tests and planted bugs.

**The first gap.** A checked opening only recorded a mismatch; the honest servers acted on it at the next agreement round. The product check opens $\rho = x - a$ and $\sigma = y - b$ and then, before that round, $t = z - c - \sigma a - \rho b - \rho\sigma$. A corrupt $P_c$ that sent $P_{c+1}$ a wrong copy $\rho_c + \Delta$ then received two copies of its missing summand of $t$, one computed by each honest server, and they differed by $\Delta(b_{c+2} + [c+2 = 0]\,\sigma)$. With its own summands of $b$ that gave $y$ exactly, for every product in the batch, one round before the abort. A test recovered 50 of 50 secret values this way. The same pattern gave smaller leaks elsewhere: with `checksum_copies`, one linear relation on $y$ per batch through the keyed checksum; and in the MAC-checked shuffle, which opens a coefficient seed and then $w$, a wrong copy of the seed gave $\alpha$ times a combination of the shuffled values that the cheater chose.

**The fix: poisoning.** A server that sees two copies disagree sets a sticky flag (`Party::poisoned`). Until the run ends it sends, in place of its summands in every later opening, fresh words from a stream under a key no other party has, and it votes fail at every agreement round. The words must be unpredictable, not zeros: with zeros, the cheater could poison one honest server and then send zeros as its own copies to the other, which would see two matching copies and go on to leak a linear relation between $x$ and $y$. It does the same in every multiplication and AND message (`Party::mult_message`), for the reason given below. Lengths are unchanged, so the fix costs no rounds and no bytes. With it, Fact 1 of `ring-proofs.md` holds in the form the proofs there need: an honest receiver of a checked opening either uses the true value, or aborts at the next agreement round without having sent anything unmasked that depends on a value the cheater chose.

**The third gap, found by the review: a multiplication between two openings.** Poisoning only the openings was not enough. Between the seed and $w$, the shuffle check computes $\alpha u$ with one multiplication. The honest server misled by the wrong seed computes $u' = u + \Delta u$ and sends $P_c$ its multiplication message, masked by $r_{c+1} - r_{c+2}$ ($r_j$ from key $k_j$). One round later the other honest server, not poisoned, opens to $P_c$ its summand of $w$, which contains its own multiplication output, masked by $r_{c+2} - r_c$. $P_c$ holds $k_c$ and $k_{c+1}$, so the masks cancel, and the $w$ it reconstructs satisfies $w - \alpha_{c+1}\Delta u_{c+1} = \alpha_{c+1}\Delta u_{c+2} + \alpha_{c+2}\Delta u_{c+1}$ with $\Delta u_j = \sum_i (\beta'_i - \beta_i)\,y_{j,i}$. Whenever $\Delta u_{c+1}$ is divisible by $2^k$ and $\alpha_{c+1}$ is odd, that gives $P_c$ the low $k$ bits of a combination of the shuffled values that it chose. In general, a multiplication message is hidden only by one half of a zero sharing, and the other half reaches $P_c$ in the other honest server's next opening, so a poisoned server now sends private words in place of its multiplication messages too.

**The second gap.** Receives took messages as they came, so a corrupt server that sent a message one word short made an honest server compute on a short vector, and in a test it panicked. Every protocol step knows from the public parameters how long each message it receives must be, so every receive now fits the message to that length (`Net::recv_next_len`, `recv_prev_len`). A message of the wrong length is then the same as one of the right length with some wrong words, which the checks already handle. The server's own link layer now also refuses a frame that announces more than $2^{28}$ words and a key frame of the wrong length, and the simulated network (`--rtt-ms`) passes on a message too short to carry its timestamp instead of panicking.

**Tests.** In `crates/mpc/tests/verify.rs`: `wrong_rho_copy_reveals_nothing_before_the_abort`, `poisoned_party_cannot_be_matched_by_the_cheater`, `wrong_rho_copy_reveals_nothing_through_the_checksum`, `wrong_seed_copy_reveals_nothing_before_the_abort`, `wrong_seed_copy_reveals_nothing_through_the_multiplication` and `short_message_is_a_clean_abort`. In `crates/auction/tests/audit.rs`, `traffic_shape_after_a_deviation_is_a_prefix_of_the_honest_one` checks that in runs with these deviations every server's traffic has the shape of an honest run up to the abort, and `a_message_of_the_wrong_length_anywhere_is_handled` resizes one message by a word at 41 points spread over a whole run of each stage and at one vote, and requires that the honest servers end alike (both finished or both aborted cleanly), except that a vote cut short may abort one honest server and not the other. Both tests require clean aborts, so breaking `agree` makes them fail. The planted bugs `plant-no-poison`, `plant-poison-zeros`, `plant-poison-openings-only` and `plant-no-length-check` undo the fixes, and the tests catch each one.

