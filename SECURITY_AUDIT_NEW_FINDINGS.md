# Security Audit: New Findings for JesseQ VOLE-based ZK Proof System

Date: 2026-07-19
Scope: Full codebase at /workspace (C++ and Rust implementations)

---

## FINDING 1: JQv2 Boolean OSTriple Destructor Skips JQv2-Path AND-Gate Verification

**SEVERITY:** Critical

**LOCATION:** `JQv2/emp-zk/emp-zk-bool/ostriple.h` lines 74-90

**DESCRIPTION:**
The JQv2 boolean `OSTriple` destructor only checks and flushes the JQv1-style
`check_cnt` counter but completely ignores the JQv2-style `buffer_cnt` counter.
AND gates processed via `auth_compute_and_with_setup()` accumulate in
`buffer_cnt` (line 193), and are only batch-verified when `buffer_cnt == CHECK_SZ`
(1,048,576) or via an explicit call to `andgate_correctness_check_manage_JQv2()`.
If the object is destroyed with `buffer_cnt > 0` and `check_cnt == 0`, the
pending JQv2 AND gates are never verified.

By contrast, the JQv2 *arithmetic* `FpOSTriple` destructor (at
`JQv2/emp-zk/emp-zk-arith/ostriple.h` lines 59-72) correctly flushes BOTH
counters:
```
if (check_cnt != 0) andgate_correctness_check_manage();
if (buffer_cnt != 0) andgate_correctness_check_manage_JQv2();
```

**IMPACT:**
A malicious prover can ensure that the final batch of AND gates (up to 1,048,575
gates) passes through the JQv2 path without ever being verified. The prover can
compute incorrect AND gates in this final batch and the verifier will accept them,
completely breaking soundness for the tail of any JQv2 boolean circuit proof.

**ATTACK_PATH:**
1. Malicious prover begins a boolean circuit proof using JQv2 `auth_compute_and_with_setup`
2. Prover ensures total AND gate count is not a multiple of `CHECK_SZ` (1,048,576)
3. The final partial batch (up to 1,048,575 gates) is accumulated in `buffer_cnt`
4. When the `OSTriple` object is destroyed, the destructor checks `check_cnt`
   (which is 0 since only the JQv2 path was used) and skips verification
5. The pending JQv2 AND gates in `A0_buffer`/`A1_buffer` are never checked
6. Forged gates are accepted as valid

**EVIDENCE:**
- `JQv2/emp-zk/emp-zk-bool/ostriple.h:74-77` — destructor only checks `check_cnt`
- `JQv2/emp-zk/emp-zk-bool/ostriple.h:165-194` — `auth_compute_and_with_setup` uses `buffer_cnt`
- `JQv2/emp-zk/emp-zk-arith/ostriple.h:59-63` — arithmetic version correctly flushes both

**REMEDIATION:**
Add `buffer_cnt` flush to the boolean destructor:
```cpp
~OSTriple() {
    if (check_cnt != 0)
        andgate_correctness_check_manage();
    if (buffer_cnt != 0)                         // ADD THIS
        andgate_correctness_check_manage_JQv2(); // ADD THIS
    if (!auth_helper->finalize())
        CheatRecord::put("emp-zk-bool finalize");
    ...
}
```

---

## FINDING 2: Boolean PolyProof::batch_check(int flag) Prints Failure but Never Aborts or Records Cheat

**SEVERITY:** High

**LOCATION:** `JQv1/emp-zk/emp-zk-bool/polynomial.h` lines 101-116; `JQv2/emp-zk/emp-zk-bool/polynomial.h` lines 113-146

**DESCRIPTION:**
The `batch_check(int flag)` overload in the boolean `PolyProof` class compares
hash digests between prover and verifier (SHA-256 hash in JQv1, BLAKE3 in JQv2).
When the hashes do not match — indicating a forged proof — the verifier only
prints `"JQv1 fail!\n"` to stdout. It does not abort execution, does not return a
failure status, and does not record the failure via `CheatRecord`. Execution
continues normally, silently accepting the forgery.

In JQv2, the BLAKE3 hasher state is also never reset between calls to
`batch_check(int flag)`, so `blake3_hasher_finalize` produces a cumulative hash
over all previous batches. While this doesn't affect correctness when both parties
are honest, it means a single forgery corrupts the hasher state permanently,
causing all subsequent checks to also print failures (all silently ignored).

**IMPACT:**
A malicious prover can forge inner-product-based polynomial proofs for the
`zkp_inner_prdt` check path (used in EdaBits and other sub-protocols). The
verifier's hash comparison failure is silently discarded, and the system accepts
forged proofs as valid.

**ATTACK_PATH:**
1. Malicious prover sends incorrect values during `zkp_inner_prdt` evaluation
2. This causes `batch_check(1)` to be called (triggered at buffer overflow)
3. Prover sends arbitrary hash data instead of correct commitment
4. Verifier computes local hash, compares with received hash
5. Comparison fails, "JQv1 fail!" is printed to stdout
6. No abort, no CheatRecord entry — execution continues
7. Forged inner product proof is silently accepted

**EVIDENCE:**
- `JQv1/emp-zk/emp-zk-bool/polynomial.h:111-113` — prints "JQv1 fail!" or "JQv1 success!" without abort
- `JQv2/emp-zk/emp-zk-bool/polynomial.h:125-126` — prints "JQv1 fail!" without abort
- `JQv2/emp-zk/emp-zk-bool/polynomial.h:243-245` — `batch_check(1)` called from `zkp_inner_prdt`

**REMEDIATION:**
Replace the print statement with an abort or CheatRecord entry:
```cpp
if (memcmp(output, output_recv, BLAKE3_OUT_LEN) != 0) {
    CheatRecord::put("boolean polynomial batch check (flag) fails");
    // or: error("boolean polynomial batch check fails");
}
```

---

## FINDING 3: Arithmetic FpPolyProof::batch_check(int flag) Prints Failure but Never Aborts or Records Cheat

**SEVERITY:** High

**LOCATION:** `JQv1/emp-zk/emp-zk-arith/polynomial.h` lines 83-98; `JQv2/emp-zk/emp-zk-arith/polynomial.h` lines 92-125

**DESCRIPTION:**
The `batch_check(int flag)` overload in the arithmetic `FpPolyProof` class has the
same silent-failure issue as the boolean version: hash comparison failures only
print `"JQv1 fail!\n"` without aborting, returning failure, or recording a cheat.

This is distinct from known issue #21 ("FpPolyProof batch_check(flag) compares
fundamentally different prover/verifier values"), which identifies that the prover
hashes MAC values while the verifier hashes KEY values — making the comparison
itself semantically incorrect. Even if the value comparison were fixed to compare
matching data types, the print-without-abort behavior would still allow a malicious
prover to bypass the check entirely.

**IMPACT:**
A malicious prover can forge arithmetic inner-product proofs used in the JQv2
online check path. The check is triggered by `zkp_inner_prdt` with `da`/`db`
parameters, which is the core multiplication verification mechanism in the JQv2
online phase.

**ATTACK_PATH:**
1. Malicious prover executes arithmetic circuit with JQv2 online check path
2. `zkp_inner_prdt(au, bu, da, db, mamb_my, constant, len)` is called
3. Buffer overflow triggers `batch_check(1)`
4. Prover sends arbitrary hash instead of correct commitment
5. Verifier's comparison fails, prints "JQv1 fail!" to stdout
6. No abort — forged multiplication proof accepted

**EVIDENCE:**
- `JQv1/emp-zk/emp-zk-arith/polynomial.h:93-95` — prints without abort
- `JQv2/emp-zk/emp-zk-arith/polynomial.h:104-105` — prints without abort
- `JQv1/emp-zk/emp-zk-arith/polynomial.h:180` — `batch_check(1)` called from `zkp_inner_prdt`

**REMEDIATION:**
Replace the print with an abort:
```cpp
if (memcmp(output, output_recv, BLAKE3_OUT_LEN) != 0)
    error("arithmetic polynomial batch check (flag) fails");
```

---

## FINDING 4: Boolean PolyProof::batch_check() Unconditionally Pollutes CheatRecord

**SEVERITY:** Medium

**LOCATION:** `JQv1/emp-zk/emp-zk-bool/polynomial.h` line 45; `JQv2/emp-zk/emp-zk-bool/polynomial.h` line 57

**DESCRIPTION:**
The `batch_check()` function (the main QuickSilver-style batch verification, NOT
the `int flag` overload) calls `CheatRecord::put("zk polynomial batch check")`
unconditionally at the very start of the function, before any verification logic
runs. Additionally, on the verifier side, it records either a "success" or "fail"
message (JQv1 line 93-95, JQv2 line 104-107) regardless of outcome.

Since `CheatRecord::cheated()` returns `true` whenever `message` is non-empty
(line 13 of `cheat_record.h`), any single invocation of `batch_check()` —
including successful ones — permanently sets `cheated() = true`. This renders the
`CheatRecord` mechanism unable to distinguish actual cheating from normal
protocol operation.

**IMPACT:**
Any code that relies on `CheatRecord::cheated()` to detect protocol violations
will always see `true` after the first polynomial batch check, even when all
proofs are valid. This creates a "boy who cried wolf" situation: actual cheating
attempts recorded elsewhere in CheatRecord (e.g., from AND-gate batch checks)
become indistinguishable from the always-present noise. An attacker who triggers
one genuine cheating event can claim it was a false positive from the polynomial
check.

**ATTACK_PATH:**
1. Normal protocol execution triggers at least one `batch_check()` call
2. `CheatRecord::put("zk polynomial batch check")` is recorded unconditionally
3. `CheatRecord::cheated()` now returns `true` permanently
4. Application code checking `CheatRecord::cheated()` cannot distinguish this from
   a real cheating event (e.g., a failed AND-gate batch check)
5. If application logs/monitors CheatRecord, all runs appear as "cheated",
   desensitizing operators to real attacks

**EVIDENCE:**
- `JQv1/emp-zk/emp-zk-bool/polynomial.h:45` — unconditional `CheatRecord::put`
- `JQv2/emp-zk/emp-zk-bool/polynomial.h:57` — unconditional `CheatRecord::put`
- `JQv1/emp-zk/emp-zk-bool/polynomial.h:93-95` — success also records to CheatRecord
- `JQv1/emp-zk/emp-zk-bool/cheat_record.h:13` — `cheated()` returns `!message.empty()`

**REMEDIATION:**
Remove the unconditional `CheatRecord::put` at the start of `batch_check()`.
Only record to CheatRecord on actual verification failure:
```cpp
void batch_check() {
    if (num == 0) return;
    // REMOVE: CheatRecord::put("zk polynomial batch check");
    ...
    if (cmpBlock(check_sum, check_sum + 1, 1) != 1)
        CheatRecord::put("zk polynomial: boolean polynomial zkp fails");
    // REMOVE the else branch that records success
}
```

---

## FINDING 5: Boolean AND-Gate Batch Check Division by Zero When check_cnt < threads

**SEVERITY:** High

**LOCATION:**
- `JQv1/emp-zk/emp-zk-bool/ostriple.h` lines 183-184
- `JQv2/emp-zk/emp-zk-bool/ostriple.h` lines 345-346
- `batchman/JQv1/emp-zk/emp-zk-bool/ostriple.h` lines 178-179
- `batchman/JQv2/emp-zk/emp-zk-bool/ostriple.h` lines 178-179
- `batchman/stacking-vole-zk/emp-zk/emp-zk-bool/ostriple.h` lines 178-179

**DESCRIPTION:**
In all boolean `OSTriple::andgate_correctness_check_manage()` implementations,
the work-splitting computation performs:
```cpp
uint32_t task_base = check_cnt / threads;
uint32_t leftover = task_base + (check_cnt % task_base);
```
When `check_cnt < threads` (common value: threads=4), `task_base` evaluates to 0,
and `check_cnt % task_base` (i.e., `check_cnt % 0`) triggers undefined behavior —
typically SIGFPE (floating point exception / division by zero) on x86.

This path is reachable from the destructor: when the `OSTriple` object is
destroyed with a small number of pending AND gates (1 ≤ `check_cnt` < `threads`),
the destructor calls `andgate_correctness_check_manage()` which crashes.

The arithmetic `FpOSTriple` avoids this with a guard (`if (check_cnt < 32)` at
`JQv1/emp-zk/emp-zk-arith/ostriple.h:283`) that routes small counts to a
single-threaded path. All boolean versions lack this guard.

**IMPACT:**
A malicious prover can cause the verifier to crash (denial of service) by
structuring the circuit so that fewer than `threads` AND gates remain unverified
at cleanup time. In multi-party protocols, crashing the verifier disrupts the
entire protocol. On some platforms, division-by-zero UB could potentially be
exploited beyond DoS.

**ATTACK_PATH:**
1. Prover constructs a boolean circuit where the total AND-gate count leaves
   a remainder of 1-3 gates after the last full batch check (with threads=4)
2. The `OSTriple` destructor is called with `check_cnt` between 1 and 3
3. `andgate_correctness_check_manage()` computes `task_base = check_cnt / 4 = 0`
4. `check_cnt % 0` triggers SIGFPE, crashing the verifier process
5. Protocol aborted with no graceful error handling

**EVIDENCE:**
- `JQv1/emp-zk/emp-zk-bool/ostriple.h:69-70` — destructor calls manage if `check_cnt != 0`
- `JQv1/emp-zk/emp-zk-bool/ostriple.h:183-184` — division by zero
- `JQv1/emp-zk/emp-zk-arith/ostriple.h:283` — arithmetic version has guard (boolean lacks it)

**REMEDIATION:**
Add a small-count guard to the boolean batch check, mirroring the arithmetic version:
```cpp
void andgate_correctness_check_manage() {
    io->flush();
    block seed = io->get_hash_block();

    if (check_cnt < threads) {   // ADD GUARD
        // Single-threaded path for small counts
        block share_seed;
        PRG(&seed).random_block(&share_seed, 1);
        block sum[2];
        andgate_correctness_check(sum, 0, 0, check_cnt, share_seed);
        // ... continue with single-thread verification
    } else {
        // Existing multi-threaded path
        uint32_t task_base = check_cnt / threads;
        ...
    }
}
```
