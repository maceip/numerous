# Security Audit Report: EdaBit Conversion & Float/Fixed-Point Extensions

**Scope:** JQv1/JQv2 edabit conversion, float extensions, stacking-vole-zk tests  
**Date:** 2026-07-23  
**Auditor:** Automated security analysis

---

## Finding 1: FloatToInt62 off-by-one for all negative float values (Mersenne prime mismatch)

**Files:** `JQv1/emp-zk/extensions/floats.h:9-25`, `JQv2/emp-zk/extensions/floats.h:9-25`  
(Also present in `batchman/JQv1/` and `batchman/JQv2/` copies)

**Lines:** 22-23

```cpp
fraction = If(input[31], -fraction, fraction);
fraction.resize(62, false);
```

**Vulnerability:** The negation operator `-fraction` on a 61-bit `Integer` computes 2's complement negation: `2^61 - x`. However, the field prime is `PR = 2^61 - 1` (a Mersenne prime). The correct field negation of `x` is `PR - x = 2^61 - 1 - x`. The two differ by exactly 1 for all non-zero `x`.

**Concrete example:** Converting float `-5.0` with `s=0`:
- Mantissa processing produces `fraction = 5`
- Negation: `-5` in 61-bit 2's complement = `2^61 - 5`
- `2^61 - 5 = PR + 1 - 5 = PR - 4`
- As a field element, this represents `-4`, not `-5`

**Attack path:** A malicious prover (ALICE) can exploit this systematic off-by-one in any ZK circuit that uses `FloatToInt62` for negative values. By choosing inputs with negative intermediate float values, the prover can make an invalid statement appear valid because both parties compute the same incorrect conversion. Since the bug is deterministic and both parties share the same circuit, a cheating prover could construct proofs that verify correctly despite being computed over wrong values, as long as the "wrong" values satisfy the circuit constraint. This is particularly dangerous in financial applications (e.g., proving a balance is non-negative when it is actually negative by 1).

**Impact:** Correctness violation in all ZK proofs involving negative float-to-fixed-point conversions. The conversion produces `-x + 1` instead of `-x` for every negative input, potentially allowing proofs over incorrect computations.

**Verified:** Yes, by tracing the Integer negation through `bool2arith` conversion against the Mersenne prime `PR = 2305843009213693951 = 2^61 - 1`.

---

## Finding 2: FloatToInt62 unconditionally sets implicit mantissa bit, corrupting zero/denorm/Inf/NaN

**Files:** `JQv1/emp-zk/extensions/floats.h:12`, `JQv2/emp-zk/extensions/floats.h:12`

**Line:** 12

```cpp
fraction[23] = Bit(true, PUBLIC);
```

**Vulnerability:** IEEE 754 single-precision floats have an implicit leading 1 bit only for normalized numbers (biased exponent 1-254). This code unconditionally sets it, producing incorrect results for:

- **Zero** (biased_exp=0, mantissa=0): Produces non-zero fraction (8388608 = 2^23), which after shift operations may produce a non-zero fixed-point value instead of 0.
- **Denormalized numbers** (biased_exp=0, mantissa≠0): The implicit bit should be 0. Using 1 approximately doubles the true value.
- **Infinity** (biased_exp=255, mantissa=0): Treated as a finite number with maximum exponent.
- **NaN** (biased_exp=255, mantissa≠0): Treated as a finite number.

**Attack path:** A malicious prover can input special float values (e.g., 0.0, denormals) to a circuit using `FloatToInt62`, causing the circuit to compute with wrong values. Since both parties execute the same buggy circuit, the proof verifies despite the computation being incorrect. For example, a prover could claim that multiplying by 0.0 produces a non-zero result.

**Impact:** Correctness violation for ZK proofs involving IEEE 754 special values. The conversion silently produces wrong fixed-point representations for an entire class of valid float inputs.

**Verified:** Yes, by reading line 12 and cross-referencing with IEEE 754 format requirements.

---

## Finding 3: Int62ToFloat produces non-zero output for zero input

**Files:** `JQv1/emp-zk/extensions/floats.h:27-53`, `JQv2/emp-zk/extensions/floats.h:27-53`

**Lines:** 40-41, 48

```cpp
Integer firstOneIdx = Integer(8, 60, PUBLIC) - unsignedInput.leading_zeros().resize(8);
// ...
Integer exponent = firstOneIdx + Integer(8, 127 - s, PUBLIC);
```

**Vulnerability:** For zero input, `unsignedInput.leading_zeros()` returns 61 (the full bit width). Resized to 8 bits, this remains 61. Then:
- `firstOneIdx = 60 - 61 = -1`, which in 8-bit unsigned wraps to 255
- `exponent = 255 + (127 - s)`, which for `s=0` = 382 mod 256 = 126
- The shift operation `unsignedInput >> 232` produces zero mantissa bits
- Result: float with exponent 126 and zero mantissa = `1.0 × 2^(126-127)` = **0.5**

Converting integer 0 produces float 0.5 instead of 0.0.

**Attack path:** Same as Finding 2. A prover can exploit the incorrect zero conversion in any circuit that converts arithmetic results to float for comparison or range checks.

**Impact:** Correctness violation. The integer value 0 converts to 0.5 in float, which can cause incorrect proof verification in circuits that check zero conditions.

**Verified:** Yes, by tracing `leading_zeros()` = 61 through the 8-bit subtraction and exponent computation.

---

## Finding 4: FloatToInt62 8-bit exponent overflow causes silent data loss for large floats

**Files:** `JQv1/emp-zk/extensions/floats.h:15-21`, `JQv2/emp-zk/extensions/floats.h:15-21`

**Lines:** 17-21

```cpp
exp = exp - Integer(8, 127 + 23 - s, PUBLIC);
Integer negexp = -exp;
fraction = If(!exp[7], fraction << exp, fraction >> negexp);
fraction = If(negexp >= Integer(8, 61, PUBLIC), Integer(61, 0, PUBLIC), fraction);
```

**Vulnerability:** The exponent arithmetic is done in 8-bit Integers. For `s=0`, the subtracted value is 150, which in 8-bit representation is -106 (signed). The subtraction `biased_exp - 150` produces:
- Correct negative results for `biased_exp < 150` (shift right, handled)
- For `biased_exp ≥ 150` (large floats): positive exp, shift left by up to 104 positions

When `exp > 60` (positive, shift-left case), `fraction << exp` shifts a 61-bit value by more than 60 positions, overflowing and losing all significant bits. There is **no overflow guard for the left-shift case** — only the right-shift case has the `negexp >= 61` zero-clamping guard.

For any float with `biased_exp > 150 + 60 = 210` (roughly |value| > 2^83), the conversion silently produces garbage.

**Attack path:** A prover can use very large float values to cause the conversion to produce arbitrary small values, allowing invalid arithmetic relationships to appear correct in the ZK proof.

**Impact:** Silent data corruption for large float inputs, enabling potential soundness violations in proofs involving float values with magnitude > ~2^83.

**Verified:** Yes, by checking that the `If(negexp >= ...)` guard only applies to right-shifts while left-shift overflow has no corresponding guard.

---

## Finding 5: Stacking proof leaks verifier's MAC key delta to prover

**File:** `batchman/stacking-vole-zk/test/arith/stack_single_disj_matmul_oldv.cpp`

**Lines:** 90, 153-154 (ALICE/prover side), 280-281 (BOB/verifier side)

```cpp
// Line 90: Alice gets delta from ZK execution
uint64_t delta = ZKFpExec::zk_exec->get_delta();

// Lines 153-154 (inside #ifndef HVZK block on ALICE's side):
ZKFpExec::zk_exec->recv_data(&delta, sizeof(uint64_t));

// Lines 280-281 (BOB's side):
ZKFpExec::zk_exec->send_data(&delta, sizeof(uint64_t));
```

**Vulnerability:** The verifier (BOB) sends the VOLE MAC key `delta` to the prover (ALICE). The `HVZK` macro that would disable this code path is commented out on line 18 (`// #define HVZK`), meaning **the delta-leaking code is active by default**.

`delta` is the verifier's secret in the VOLE-based ZK scheme. The MAC relation is `mac = value + delta * key`. If the prover learns `delta`, she can forge MACs on arbitrary values, completely breaking soundness.

**Attack path:** After receiving `delta` at line 153, ALICE knows the MAC key for all subsequent protocol operations. The call to `finalize_zk_arith()` at line 200 relies on ALICE not knowing `delta` to ensure MAC integrity. With `delta` known, ALICE can construct valid MACs for any values, causing `finalize_zk_arith` to accept invalid proofs.

**Impact:** Complete soundness break. The prover can forge proofs for any statement after learning `delta`. While the comment states this is "for malicious BOB for selective failure attack," revealing the MAC key to the prover destroys the entire security guarantee of the VOLE-based ZK system.

**Verified:** Yes, by reading lines 153-154 (ALICE receives), lines 280-281 (BOB sends), and confirming `HVZK` is commented out on line 18.

---

## Finding 6: Stacking proof tests use VLAs sized by unchecked user input, enabling stack overflow

**Files:** Multiple files in `batchman/stacking-vole-zk/test/arith/` and `test/bool/`

**Example from `stack_single_disj_matmul.cpp:94,99-100`:**

```cpp
IntFp com_cir[branch_sz];     // VLA on stack
uint64_t proofs[branch_sz];   // VLA on stack
uint64_t values[branch_sz];   // VLA on stack
```

**Also in bool tests (`stack_mat_mul.cpp:51-52,216`):**

```cpp
block proofs[branch_sz];
block values[branch_sz];
block aut[branch_sz], val[branch_sz];
```

**Vulnerability:** `branch_sz` comes from `atoi(argv[5])` (or `argv[4]`) with no upper-bound validation. These C99 Variable-Length Arrays are allocated on the stack. A large `branch_sz` value causes stack overflow, leading to undefined behavior or crashes.

In a security-sensitive ZK proof system, stack-allocated VLAs based on potentially adversary-influenced parameters represent a denial-of-service vector and potential code execution risk.

**Attack path:** If `branch_sz` is communicated between parties or derived from protocol parameters rather than command-line arguments, a malicious party could trigger stack overflow on the other party's process.

**Impact:** Denial of service (crash via stack overflow). In worst case, potential memory corruption leading to code execution.

**Verified:** Yes, by reading the VLA declarations and tracing `branch_sz` to `atoi(argv[...])` with no bounds checks.

---

## Finding 7: Stacking proof out-of-bounds access when branch_sz < 2

**Files:** Multiple files in `batchman/stacking-vole-zk/test/bool/` (e.g., `stack_mat_mul.cpp`, `stack_mat_mul_RO.cpp`, `stack_sha256.cpp`, `stack_sha256_RO.cpp`)

**Example from `stack_mat_mul.cpp:224,286,346`:**

```cpp
// Line 224: Accesses index 1 without checking branch_sz >= 2
gfmul(values[0], values[1], &inter_mul[0]);

// Line 286: Accesses index branch_sz-2; underflows if branch_sz < 2
ios[0]->send_data(&aut[branch_sz-2], sizeof(block));

// Line 346 (BOB side):
if (HIGH64(tmp) == HIGH64(aut[branch_sz-2]) && ...)
```

**Vulnerability:** When `branch_sz == 1`:
- `values[1]` is an out-of-bounds read (line 224)
- `aut[branch_sz-2] = aut[-1]` is an out-of-bounds read (line 286)

When `branch_sz == 0`:
- `values[0]`, `values[1]`, and many other array accesses are out-of-bounds

There is no validation that `branch_sz >= 2` before these accesses.

**Attack path:** If `branch_sz` is derived from protocol negotiation rather than fixed configuration, a malicious party could cause out-of-bounds memory reads on the other party, potentially leaking sensitive data (e.g., VOLE keys from adjacent memory).

**Impact:** Out-of-bounds memory access leading to undefined behavior, potential information leakage, or crash.

**Verified:** Yes, by reading the array accesses at lines 224, 286, and 346 in `stack_mat_mul.cpp` and confirming no bounds check exists.

---

## Finding 8: Integer overflow in matrix dimension computation (int multiplication before promotion to long long)

**Files:** All test files in `batchman/stacking-vole-zk/test/arith/` and `test/bool/`

**Example from `stack_single_disj_matmul.cpp:28-29`:**

```cpp
long long test_n = matrix_sz * matrix_sz;
long long mul_sz = matrix_sz * matrix_sz * matrix_sz;
```

**Vulnerability:** `matrix_sz` is `int` (from `atoi`). The multiplications `matrix_sz * matrix_sz` and `matrix_sz * matrix_sz * matrix_sz` are performed in `int` arithmetic (32-bit signed) BEFORE promotion to `long long`. For `matrix_sz > 46340` (~sqrt(INT_MAX)), the square overflows. For `matrix_sz > 1290`, the cube overflows. The overflowed value is then used for heap allocation sizes and array indexing, leading to undersized allocations and buffer overflows.

**Attack path:** If `matrix_sz` is influenced by protocol parameters, a malicious party could cause integer overflow leading to undersized buffer allocation and subsequent heap buffer overflow.

**Impact:** Heap buffer overflow from undersized allocation, potentially exploitable for code execution.

**Verified:** Yes, by reading lines 28-29 and confirming `matrix_sz` is `int` while multiplication occurs before `long long` promotion.

---

## Finding 9: EdaBits edabits_gen_backend uses int_boo_pr_plus_two with TODO questioning its correctness

**Files:** `JQv1/emp-zk/edabit/edabits.h:63,128-129`, `JQv2/emp-zk/edabit/edabits.h:63,128-129`

**Lines:** 63, 128-129

```cpp
// Line 63:
int_boo_pr_plus_two = Integer(62, PR + 2, PUBLIC); // TODO why????

// Lines 128-129:
f2_to_check[i] = f2_to_check[i].select(
    f2_to_check[i].bits[61], f2_to_check[i] + int_boo_pr_plus_two);
```

**Vulnerability:** The developer's own `TODO why????` comment indicates uncertainty about the correctness of using `PR + 2` instead of `PR`. Analysis shows `PR + 2 = 2^61 + 1`, and adding this value when bit 61 is set in a 62-bit Integer IS mathematically equivalent to subtracting PR (due to modular wrap-around in 62-bit arithmetic: `x + (2^61 + 1) mod 2^62 = x - (2^61 - 1) mod 2^62 = x - PR mod 2^62`).

However, the adjacent comment on line 132 states: `// TODO boolean addition and selection costs a lot, and it should be subtraction`. This indicates the operation may be semantically wrong — the bucketing check adds edabit candidates when it should subtract them, which changes the mathematical relationship being verified. If the edabit candidates should be subtracted rather than added, the `PR + 2` correction constant would be wrong (the correct value for subtraction would be `PR`).

**Attack path:** If the addition vs. subtraction discrepancy is a real bug (as the TODO suggests), the cut-and-choose verification in `edabits_gen_backend` verifies the wrong relationship between edabit pairs, potentially allowing faulty edabits to pass verification.

**Impact:** Potential weakening of the edabit cut-and-choose security parameter. Faulty edabits that should be caught during verification could pass, leading to incorrect bool-to-arith conversions.

**Verified:** Yes, by reading lines 63, 127-130, and the developer TODO comments. The mathematical equivalence of `+PR+2` to `-PR` in 62-bit arithmetic was verified, but the semantic correctness of using addition instead of subtraction (as noted in the TODO) could not be determined without the protocol specification.

---

## Summary

| # | Severity | Finding | Files |
|---|----------|---------|-------|
| 1 | **HIGH** | FloatToInt62 off-by-one for negative values (2's complement vs Mersenne prime) | floats.h (all copies) |
| 2 | **MEDIUM** | FloatToInt62 unconditional implicit bit corrupts zero/denorm/Inf/NaN | floats.h (all copies) |
| 3 | **MEDIUM** | Int62ToFloat converts zero to 0.5 | floats.h (all copies) |
| 4 | **MEDIUM** | FloatToInt62 unguarded left-shift overflow for large floats | floats.h (all copies) |
| 5 | **CRITICAL** | Verifier MAC key delta leaked to prover (HVZK disabled) | stack_single_disj_matmul_oldv.cpp |
| 6 | **LOW** | Stack overflow via VLA sized by unchecked input | Multiple test files |
| 7 | **MEDIUM** | Out-of-bounds access when branch_sz < 2 | Multiple bool test files |
| 8 | **LOW** | Integer overflow in matrix dimension computation | Multiple test files |
| 9 | **LOW** | Questionable PR+2 correction with developer TODO | edabits.h (JQv1, JQv2) |

**Note:** `float_circuit.h` was not found in either JQv1 or JQv2. The JQv1 and JQv2 copies of `edabits.h`, `auth_helper.h`, `floats.h`, and `lowmc.h` are identical in both versions.
