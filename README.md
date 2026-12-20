## HQC: Pre-IPD Constant-Time Hamming Quasi-Cyclic KEM (HQC-1, HQC-3, HQC-5) Go + Assembly Library

> **Pre-IPD Prototype Notice:** `hqc` is an independent pre-IPD constant-time prototype built on the HQC v5.1 parameter sets and FIPS 202 (SHA3-256, SHA3-512, SHAKE256) symmetric schedule, incorporating three pre-IPD specification and constant-time refinements ([technical note](https://doi.org/10.5281/zenodo.25445139)): (1) LSB-first {+1, -1} Green-Machine Dup_m-RM(1,7) Fast Hadamard decoding with branchless 8-bit information-set syndrome tie-breaking, (2) strict trailing-bit canonicality validation on `ek_KEM` and `u`, and (3) unified 192-bit fixed-point Robert Floyd support sampling with non-power-of-two Batcher odd-even merge sorting and constant-time word scatter across key generation, encapsulation, and decapsulation. Because of the LSB-first RM(1,7) layout and unified 192-bit sampler, Known-Answer Test vectors match the companion C99 + Assembly library **[everanium/hqc-c](https://github.com/everanium/hqc-c)** bit-for-bit across all execution tiers rather than upstream rejection-sampled vectors.

[![Go Reference](https://pkg.go.dev/badge/github.com/everanium/hqc.svg)](https://pkg.go.dev/github.com/everanium/hqc)
[![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-green)](https://golangci-lint.run)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](https://github.com/everanium/hqc)
[![License: Apache-2.0 / MIT](https://img.shields.io/badge/License-Apache_2.0_OR_MIT-blue.svg)](#license)

---

## Architecture & Pre-IPD Refinements

- **HQC v5.1 Parameters & Stateful FIPS 202 Schedule**: Implements HQC-1, HQC-3, and HQC-5 over binary cyclic rings GF(2)[X]/(X^n - 1) (n in {17,669, 35,851, 57,637}), domain-separated G (SHA3-512 with suffix `0x00`), H (SHA3-256 with suffix `0x01`), I (SHA3-512 with suffix `0x02`), and J (SHA3-256 with suffix `0x03`), and sequential stateful SHAKE256 streams (`ctx_kem`, `ctx_dk` squeezing (y, x), `ctx_ek` squeezing h, and `ctx_theta` squeezing (r2, e, r1)).
- **Coset-Equivariant Dup_m-RM(1,7) Decoding**: Accumulates {+1, -1} Green-Machine sums over LSB-first RM(1,7) generator masks (`0xAA`, `0xCC`, `0xF0`, `0xFF00`, `0xFFFF0000`, `0xFFFFFFFF00000000`) and ranks 128-point Fast Hadamard lanes via an 8-bit information-set XOR mask projected from coordinates {0, 1, 2, 4, 8, 16, 32, 64} of repetition 0, guaranteeing `Decode(c_b ^ e) = b ^ Decode(e)` across all 256 codewords.
- **Trailing-Bit Canonicality**: `ParsePublicKey*` and `Encaps*` reject public keys with non-zero unused high bits in the trailing byte of s (`0xE0`, `0xF8`, `0xE0`), while `Decaps*` masks u to n bits prior to u * y mod (X^n - 1) and folds raw-wire trailing-bit canonicality into constant-time Fujisaki-Okamoto implicit rejection.
- **Unified 192-Bit Constant-Time Sampling, Hardware Dispatch & Zeroization**: Replaces secret-dependent rejection loops and 32-bit biased fixed-weight sampling with 192-bit fixed-point `multiplyHigh192` (24 * omega bytes per vector, zero hardware DIV instructions), omega-sized Batcher odd-even merge sorting, and SIMD/GPR constant-time word scatter. Dispatches automatically across `avx512` (AVX-512 with 9-VPCLMULQDQ hierarchical Karatsuba 8x8-word leaves and GFNI), `avx2` (AVX2 + PCLMULQDQ / VEX-256 VPCLMULQDQ + GFNI), `pclmul` (SSE4.1 + PCLMULQDQ), `arm64` (NEON + PMULL), and portable 64-bit `purego`. All assembly kernels (`NOSPLIT`, 0-byte frames), value-struct FIPS 202 sponges, and `sync.Pool` arenas scrub working state, stack frames, vector registers, and scratch GPRs before returning (0 allocs/op steady-state on pre-parsed and seed-based paths).

---

## Public API

See **[API.md](API.md)** for complete Go type definitions, function signatures, error values, and zeroization guarantees.

| Category | Exported Symbols | Key / Seed | Ciphertext | Summary |
| :--- | :--- | :---: | :---: | :--- |
| **[Constants & Sizes](API.md#1-types-and-constants)** | `Version{,Major,Minor,Patch}`, `SecretKeySeedSize`, `SharedSecretSize`, `SaltSize`, `HQC{1,3,5}{PublicKey,Ciphertext,Coins,Message}Size` | 32–7,237 B | 4,433–14,421 B | Semantic version constants and byte-length constants for HQC-1, HQC-3, and HQC-5 |
| **[Tier Dispatch & Hygiene](API.md#2-runtime-dispatch-self-test-and-memory-zeroization)** | `TierID`, `TierAuto`, `TierPureGo`, `TierPCLMUL`, `TierAVX2`, `TierAVX512`, `TierARM64`, `TierARMCrypto`, `Tier`, `TierCode`, `AvailableTiers`, `SetTier`, `SetTierCode`, `UseHardwareAcceleration`, `SelfTest`, `Zeroize` | — | — | Runtime ISA dispatch (`HQC_FORCE_TIER` / `HQC_TIER`), CAST `SelfTest`, and DSE-safe `Zeroize` |
| **[Typed KEM (HQC-1/3/5)](API.md#3-strongly-typed-kem-api-hqc-1-hqc-3-hqc-5)** | `PublicKey{1,3,5}`, `ExpandedSecretKey{1,3,5}`, `KeyGen{1,3,5}`, `KeyGenDerand{1,3,5}`, `ParsePublicKey{1,3,5}`, `ExpandSecretKey{1,3,5}`, `DecapsFromSeed{1,3,5}` | 32–7,237 B | 4,433–14,421 B | Compile-time sized KEM handles and zero-allocation `Encaps*` / `Decaps*` methods with `Close()` |
| **[Polymorphic `ParamSet` API](API.md#4-polymorphic-paramset-kem-api)** | `ParamSet` (`HQC1`, `HQC3`, `HQC5`), `PublicKey`, `ExpandedSecretKey`, `KeyGen`, `KeyGenDerand`, `ParsePublicKey`, `ExpandSecretKey`, `Encaps`, `EncapsDerand`, `DecapsFromSeed` | 32–7,237 B | 4,433–14,421 B | Slice-oriented algorithm-agile KEM interface |
| **[Field Primitives](API.md#5-low-level-field-primitives)** | `GF256Mul`, `GF256Inv` | 1 B | 1 B | Constant-time GF(2^8) multiplication and inversion modulo `0x11B` |

---

## Parameter Sets (HQC-1, HQC-3, HQC-5)

| Parameter | HQC-1 (Cat 1) | HQC-3 (Cat 3) | HQC-5 (Cat 5) |
| :--- | :---: | :---: | :---: |
| Ambient prime length n (W words / topMask) | 17,669 (277 / `0x1F`) | 35,851 (561 / `0x7FF`) | 57,637 (901 / `0x1FFFFFFFFF`) |
| Packed polynomial bytes uBytes (unusedMask) | 2,209 (`0xE0`) | 4,482 (`0xF8`) | 7,205 (`0xE0`) |
| Weights omega (y, x) / omega_r, omega_e (r2, e, r1) | 67 / 76, 76 | 101 / 114, 114 | 132 / 150, 150 |
| Concatenated RS[n1, k, 2*delta + 1] + Dup_m-RM(1,7) | RS[46, 16, 31] + Dup_3 | RS[56, 24, 33] + Dup_5 | RS[90, 32, 59] + Dup_5 |
| **Public Key / Ciphertext / Seed / Shared Secret** | **2,241 / 4,433 / 32 / 32 B** | **4,514 / 8,978 / 32 / 32 B** | **7,237 / 14,421 / 32 / 32 B** |
| Model 2 Decryption Failure Rate log2(DFR) | -127.9 (< 2^-127) | -196.4 (< 2^-192) | -257.0 (< 2^-256) |

---

## Benchmarks

Single-goroutine latency in microseconds (µs/op, measured via `go test -bench=. -benchmem`; 0 allocs/op across `KeyGenDerand*`, `PublicKey*.EncapsDerand`, `ExpandedSecretKey*.Decaps`, and `DecapsFromSeed*`):

### 1. x86-64 — Intel Core i7-11700K (Rocket Lake, 3.60 GHz, linux/amd64)

| Operation | `purego` (µs) | `pclmul` (µs) | `avx2` (µs) | `avx512` (µs) | Speedup (`avx512` vs `purego`) |
| :--- | ---: | ---: | ---: | ---: | :---: |
| **HQC-1 KeyGen** | 358.3 | 50.3 | 41.5 | **32.3** | 11.1x |
| **HQC-1 Encaps (`PublicKey1`)** | 691.2 | 79.7 | 64.6 | **48.6** | 14.2x |
| **HQC-1 Encaps (raw pk bytes)** | 722.1 | 95.3 | 77.1 | **59.9** | 12.1x |
| **HQC-1 Decaps (`ExpandedSecretKey1`)** | 1,142.8 | 134.0 | 96.8 | **71.7** | 15.9x |
| **HQC-1 DecapsFromSeed** | 1,506.1 | 192.5 | 144.4 | **108.7** | 13.9x |
| **HQC-3 KeyGen** | 1,067.5 | 118.4 | 92.8 | **70.2** | 15.2x |
| **HQC-3 Encaps (`PublicKey3`)** | 2,019.2 | 192.2 | 150.8 | **109.1** | 18.5x |
| **HQC-3 Encaps (raw pk bytes)** | 2,109.0 | 227.7 | 175.7 | **131.3** | 16.1x |
| **HQC-3 Decaps (`ExpandedSecretKey3`)** | 3,147.8 | 302.0 | 228.1 | **163.8** | 19.2x |
| **HQC-3 DecapsFromSeed** | 4,297.7 | 436.1 | 326.8 | **241.9** | 17.8x |
| **HQC-5 KeyGen** | 2,369.5 | 241.2 | 183.1 | **138.6** | 17.1x |
| **HQC-5 Encaps (`PublicKey5`)** | 4,578.0 | 406.4 | 311.1 | **222.3** | 20.6x |
| **HQC-5 Encaps (raw pk bytes)** | 4,654.1 | 471.7 | 352.8 | **254.5** | 18.3x |
| **HQC-5 Decaps (`ExpandedSecretKey5`)** | 7,187.3 | 640.3 | 476.0 | **330.8** | 21.7x |
| **HQC-5 DecapsFromSeed** | 9,576.8 | 910.2 | 667.9 | **479.0** | 20.0x |
| `PolyMulMod` (HQC-1 / 3 / 5) | 310.2 / 933.1 / 2,149.7 | 17.7 / 52.6 / 129.8 | 13.8 / 40.9 / 100.9 | **9.4 / 27.7 / 71.1** | 30.2x–33.7x |
| `FHT128Decode` (HQC-1 / 3 / 5) | 47.5 / 69.4 / 112.3 | 5.7 / 8.0 / 13.1 | 1.8 / 2.4 / 3.8 | **1.3 / 1.7 / 2.7** | 36.5x–41.6x |
| `RSDecodeCT` (HQC-1 / 3 / 5) | 77.0 / 96.6 / 275.3 | 13.9 / 16.1 / 37.3 | 0.67 / 0.72 / 1.22 | **0.74 / 0.78 / 1.31** | 104.1x–210.2x |

### 2. ARM64 — AWS Graviton4 (c8g.4xlarge, Neoverse-V2, linux/arm64)

| Operation | `purego` (µs) | `arm64` NEON + PMULL (µs) | Speedup (`arm64` vs `purego`) |
| :--- | ---: | ---: | :---: |
| **HQC-1 KeyGen** | 401.6 | **67.2** | 6.0x |
| **HQC-1 Encaps (`PublicKey1`)** | 778.5 | **97.4** | 8.0x |
| **HQC-1 Encaps (raw pk bytes)** | 793.1 | **127.3** | 6.2x |
| **HQC-1 Decaps (`ExpandedSecretKey1`)** | 1,283.1 | **170.9** | 7.5x |
| **HQC-1 DecapsFromSeed** | 1,690.9 | **247.0** | 6.8x |
| **HQC-3 KeyGen** | 1,170.5 | **146.1** | 8.0x |
| **HQC-3 Encaps (`PublicKey3`)** | 2,287.2 | **226.8** | 10.1x |
| **HQC-3 Encaps (raw pk bytes)** | 2,315.1 | **271.7** | 8.5x |
| **HQC-3 Decaps (`ExpandedSecretKey3`)** | 3,548.9 | **369.0** | 9.6x |
| **HQC-3 DecapsFromSeed** | 4,732.5 | **542.0** | 8.7x |
| **HQC-5 KeyGen** | 2,642.4 | **286.7** | 9.2x |
| **HQC-5 Encaps (`PublicKey5`)** | 5,203.8 | **478.7** | 10.9x |
| **HQC-5 Encaps (raw pk bytes)** | 5,254.9 | **557.7** | 9.4x |
| **HQC-5 Decaps (`ExpandedSecretKey5`)** | 8,108.7 | **749.8** | 10.8x |
| **HQC-5 DecapsFromSeed** | 10,771.6 | **1,076.8** | 10.0x |
| `PolyMulMod` (HQC-1 / 3 / 5) | 351.0 / 1,052.9 / 2,429.5 | **19.6 / 56.9 / 140.0** | 17.4x–18.5x |
| `FHT128Decode` (HQC-1 / 3 / 5) | 45.0 / 62.3 / 100.1 | **4.4 / 6.3 / 10.2** | 9.8x–10.2x |
| `RSDecodeCT` (HQC-1 / 3 / 5) | 92.4 / 115.4 / 326.6 | **19.6 / 22.6 / 48.1** | 4.7x–6.8x |

---

## Testing & Benchmarks

```bash
go vet ./...
go test -v -count=1 ./...
go test -race -count=1 ./...
go test -tags purego -count=1 ./...

# Force specific execution tiers:
HQC_FORCE_TIER=purego go test -run=^none -bench=. -benchmem .
HQC_FORCE_TIER=pclmul go test -run=^none -bench=. -benchmem .
HQC_FORCE_TIER=avx2   go test -run=^none -bench=. -benchmem .
HQC_FORCE_TIER=avx512 go test -run=^none -bench=. -benchmem .
HQC_FORCE_TIER=arm64  go test -run=^none -bench=. -benchmem .
```

---

## Release Verification

Release tags, commits, and `SHA256SUMS` manifests (`SHA256SUMS.sig`) are signed with the project Ed25519 signing key:

- **Public key:** `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F andrew@encloud.blue`
- **Fingerprint:** `SHA256:Fo2/bsjgnGr4KtJZgr83Q4NE/ZGeY7dTOx7vzukqvAo`

```sh
printf 'andrew@encloud.blue ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNXVn74pDakH4cj6+Qk5uDVFASGfPL4XdDihoeOlp/F\n' > /tmp/hqc-allowed-signers
git -c gpg.ssh.allowedSignersFile=/tmp/hqc-allowed-signers verify-tag <tag>
ssh-keygen -Y verify -f /tmp/hqc-allowed-signers -I andrew@encloud.blue -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

---

## License

Dual-licensed under either:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

Copyright (c) 2026 Andrey Kuvshinov.
