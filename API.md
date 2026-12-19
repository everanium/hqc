## Public API Reference (`github.com/everanium/hqc`)

Complete reference for all exported constants, types, errors, methods, and functions in package `hqc` ([`constants.go`](constants.go), [`cpu.go`](cpu.go), [`hqc.go`](hqc.go)).
For architectural details, cryptographic specification refinements, and benchmarks, see [`README.md`](README.md).
Companion C99 + Assembly + PQClean + SUPERCOP reference library: **[`everanium/hqc-c`](https://github.com/everanium/hqc-c)**.

---

## Table of Contents

1. [Types and Constants](#1-types-and-constants)
2. [Runtime Dispatch, Self-Test, and Memory Zeroization](#2-runtime-dispatch-self-test-and-memory-zeroization)
3. [Strongly-Typed KEM API (`HQC-1`, `HQC-3`, `HQC-5`)](#3-strongly-typed-kem-api-hqc-1-hqc-3-hqc-5)
4. [Polymorphic `ParamSet` KEM API](#4-polymorphic-paramset-kem-api)
5. [Low-Level Field Primitives](#5-low-level-field-primitives)
6. [Errors](#6-errors)
7. [Zeroization & Stack Hygiene Guarantees](#7-zeroization--stack-hygiene-guarantees)
8. [Usage Examples](#8-usage-examples)

---

### 1. Types and Constants

#### 1.1 Execution Tier Type and Constants (`cpu.go`)

`type TierID int` identifies a hardware or software execution tier returned by `TierCode()` and accepted by `SetTierCode(id TierID)`.

| Constant | Type | Value | Tier Name (`Tier()`) | Accepted Aliases (`SetTier`) | Required ISA Extensions |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `TierAuto` | `TierID` | `0` | (auto-select) | `"auto"` | Selects the highest supported hardware tier at initialization |
| `TierPureGo` | `TierID` | `1` | `"purego"` | `"purego"`, `"purec"`, `"scalar"`, `"gpr"` | Portable constant-time 64-bit software implementation (all architectures) |
| `TierPCLMUL` | `TierID` | `2` | `"pclmul"` | `"pclmul"`, `"sse41"` | `x86-64` `SSE4.1 + PCLMULQDQ` (128-bit XMM) |
| `TierAVX2` | `TierID` | `3` | `"avx2"` | `"avx2"`, `"vex"`, `"vpclmulavx2"` | `x86-64` `AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ` + OS XSAVE YMM |
| `TierAVX512` | `TierID` | `4` | `"avx512"` | `"avx512"` | `x86-64` `AVX-512F + AVX-512BW + AVX-512DQ + AVX-512VL + VPCLMULQDQ + GFNI` + OS XSAVE ZMM |
| `TierARM64` | `TierID` | `5` | `"arm64"` | `"arm64"`, `"neon"`, `"pmull"`, `"sve"`, `"sve2"` | `ARM64` `NEON (ASIMD) + PMULL (FEAT_PMULL)` |
| `TierARMCrypto` | `TierID` | `5` | `"arm64"` | — | Alias for `TierARM64` |

#### 1.2 Version and KEM Byte-Size Constants (`constants.go`)

| Constant | Value | Description |
| :--- | :---: | :--- |
| `Version` | `"0.1.0"` | Semantic version string of `hqc` |
| `VersionMajor` | `0` | Major version number |
| `VersionMinor` | `1` | Minor version number |
| `VersionPatch` | `0` | Patch version number |
| `SecretKeySeedSize` | `32` | 256-bit secret key seed size (`seed_KEM`) in bytes across all parameter sets |
| `SharedSecretSize` | `32` | 256-bit KEM shared secret size (`K`) in bytes across all parameter sets |
| `SaltSize` | `16` | 128-bit per-ciphertext salt size in bytes across all parameter sets |
| `HQC1PublicKeySize` | `2241` | Serialized public key size for `HQC-1` (`seed_ek [32] \|\| s [2209]`) |
| `HQC1CiphertextSize` | `4433` | Serialized ciphertext size for `HQC-1` (`u [2209] \|\| v [2208] \|\| salt [16]`) |
| `HQC1CoinsSize` | `32` | Derandomized encapsulation coins length for `HQC-1` (`m [16] \|\| salt [16]`) |
| `HQC1MessageSize` | `16` | Internal message payload size `k` in bytes for `HQC-1` |
| `HQC3PublicKeySize` | `4514` | Serialized public key size for `HQC-3` (`seed_ek [32] \|\| s [4482]`) |
| `HQC3CiphertextSize` | `8978` | Serialized ciphertext size for `HQC-3` (`u [4482] \|\| v [4480] \|\| salt [16]`) |
| `HQC3CoinsSize` | `40` | Derandomized encapsulation coins length for `HQC-3` (`m [24] \|\| salt [16]`) |
| `HQC3MessageSize` | `24` | Internal message payload size `k` in bytes for `HQC-3` |
| `HQC5PublicKeySize` | `7237` | Serialized public key size for `HQC-5` (`seed_ek [32] \|\| s [7205]`) |
| `HQC5CiphertextSize` | `14421` | Serialized ciphertext size for `HQC-5` (`u [7205] \|\| v [7200] \|\| salt [16]`) |
| `HQC5CoinsSize` | `48` | Derandomized encapsulation coins length for `HQC-5` (`m [32] \|\| salt [16]`) |
| `HQC5MessageSize` | `32` | Internal message payload size `k` in bytes for `HQC-5` |

#### 1.3 Parameter Set Identifier (`hqc.go`)

`type ParamSet uint8` enumerates the three HQC security categories:
- `HQC1 ParamSet = 1` (`"HQC-1"`, NIST Category 1)
- `HQC3 ParamSet = 3` (`"HQC-3"`, NIST Category 3)
- `HQC5 ParamSet = 5` (`"HQC-5"`, NIST Category 5)

Methods on `ParamSet`:
- `(ps ParamSet) Valid() bool`
- `(ps ParamSet) String() string`
- `(ps ParamSet) PublicKeySize() int`
- `(ps ParamSet) CiphertextSize() int`
- `(ps ParamSet) CoinsSize() int`
- `(ps ParamSet) MessageSize() int`
- `(ps ParamSet) SecretKeySeedSize() int`
- `(ps ParamSet) SharedSecretSize() int`

---

### 2. Runtime Dispatch, Self-Test, and Memory Zeroization

Runtime CPU tier introspection/override, Known-Answer Self-Test (CAST), and DSE-resistant buffer scrubbing ([`cpu.go`](cpu.go), [`hqc.go`](hqc.go)).

| Function Signature | Return Type | Description |
| :--- | :---: | :--- |
| `Tier() string` | `string` | Active dispatch tier name: `"avx512"`, `"avx2"`, `"pclmul"`, `"arm64"`, or `"purego"` |
| `TierCode() TierID` | `TierID` | Active dispatch tier identifier (`TierPureGo`..`TierARM64`) |
| `AvailableTiers() []string` | `[]string` | Ordered slice of execution tier names supported on the current CPU (always begins with `"purego"`) |
| `SetTier(name string) error` | `error` | Overrides the active tier by canonical name or alias; also configurable at startup via `HQC_FORCE_TIER` or `HQC_TIER` |
| `SetTierCode(id TierID) error` | `error` | Overrides the active tier by `TierID` (`TierAuto`..`TierARM64`) |
| `UseHardwareAcceleration() bool` | `bool` | Reports whether hardware SIMD / carry-less multiplication acceleration is available and currently active |
| `SelfTest() error` | `error` | Executes a deterministic Known-Answer Self-Test across `GF(2^8)` inversion, `HQC-1` encapsulation/decapsulation, and implicit rejection |
| `Zeroize(b []byte)` | — | Overwrites `b` with zeros and prevents dead-store elimination via `clear(b); runtime.KeepAlive(b)` |

---

### 3. Strongly-Typed KEM API (`HQC-1`, `HQC-3`, `HQC-5`)

Compile-time sized types and functions for high-throughput, goroutine-safe key generation, encapsulation, and decapsulation ([`hqc.go`](hqc.go)). `PublicKey{1,3,5}` caches the expanded public polynomial `h` and `h_ek = H(ek_KEM)`, while `ExpandedSecretKey{1,3,5}` caches `(h, s, x, y, h_ek, sigma)` protected by a `sync.RWMutex` for concurrent `Decaps` and race-free `Close()`.

#### 3.1 `HQC-1` Functions and Methods

| Signature | Description |
| :--- | :--- |
| `KeyGen1() (pk [2241]byte, dkSeed [32]byte, err error)` | Generates a fresh `HQC-1` keypair from `crypto/rand` |
| `KeyGenDerand1(seed *[32]byte) (pk [2241]byte, dkSeed [32]byte)` | Deterministically generates an `HQC-1` keypair from `seed` (`0 allocs/op`) |
| `ParsePublicKey1(pkBytes []byte) (*PublicKey1, error)` | Parses `pkBytes`, rejecting invalid lengths or non-zero bits in `pkBytes[2240] & 0xE0` |
| `(*PublicKey1) Bytes() []byte` | Returns a copy of the serialized 2,241-byte public key |
| `(*PublicKey1) Encaps() (ct [4433]byte, ss [32]byte, err error)` | Samples fresh coins from `crypto/rand` and encapsulates a 32-byte shared secret |
| `(*PublicKey1) EncapsDerand(coins *[32]byte) (ct [4433]byte, ss [32]byte)` | Deterministically encapsulates under `coins` (`0 allocs/op`) |
| `(*PublicKey1) EncapsDerandInto(ctOut *[4433]byte, ssOut *[32]byte, coins *[32]byte)` | Zero-return-copy deterministic encapsulation directly into caller pointers |
| `ExpandSecretKey1(dkSeed *[32]byte) *ExpandedSecretKey1` | Expands a 32-byte `dkSeed` into an in-memory `ExpandedSecretKey1` |
| `(*ExpandedSecretKey1) PublicKey() *PublicKey1` | Returns a copy of the associated `PublicKey1` |
| `(*ExpandedSecretKey1) PublicKeyBytes() []byte` | Returns a copy of the serialized 2,241-byte public key |
| `(*ExpandedSecretKey1) Decaps(ct []byte) (ss [32]byte, err error)` | Constant-time CCA2 decapsulation with implicit rejection (`0 allocs/op`) |
| `(*ExpandedSecretKey1) DecapsInto(ssOut *[32]byte, ct []byte) error` | Zero-return-copy constant-time decapsulation directly into `ssOut` |
| `(*ExpandedSecretKey1) Close()` | Scrubs all secret polynomial and `sigma` fields in place; subsequent `Decaps` return `ErrClosed` |
| `DecapsFromSeed1(dkSeed *[32]byte, ct []byte) (ss [32]byte, err error)` | One-shot seed expansion, decapsulation, and immediate zeroization (`0 allocs/op`) |

#### 3.2 `HQC-3` and `HQC-5` Functions and Methods

`HQC-3` and `HQC-5` provide symmetric types and functions with their respective compile-time array sizes:
- **`HQC-3`** (`pk [4514]byte`, `ct [8978]byte`, `coins [40]byte`):
  `PublicKey3`, `ExpandedSecretKey3`, `KeyGen3`, `KeyGenDerand3`, `ParsePublicKey3`, `ExpandSecretKey3`, `DecapsFromSeed3`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.
- **`HQC-5`** (`pk [7237]byte`, `ct [14421]byte`, `coins [48]byte`):
  `PublicKey5`, `ExpandedSecretKey5`, `KeyGen5`, `KeyGenDerand5`, `ParsePublicKey5`, `ExpandSecretKey5`, `DecapsFromSeed5`, plus identical `.Bytes()`, `.Encaps()`, `.EncapsDerand()`, `.EncapsDerandInto()`, `.PublicKey()`, `.PublicKeyBytes()`, `.Decaps()`, `.DecapsInto()`, and `.Close()` methods.

---

### 4. Polymorphic `ParamSet` KEM API

Slice-oriented wrappers dispatching across `HQC1`, `HQC3`, and `HQC5`:

| Signature | Description |
| :--- | :--- |
| `KeyGen(ps ParamSet) (pk, dkSeed []byte, err error)` | Generates a fresh keypair for `ps` |
| `KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error)` | Deterministic key generation from a 32-byte `seed` |
| `ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error)` | Parses and canonicality-validates `pkBytes` (`0xE0` / `0xF8` / `0xE0` unused high-bit check) |
| `(*PublicKey) ParamSet() ParamSet` | Returns `HQC1`, `HQC3`, or `HQC5` |
| `(*PublicKey) Bytes() []byte` | Returns a copy of the serialized public key |
| `(*PublicKey) Encaps() (ct, ss []byte, err error)` | Randomized encapsulation on a parsed `*PublicKey` |
| `(*PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error)` | Deterministic encapsulation on a parsed `*PublicKey` |
| `ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error)` | Expands a 32-byte `dkSeed` for `ps` |
| `(*ExpandedSecretKey) ParamSet() ParamSet` | Returns `HQC1`, `HQC3`, or `HQC5` |
| `(*ExpandedSecretKey) PublicKey() *PublicKey` | Returns the associated `*PublicKey` |
| `(*ExpandedSecretKey) Decaps(ct []byte) (ss []byte, err error)` | Constant-time CCA2 decapsulation with implicit rejection |
| `(*ExpandedSecretKey) Close()` | Scrubs all secret key material in place |
| `Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error)` | One-shot public-key parse + randomized encapsulation |
| `EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error)` | One-shot public-key parse + deterministic encapsulation |
| `DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error)` | One-shot secret-seed expansion, decapsulation, and zeroization |

---

### 5. Low-Level Field Primitives

Exported `GF(2^8)` arithmetic primitives over `GF(2)[z] / (z^8 + z^4 + z^3 + z + 1)` (`0x11B`, primitive root `alpha = 0x03`) ([`hqc.go`](hqc.go)):

| Function Signature | Domain / Width | Description |
| :--- | :---: | :--- |
| `GF256Mul(a, b byte) byte` | `GF(2^8)` (1 B) | Constant-time multiplication in `GF(2)[z] / (z^8 + z^4 + z^3 + z + 1)` (`0x11B`) |
| `GF256Inv(a byte) byte` | `GF(2^8)` (1 B) | Constant-time inversion `a^254` in `GF(2^8)` modulo `0x11B` (`0 -> 0`) |

---

### 6. Errors

| Error Variable | Trigger Condition |
| :--- | :--- |
| `ErrInvalidParamSet` | Unknown `ParamSet` value passed to polymorphic KEM functions |
| `ErrInvalidPublicKey` | Public key byte slice has wrong length or non-zero bits in the unused high bits of its final byte |
| `ErrInvalidSeedLength` | Secret seed (`!= 32` B) or encapsulation coins (`!= 32 / 40 / 48` B) has wrong length |
| `ErrInvalidCiphertext` | Ciphertext byte slice length does not match `HQC{1,3,5}CiphertextSize` (content tampers never return an error; they trigger constant-time implicit rejection) |
| `ErrClosed` | `Decaps` or `DecapsInto` invoked on an `ExpandedSecretKey*` after `Close()` |

---

### 7. Zeroization & Stack Hygiene Guarantees

1. **Zero-Allocation Value-Struct `FIPS 202` Sponges:** All `SHAKE256`, `SHA3-256`, and `SHA3-512` calls execute on stack-allocated value structs (`shake256State`, `sha3Sponge`) scrubbed via `clear` + `runtime.KeepAlive`, avoiding external `sha3.Clone()` heap-escape copies.
2. **Pooled Scratch Arenas (`0 allocs/op` Hot Paths):** `kemScratchPool`, `seedKeyPool`, and `polyMulPool` reuse polynomial and stream buffers across calls and scrub active ranges prior to `sync.Pool.Put`.
3. **Sibling Stack-Frame & GPR Scrubbing:** Every portable kernel (`keccakF1600PureGo`, `polyMulModPureGo`, `fht128DecodePureGo`, `rsEncodePureGo`, `rsDecodeCTPureGo`) and composite KEM operation (`keygenCore`, `keygenPublicOnlyCore`, `encapsParsedCore`, `decapsExpandedCore`, `decapsFromSeedCore`) executes its body inside a `//go:noinline` helper paired with stack pre-growth and sibling stack/GPR scrubbing (`preGrowSoftwareStack`, `wipeSoftwareStack`, `wipeKernelStack`).
4. **Concurrency-Safe `Close()`:** `ExpandedSecretKey{1,3,5}.Close()` acquires an exclusive write lock, zeroes `x`, `y`, and `sigma` in place without mutating slice headers, and marks the handle closed.
5. **Canary-Verified Residue Tests:** `TestFusedKernelsLeaveNoSecretInFrame` (`hqc_zeroize*_test.go`) verifies both positive and negative stack/SIMD/GPR canary controls across all supported execution tiers.

---

### 8. Usage Examples

```go
package main

import (
	"bytes"
	"fmt"

	"github.com/everanium/hqc"
)

func main() {
	if err := hqc.SelfTest(); err != nil {
		panic(err)
	}

	for _, ps := range []hqc.ParamSet{hqc.HQC1, hqc.HQC3, hqc.HQC5} {
		pkBytes, dkSeed, err := hqc.KeyGen(ps)
		if err != nil {
			panic(err)
		}
		sk, err := hqc.ExpandSecretKey(ps, dkSeed)
		if err != nil {
			panic(err)
		}
		hqc.Zeroize(dkSeed)

		ct, ssEnc, err := hqc.Encaps(ps, pkBytes)
		if err != nil {
			panic(err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s: ok=%v pk=%dB ct=%dB\n", ps, bytes.Equal(ssEnc, ssDec), len(pkBytes), len(ct))

		hqc.Zeroize(ssEnc)
		hqc.Zeroize(ssDec)
		sk.Close()
	}
}
```
