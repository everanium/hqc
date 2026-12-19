package hqc

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// TierID identifies a hardware or software execution tier.
type TierID int

// Hardware acceleration tier constants.
const (
	TierAuto      TierID = 0
	TierPureGo    TierID = 1
	TierPCLMUL    TierID = 2
	TierAVX2      TierID = 3
	TierAVX512    TierID = 4
	TierARM64     TierID = 5
	TierARMCrypto TierID = TierARM64
)

// Hardware capability flags detected at initialization (read-only after init).
var (
	hasPCLMUL bool
	hasAVX2   bool
	hasAVX512 bool
	hasARM64  bool
)

var (
	tierMu         sync.Mutex
	activeTierCode int32
)

func init() {
	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = probeCPU()
	_ = setTierLocked("auto")
	applyEnvTier()
}

func setTierLocked(tier string) error {
	normalized := strings.ToLower(strings.TrimSpace(tier))
	switch normalized {
	case "auto":
		switch {
		case hasAVX512:
			atomic.StoreInt32(&activeTierCode, int32(TierAVX512))
		case hasAVX2:
			atomic.StoreInt32(&activeTierCode, int32(TierAVX2))
		case hasPCLMUL:
			atomic.StoreInt32(&activeTierCode, int32(TierPCLMUL))
		case hasARM64:
			atomic.StoreInt32(&activeTierCode, int32(TierARM64))
		default:
			atomic.StoreInt32(&activeTierCode, int32(TierPureGo))
		}
		return nil
	case "avx512":
		if !hasAVX512 {
			return fmt.Errorf("hqc: host CPU lacks AVX-512F/BW/DQ/VL + VPCLMULQDQ + GFNI")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierAVX512))
	case "avx2", "vex", "vpclmulavx2":
		if !hasAVX2 {
			return fmt.Errorf("hqc: host CPU lacks AVX + AVX2 + BMI1 + SSE4.1 + PCLMULQDQ")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierAVX2))
	case "pclmul", "sse41":
		if !hasPCLMUL {
			return fmt.Errorf("hqc: host CPU lacks SSE4.1 + PCLMULQDQ")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierPCLMUL))
	case "arm64", "neon", "pmull", "sve", "sve2":
		if !hasARM64 {
			return fmt.Errorf("hqc: host CPU lacks ARM64 NEON + PMULL")
		}
		atomic.StoreInt32(&activeTierCode, int32(TierARM64))
	case "purego", "purec", "scalar", "gpr":
		atomic.StoreInt32(&activeTierCode, int32(TierPureGo))
	default:
		return fmt.Errorf("hqc: unknown tier %q (want: avx512, avx2/vex/vpclmulavx2, pclmul/sse41, arm64/neon/pmull/sve/sve2, purego/purec/scalar/gpr, auto)", tier)
	}
	return nil
}

func applyEnvTier() {
	for _, key := range []string{"HQC_FORCE_TIER", "HQC_TIER"} {
		if val := os.Getenv(key); val != "" {
			if err := SetTier(val); err != nil {
				fmt.Fprintf(os.Stderr, "hqc: invalid %s=%q: %v\n", key, val, err)
			}
			return
		}
	}
}

// Tier returns the currently active execution tier name:
// "avx512", "avx2", "pclmul", "arm64", or "purego".
func Tier() string {
	switch TierCode() {
	case TierAVX512:
		return "avx512"
	case TierAVX2:
		return "avx2"
	case TierPCLMUL:
		return "pclmul"
	case TierARM64:
		return "arm64"
	default:
		return "purego"
	}
}

// TierCode returns the TierID of the active execution tier.
func TierCode() TierID {
	return TierID(atomic.LoadInt32(&activeTierCode))
}

// AvailableTiers returns the ordered list of execution tier names supported on
// the current CPU (always starting with "purego").
func AvailableTiers() []string {
	tiers := []string{"purego"}
	if hasPCLMUL {
		tiers = append(tiers, "pclmul")
	}
	if hasAVX2 {
		tiers = append(tiers, "avx2")
	}
	if hasAVX512 {
		tiers = append(tiers, "avx512")
	}
	if hasARM64 {
		tiers = append(tiers, "arm64")
	}
	return tiers
}

// SetTier overrides the active acceleration tier by name. Accepted canonical
// names and aliases: "auto", "avx512", "avx2"/"vex"/"vpclmulavx2",
// "pclmul"/"sse41", "arm64"/"neon"/"pmull"/"sve"/"sve2", and
// "purego"/"purec"/"scalar"/"gpr".
func SetTier(name string) error {
	tierMu.Lock()
	defer tierMu.Unlock()
	return setTierLocked(name)
}

// SetTierCode overrides the active acceleration tier by TierID.
func SetTierCode(id TierID) error {
	switch id {
	case TierAuto:
		return SetTier("auto")
	case TierPureGo:
		return SetTier("purego")
	case TierPCLMUL:
		return SetTier("pclmul")
	case TierAVX2:
		return SetTier("avx2")
	case TierAVX512:
		return SetTier("avx512")
	case TierARM64:
		return SetTier("arm64")
	default:
		return fmt.Errorf("hqc: unknown TierID %d", id)
	}
}

// UseHardwareAcceleration reports whether hardware SIMD / carry-less
// multiplication acceleration is available and currently enabled.
func UseHardwareAcceleration() bool {
	return (hasPCLMUL || hasAVX2 || hasAVX512 || hasARM64) && TierCode() != TierPureGo
}

// Zeroize overwrites all bytes in b with zeros and prevents dead-store
// elimination via runtime.KeepAlive.
func Zeroize(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
