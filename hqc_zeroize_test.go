package hqc

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"unsafe"
)

var hqcSink uint64

//go:noinline
func leakyHQCFrame(secret uint64, i int) {
	var frame [64]uint64
	for j := range frame {
		frame[j] = secret
	}
	hqcSink = frame[(i+1)%len(frame)]
}

func bytesToNonZeroWords(bufs ...[]byte) []uint64 {
	var out []uint64
	for _, b := range bufs {
		for i := 0; i+8 <= len(b); i += 8 {
			wLE := binary.LittleEndian.Uint64(b[i : i+8])
			if wLE != 0 {
				out = append(out, wLE)
			}
			if wNat := binary.NativeEndian.Uint64(b[i : i+8]); wNat != 0 && wNat != wLE {
				out = append(out, wNat)
			}
		}
	}
	return out
}

func u64SliceToNonZeroWords(slices ...[]uint64) []uint64 {
	var out []uint64
	for _, s := range slices {
		for _, w := range s {
			if w != 0 && w != hqcResidueSentinel {
				out = append(out, w)
			}
		}
	}
	return out
}

func isNonTrivialWord32(u uint32) bool {
	return u != 0 && u != uint32(hqcResidueSentinel&0xFFFFFFFF) &&
		(u&0xff) != 0 && ((u>>8)&0xff) != 0 && ((u>>16)&0xff) != 0 && ((u>>24)&0xff) != 0
}

func matchWord32On32Bit(w, t uint64) (uint64, bool) {
	if unsafe.Sizeof(uintptr(0)) != 4 {
		return 0, false
	}
	wLo := uint32(w)
	wHi := uint32(w >> 32)
	tLo := uint32(t)
	tHi := uint32(t >> 32)
	if isNonTrivialWord32(tLo) && (wLo == tLo || wHi == tLo) {
		return uint64(tLo), true
	}
	if isNonTrivialWord32(tHi) && (wLo == tHi || wHi == tHi) {
		return uint64(tHi), true
	}
	return 0, false
}

func scanForHQCWords(window *[hqcTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	if t, off, ok := scanForHQCWordsInStack(window, targets); ok {
		return t, off, true
	}
	return scanForHQCWordsInRegs(window, targets)
}

func scanForHQCWordsInStack(window *[hqcTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := 0; i < hqcStackWords; i++ {
		w := window[i]
		if w == 0 || w == hqcResidueSentinel {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
			if m32, ok := matchWord32On32Bit(w, t); ok {
				return m32, i * 8, true
			}
		}
	}
	return 0, 0, false
}

func scanForHQCWordsInRegs(window *[hqcTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := hqcStackWords; i < len(window); i++ {
		w := window[i]
		if w == 0 {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
		}
	}
	return 0, 0, false
}

// TestFusedKernelsLeaveNoSecretInFrame verifies that every hardware-accelerated
// and software-fallback primitive in hqc wipes its vector registers, scratch
// GPRs, and stack frame slots before returning across all supported tiers.
func TestFusedKernelsLeaveNoSecretInFrame(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping raw stack/register frame inspection under -race instrumentation")
	}
	res := new([hqcTotalWords]uint64)

	t.Run("NegativeControl_Stack", func(t *testing.T) {
		const canary = uint64(0xCAFEBABE13579BDF)
		idx := 3
		written := captureHQCFrameAndRegResidue(func() {
			leakyHQCFrame(canary, idx)
		}, res)
		runtime.KeepAlive(hqcSink)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForHQCWordsInStack(res, []uint64{canary}); !found {
			t.Fatal("negative control failed: stack canary written to callee frame was not observed in stack window")
		}
	})

	t.Run("NegativeControl_SIMDAndGPR", func(t *testing.T) {
		if !hasSIMDRegProbe {
			t.Skip("register probe assembly not active on this build target")
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xFEEDFACECAFEBEEF)
		masked := secret ^ mask
		written := captureHQCFrameAndRegResidue(func() {
			dirtySIMDRegForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForHQCWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("negative control failed: register canary left in SIMD/GPR was not observed by post-RET register dump")
		}
	})

	testHQCArchAsmNegativeControls(t, res)

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// 1. Direct architecture assembly kernels
			if tier != "purego" {
				testHQCArchAsmKernels(t, tier, res)
			}

			// 2. Dispatched Keccak-f[1600] & FIPS 202 sponges (SHAKE256, SHA3-256, SHA3-512)
			origKeccak := new([25]uint64)
			workKeccak := new([25]uint64)
			for i := 0; i < 25; i++ {
				origKeccak[i] = uint64(0x21436587A9CBED0F) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
			}
			*workKeccak = *origKeccak
			if written := captureHQCFrameAndRegResidue(func() {
				dispatchKeccakF1600(workKeccak)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchKeccakF1600: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, u64SliceToNonZeroWords(origKeccak[:], workKeccak[:])); found {
				t.Fatalf("[%s] dispatchKeccakF1600 leaked word %#016x at offset %d", tier, word, off)
			}

			fipsIn := new([96]byte)
			fipsOut64 := new([64]byte)
			fipsOut32 := new([32]byte)
			for i := range fipsIn {
				fipsIn[i] = byte(0x41 + i*5)
			}
			if written := captureHQCFrameAndRegResidue(func() {
				preGrowSoftwareStack([9][8]uint64{})
				shake256Into(fipsOut64[:], fipsIn[:])
				wipeSoftwareStack([9][8]uint64{})
			}, res); written == 0 {
				t.Fatalf("[%s] shake256Into: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(fipsIn[:], fipsOut64[:])); found {
				t.Fatalf("[%s] shake256Into leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureHQCFrameAndRegResidue(func() {
				preGrowSoftwareStack([9][8]uint64{})
				sha3_256Into(fipsOut32, fipsIn[:])
				wipeSoftwareStack([9][8]uint64{})
			}, res); written == 0 {
				t.Fatalf("[%s] sha3_256Into: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(fipsIn[:], fipsOut32[:])); found {
				t.Fatalf("[%s] sha3_256Into leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureHQCFrameAndRegResidue(func() {
				preGrowSoftwareStack([9][8]uint64{})
				sha3_512Into(fipsOut64, fipsIn[:])
				wipeSoftwareStack([9][8]uint64{})
			}, res); written == 0 {
				t.Fatalf("[%s] sha3_512Into: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(fipsIn[:], fipsOut64[:])); found {
				t.Fatalf("[%s] sha3_512Into leaked word %#016x at offset %d", tier, word, off)
			}

			// 3. Dispatched PolyMulMod, RSEncode, FHT128Decode, and RSDecodeCT
			polyA := new([277]uint64)
			polyB := new([277]uint64)
			polyOut := new([277]uint64)
			for i := 0; i < 277; i++ {
				polyA[i] = uint64(0x3141592653589793) ^ (uint64(i+1) * 0x94D049BB133111EB)
				polyB[i] = uint64(0x2718281828459045) ^ (uint64(i+5) * 0xD1B54A32D192ED03)
			}
			polyA[276] &= 0x1f
			polyB[276] &= 0x1f
			if written := captureHQCFrameAndRegResidue(func() {
				dispatchPolyMulMod(polyOut[:], polyA[:], polyB[:], 277, 17669)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchPolyMulMod: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, u64SliceToNonZeroWords(polyA[:16], polyB[:16], polyOut[:16])); found {
				t.Fatalf("[%s] dispatchPolyMulMod leaked word %#016x at offset %d", tier, word, off)
			}

			rsMsg := new([16]byte)
			rsCW := new([46]byte)
			rsDec := new([16]byte)
			for i := 0; i < 16; i++ {
				rsMsg[i] = byte(0x37 + i*13)
			}
			if written := captureHQCFrameAndRegResidue(func() {
				dispatchRSEncode(rsCW[:], rsMsg[:], 46, 16, 15, rsGen15[:])
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchRSEncode: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(rsMsg[:], rsCW[:])); found {
				t.Fatalf("[%s] dispatchRSEncode leaked word %#016x at offset %d", tier, word, off)
			}

			rmWords := new([276]uint64)
			fhtRX := new([46]byte)
			encodeRSRMIntoWords(rmWords[:], rsMsg[:], &specHQC1, rsCW[:])
			if written := captureHQCFrameAndRegResidue(func() {
				dispatchFHT128Decode(fhtRX[:], rmWords[:], 46, 3)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchFHT128Decode: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(fhtRX[:])); found {
				t.Fatalf("[%s] dispatchFHT128Decode leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureHQCFrameAndRegResidue(func() {
				_ = dispatchRSDecodeCT(rsDec[:], rsCW[:], 46, 16, 15)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchRSDecodeCT: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(rsCW[:], rsDec[:])); found {
				t.Fatalf("[%s] dispatchRSDecodeCT leaked word %#016x at offset %d", tier, word, off)
			}

			// 4. Full HQC-1 KeyGen / EncapsDerand / Decaps secret zeroization
			dkSeed := new([32]byte)
			coins := new([32]byte)
			for i := 0; i < 32; i++ {
				dkSeed[i] = byte(0x6B + i*5)
				coins[i] = byte(0x9D + i*3)
			}
			var sk *ExpandedSecretKey1
			if written := captureHQCFrameAndRegResidue(func() {
				sk = ExpandSecretKey1(dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandSecretKey1: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(dkSeed[:], sk.sigma[:])); found {
				t.Fatalf("[%s] ExpandSecretKey1 leaked secret word %#016x at offset %d", tier, word, off)
			}

			pk := sk.PublicKey()
			ctOut := new([HQC1CiphertextSize]byte)
			ssEnc := new([SharedSecretSize]byte)
			if written := captureHQCFrameAndRegResidue(func() {
				pk.EncapsDerandInto(ctOut, ssEnc, coins)
			}, res); written == 0 {
				t.Fatalf("[%s] EncapsDerandInto: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(coins[:16], ssEnc[:])); found {
				t.Fatalf("[%s] EncapsDerandInto leaked secret word %#016x at offset %d", tier, word, off)
			}

			ssDec := new([SharedSecretSize]byte)
			if written := captureHQCFrameAndRegResidue(func() {
				if err := sk.DecapsInto(ssDec, ctOut[:]); err != nil {
					t.Errorf("DecapsInto failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsInto: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(coins[:16], sk.sigma[:], ssDec[:])); found {
				t.Fatalf("[%s] DecapsInto leaked secret word %#016x at offset %d", tier, word, off)
			}

			// Value-returning Decaps leaves zero internal secret key/message residue
			ssVal := new([SharedSecretSize]byte)
			if written := captureHQCFrameAndRegResidue(func() {
				var err error
				*ssVal, err = sk.Decaps(ctOut[:])
				if err != nil {
					t.Errorf("Decaps failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] Decaps: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(coins[:16], sk.sigma[:])); found {
				t.Fatalf("[%s] Decaps leaked internal secret word %#016x at offset %d", tier, word, off)
			}

			// 5. Polymorphic slice-returning wrappers leave zero ss / dkSeed copies on stack or SIMD regs
			var pkSlice, dkSlice []byte
			if written := captureHQCFrameAndRegResidue(func() {
				var err error
				pkSlice, dkSlice, err = KeyGenDerand(HQC1, dkSeed[:])
				if err != nil {
					t.Errorf("KeyGenDerand failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(dkSlice)); found {
				t.Fatalf("[%s] KeyGenDerand leaked dkSeed word %#016x at offset %d", tier, word, off)
			}

			polyPK, err := ParsePublicKey(HQC1, pkSlice)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			var polyCT, polySSEnc []byte
			if written := captureHQCFrameAndRegResidue(func() {
				var err error
				polyCT, polySSEnc, err = polyPK.EncapsDerand(coins[:])
				if err != nil {
					t.Errorf("polyPK.EncapsDerand failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] polyPK.EncapsDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(coins[:16], polySSEnc)); found {
				t.Fatalf("[%s] polyPK.EncapsDerand leaked ss/coins word %#016x at offset %d", tier, word, off)
			}

			polySK, err := ExpandSecretKey(HQC1, dkSlice)
			if err != nil {
				t.Fatalf("ExpandSecretKey: %v", err)
			}
			var polySSDec []byte
			if written := captureHQCFrameAndRegResidue(func() {
				var err error
				polySSDec, err = polySK.Decaps(polyCT)
				if err != nil {
					t.Errorf("polySK.Decaps failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] polySK.Decaps: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(coins[:16], sk.sigma[:], polySSDec)); found {
				t.Fatalf("[%s] polySK.Decaps leaked ss/secret word %#016x at offset %d", tier, word, off)
			}
			polySK.Close()

			var seedSSDec []byte
			if written := captureHQCFrameAndRegResidue(func() {
				var err error
				seedSSDec, err = DecapsFromSeed(HQC1, dkSlice, polyCT)
				if err != nil {
					t.Errorf("DecapsFromSeed failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeed: probe missed stack window", tier)
			}
			if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(dkSlice, coins[:16], sk.sigma[:], seedSSDec)); found {
				t.Fatalf("[%s] DecapsFromSeed leaked ss/secret word %#016x at offset %d", tier, word, off)
			}

			sk.Close()
		})
	}
}

//go:noinline
func syncPreemptSafePoint(depth int) int {
	if depth <= 0 {
		return 0
	}
	return syncPreemptSafePoint(depth-1) + 1
}

func TestFreshGoroutineStackNoSplitDuringWipe(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	}
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	origTier := Tier()
	defer func() {
		stackWipeSPHook.Store(nil)
		_ = SetTier(origTier)
	}()

	var seed [32]byte
	seed[0] = 0x5A
	var coins [HQC5CoinsSize]byte
	coins[0] = 0xA5
	pk5Raw, dk5Seed := KeyGenDerand5(&seed)
	pk5, err := ParsePublicKey5(pk5Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	sk5 := ExpandSecretKey5(&dk5Seed)
	defer sk5.Close()
	ct5, _ := pk5.EncapsDerand(&coins)

	checkFreshGoroutine := func(t *testing.T, tier, name string, fn func()) {
		t.Helper()
		var spBefore, spAfter uintptr
		var seenBefore, seenAfter bool
		hook := func(isWipe bool, sp uintptr) {
			if !isWipe {
				if !seenBefore {
					spBefore = sp
					seenBefore = true
				}
			} else {
				spAfter = sp
				seenAfter = true
			}
		}
		stackWipeSPHook.Store(&hook)
		var ready, release atomic.Bool
		var ms runtime.MemStats
		done := make(chan struct{})
		go func() {
			defer close(done)
			ready.Store(true)
			for !release.Load() {
				_ = syncPreemptSafePoint(1)
			}
			fn()
		}()
		for !ready.Load() {
			runtime.Gosched()
		}
		runtime.ReadMemStats(&ms)
		release.Store(true)
		<-done
		stackWipeSPHook.Store(nil)
		if !seenBefore || !seenAfter {
			t.Fatalf("[%s] %s: missing stackWipeSPHook observation (before=%v after=%v)", tier, name, seenBefore, seenAfter)
		}
		if spBefore != spAfter {
			t.Fatalf("[%s] %s: stack split occurred between preGrowSoftwareStack (%#x) and wipeSoftwareStack (%#x)", tier, name, spBefore, spAfter)
		}
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		checkFreshGoroutine(t, tier, "KeyGenDerand5", func() {
			_, _ = KeyGenDerand5(&seed)
		})
		checkFreshGoroutine(t, tier, "ExpandSecretKey5", func() {
			s := ExpandSecretKey5(&dk5Seed)
			s.Close()
		})
		checkFreshGoroutine(t, tier, "PublicKey5.EncapsDerand", func() {
			_, _ = pk5.EncapsDerand(&coins)
		})
		checkFreshGoroutine(t, tier, "ExpandedSecretKey5.Decaps", func() {
			_, _ = sk5.Decaps(ct5[:])
		})
		checkFreshGoroutine(t, tier, "DecapsFromSeed5", func() {
			_, _ = DecapsFromSeed5(&dk5Seed, ct5[:])
		})
	}
}
