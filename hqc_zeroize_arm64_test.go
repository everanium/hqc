//go:build arm64 && !purego

package hqc

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

//go:noescape
func dumpSIMDRegs(dst *[96]uint64, hasAVX512 bool)

//go:noescape
func dirtySIMDRegForTest(masked uint64)

const (
	hasSIMDRegProbe    = true
	hqcResidueGap      = 1 << 10
	hqcResiduePad      = 2 << 10
	hqcResidueWindow   = 32 << 10
	hqcResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	hqcSIMDWords       = 96
	hqcStackWords      = hqcResidueWindow / 8
	hqcTotalWords      = hqcStackWords + hqcSIMDWords
)

//go:noinline
func hqcResidueGrow(i int) byte {
	var pad [4 * hqcResidueWindow]byte
	pad[i] = 1
	return pad[(i+1)%len(pad)]
}

//go:noinline
//go:nocheckptr
func hqcResidueProbe(fn func(), res []uint64, regs *[hqcSIMDWords]uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -hqcResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = hqcResidueSentinel
	}
	hqcResidueDeep(fn, 0, regs)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func hqcResidueDeep(fn func(), i int, regs *[hqcSIMDWords]uint64) byte {
	var pad [hqcResiduePad]byte
	pad[i] = 1
	dumpSIMDRegs(regs, false)
	fn()
	dumpSIMDRegs(regs, false)
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureHQCFrameAndRegResidue(call func(), dst *[hqcTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	done := make(chan struct{})
	go func() {
		defer close(done)
		hqcResidueGrow(0)
		var simd [hqcSIMDWords]uint64
		hqcResidueProbe(call, dst[:hqcStackWords], &simd)
		copy(dst[hqcStackWords:], simd[:])
	}()
	<-done
	written := 0
	for i := 0; i < hqcStackWords; i++ {
		if dst[i] != hqcResidueSentinel {
			written++
		}
	}
	return written
}

func testHQCArchAsmNegativeControls(t *testing.T, res *[hqcTotalWords]uint64) {
	_ = t
	_ = res
}

func testHQCArchAsmKernels(t *testing.T, tier string, res *[hqcTotalWords]uint64) {
	if !hasARM64 {
		return
	}

	wIdx := new([8]uint32)
	bm := new([8]uint64)
	scWords := new([19]uint64)
	for i := 0; i < 8; i++ {
		wIdx[i] = uint32(i * 2)
		bm[i] = uint64(0x1122334455667788) ^ (uint64(i+1) * 0x94D049BB133111EB)
	}
	if written := captureHQCFrameAndRegResidue(func() {
		scatterSupportCTARM64(&scWords[0], len(scWords), &wIdx[0], &bm[0], len(wIdx))
	}, res); written == 0 {
		t.Fatalf("[%s] scatterSupportCTARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, u64SliceToNonZeroWords(bm[:], scWords[:])); found {
		t.Fatalf("[%s] scatterSupportCTARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	bfMask := new([512]uint64)
	bfTag := new([512]uint32)
	bfExp := new([277]uint64)
	bfOut := new([277]uint64)
	for i := 0; i < 512; i++ {
		bfTag[i] = bfInvalidTag
	}
	for i := 0; i < 66; i++ {
		d := uint32(i * 4)
		val := uint64(0x3C5A9669A5C3F00F) ^ (uint64(i+5) * 0x9E3779B97F4A7C15)
		bfTag[i] = d
		bfMask[i] = val
		bfExp[d] = val
	}
	targetsBF := u64SliceToNonZeroWords(bfExp[:])
	if written := captureHQCFrameAndRegResidue(func() {
		scatterButterflyARM64(&bfOut[0], len(bfOut), &bfMask[0], &bfTag[0], 9, 66)
	}, res); written == 0 {
		t.Fatalf("[%s] scatterButterflyARM64: probe missed stack window", tier)
	}
	for i := range bfOut {
		if bfOut[i] != bfExp[i] {
			t.Fatalf("[%s] scatterButterflyARM64 output mismatch at %d: got %#x, want %#x", tier, i, bfOut[i], bfExp[i])
		}
	}
	for i := range bfMask {
		if bfMask[i] != 0 || bfTag[i] != 0 {
			t.Fatalf("[%s] scatterButterflyARM64 failed to wipe scratch slot %d (mask=%#x tag=%#x)", tier, i, bfMask[i], bfTag[i])
		}
	}
	if word, off, found := scanForHQCWords(res, targetsBF); found {
		t.Fatalf("[%s] scatterButterflyARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	inKec := new([25]uint64)
	stKec := new([25]uint64)
	for i := 0; i < 25; i++ {
		inKec[i] = uint64(0x517CC1B727220A95) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
	}
	*stKec = *inKec
	if written := captureHQCFrameAndRegResidue(func() {
		keccakF1600ARM64(stKec)
	}, res); written == 0 {
		t.Fatalf("[%s] keccakF1600ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, u64SliceToNonZeroWords(inKec[:], stKec[:])); found {
		t.Fatalf("[%s] keccakF1600ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	a2 := new([8]uint64)
	b2 := new([8]uint64)
	dst4 := new([16]uint64)
	for i := range a2 {
		a2[i] = uint64(0x243F6A8885A308D3) ^ (uint64(i+1) * 0x94D049BB133111EB)
		b2[i] = uint64(0x13198A2E03707344) ^ (uint64(i+7) * 0xD1B54A32D192ED03)
	}
	if written := captureHQCFrameAndRegResidue(func() {
		clmulBatch2x2ARM64(&dst4[0], &a2[0], &b2[0], 4)
	}, res); written == 0 {
		t.Fatalf("[%s] clmulBatch2x2ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, u64SliceToNonZeroWords(a2[:], b2[:], dst4[:])); found {
		t.Fatalf("[%s] clmulBatch2x2ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	pxDst := new([19]uint64)
	pxOrig := new([19]uint64)
	pxSrc := new([19]uint64)
	for i := range pxDst {
		pxOrig[i] = uint64(0xA4093822299F31D0) ^ (uint64(i+1) * 0x6C62272E07BB0142)
		pxSrc[i] = uint64(0x082EFA98EC4E6C89) ^ (uint64(i+3) * 0x62B821756295C58D)
	}
	*pxDst = *pxOrig
	if written := captureHQCFrameAndRegResidue(func() {
		polyXorWordsARM64(&pxDst[0], &pxSrc[0], len(pxDst))
	}, res); written == 0 {
		t.Fatalf("[%s] polyXorWordsARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, u64SliceToNonZeroWords(pxOrig[:], pxDst[:], pxSrc[:])); found {
		t.Fatalf("[%s] polyXorWordsARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	msg := new([16]byte)
	wantCW := new([46]byte)
	rm := new([276]uint64)
	rx := new([46]byte)
	for i := range msg {
		msg[i] = byte(0x53 + i*11)
	}
	encodeRSRMIntoWords(rm[:], msg[:], &specHQC1, wantCW[:])
	if written := captureHQCFrameAndRegResidue(func() {
		fht128DecodeARM64(&rx[0], &rm[0], 46, 3)
	}, res); written == 0 {
		t.Fatalf("[%s] fht128DecodeARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(rx[:])); found {
		t.Fatalf("[%s] fht128DecodeARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	for _, tc := range []struct {
		n1, k, delta int
		gen          []byte
		top          *byte
	}{
		{46, 16, 15, rsGen15[:], &kRSGenTop32_15[0]},
		{56, 24, 16, rsGen16[:], &kRSGenTop32_16[0]},
		{90, 32, 29, rsGen29[:], &kRSGenTop64_29[0]},
	} {
		msgRS := make([]byte, tc.k)
		cwRS := make([]byte, tc.n1)
		wantRS := make([]byte, tc.n1)
		for i := range msgRS {
			msgRS[i] = byte(0x53 + i*11)
		}
		rsEncodePureGo(wantRS, msgRS, tc.n1, tc.k, tc.delta, tc.gen)
		red := tc.n1 - tc.k
		if written := captureHQCFrameAndRegResidue(func() {
			rsEncodeARM64(&cwRS[0], &msgRS[0], tc.k, red, tc.top)
		}, res); written == 0 {
			t.Fatalf("[%s] rsEncodeARM64(delta=%d): probe missed stack window", tier, tc.delta)
		}
		if !bytes.Equal(cwRS, wantRS) {
			t.Fatalf("[%s] rsEncodeARM64(delta=%d) output mismatch", tier, tc.delta)
		}
		if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(msgRS, cwRS)); found {
			t.Fatalf("[%s] rsEncodeARM64(delta=%d) leaked word %#016x at offset %d", tier, tc.delta, word, off)
		}
	}

	gfDst := new([64]byte)
	gfOrig := new([64]byte)
	gfSrc := new([64]byte)
	for i := range gfDst {
		gfOrig[i] = byte(0x17 + i*5)
		gfSrc[i] = byte(0x83 + i*7)
	}
	*gfDst = *gfOrig
	if written := captureHQCFrameAndRegResidue(func() {
		gf256MulXorVec64ARM64(gfDst, gfSrc, 0x5B)
	}, res); written == 0 {
		t.Fatalf("[%s] gf256MulXorVec64ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(gfOrig[:], gfDst[:], gfSrc[:])); found {
		t.Fatalf("[%s] gf256MulXorVec64ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	gfDst96 := new([96]byte)
	gfOrig96 := new([96]byte)
	gfSrc96 := new([96]byte)
	for i := range gfDst96 {
		gfOrig96[i] = byte(0x23 + i*5)
		gfSrc96[i] = byte(0x91 + i*7)
	}
	*gfDst96 = *gfOrig96
	if written := captureHQCFrameAndRegResidue(func() {
		gf256MulXorVecARM64(&gfDst96[0], &gfSrc96[0], 0x5B, 6)
	}, res); written == 0 {
		t.Fatalf("[%s] gf256MulXorVecARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForHQCWords(res, bytesToNonZeroWords(gfOrig96[:], gfDst96[:], gfSrc96[:])); found {
		t.Fatalf("[%s] gf256MulXorVecARM64 leaked word %#016x at offset %d", tier, word, off)
	}
}
