package hqc

import (
	"encoding/binary"
	"math/bits"
	"runtime"
	"sync/atomic"
	"unsafe"
)

var rmBitMasks = [6]uint64{
	0xaaaaaaaaaaaaaaaa,
	0xcccccccccccccccc,
	0xf0f0f0f0f0f0f0f0,
	0xff00ff00ff00ff00,
	0xffff0000ffff0000,
	0xffffffff00000000,
}

const (
	softwareStackPreGrowWords = 2304 // 18 KiB: pre-grows fresh goroutine stack to 32 KiB upfront (including -race)
	softwareStackWipeWords    = 1024 // 8 KiB: covers full KEM + PureGo kernel call depth
	kernelStackWipeWords      = 256  // 2 KiB: covers standalone PureGo kernel body depth
)

// stackWipeSPHook is non-nil only during TestFreshGoroutineStackNoSplitDuringWipe
// to verify that preGrowSoftwareStack and wipeSoftwareStack execute at identical
// stack addresses without triggering runtime.morestack mid-wipe.
var stackWipeSPHook atomic.Pointer[func(isWipe bool, sp uintptr)]

//go:noinline
func preGrowSoftwareStack(argPad [9][8]uint64) {
	var frame [softwareStackPreGrowWords]uint64
	frame[0] = 0
	frame[len(frame)-1] = 0
	argPad[0][0] = 0
	if h := stackWipeSPHook.Load(); h != nil {
		(*h)(false, uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
}

//go:noinline
func wipeSoftwareStack(argPad [9][8]uint64) {
	var frame [softwareStackWipeWords]uint64
	clear(frame[:])
	clear(argPad[:])
	if h := stackWipeSPHook.Load(); h != nil {
		(*h)(true, uintptr(unsafe.Pointer(&argPad)))
	}
	runtime.KeepAlive(&frame)
	runtime.KeepAlive(&argPad)
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

//go:noinline
func preGrowKernelStack() {
	var frame [kernelStackWipeWords]uint64
	frame[0] = 0
	frame[kernelStackWipeWords-1] = 0
	runtime.KeepAlive(&frame)
}

//go:noinline
func wipeKernelStack() {
	var frame [kernelStackWipeWords]uint64
	clear(frame[:])
	runtime.KeepAlive(&frame)
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

//go:noinline
func scrubGPRs(a0, a1, a2, a3, a4, a5, a6, a7, a8 uint64) (uint64, uint64, uint64, uint64) {
	b0 := a0 ^ a1 ^ a2
	b1 := a3 ^ a4 ^ a5
	b2 := a6 ^ a7 ^ a8
	b3 := b0 & b1 & b2
	runtime.KeepAlive(&b3)
	return b0, b1, b2, b3
}

func copyBytesScalar(dst, src []byte) int {
	n := len(dst)
	if len(src) < n {
		n = len(src)
	}
	for i := 0; i < n; i++ {
		dst[i] = src[i]
	}
	return n
}

func keccakF1600PureGo(state *[25]uint64) {
	preGrowKernelStack()
	keccakF1600Body(state)
	wipeKernelStack()
}

//go:noinline
func keccakF1600Body(state *[25]uint64) {
	a00, a01, a02, a03, a04 := state[0], state[1], state[2], state[3], state[4]
	a05, a06, a07, a08, a09 := state[5], state[6], state[7], state[8], state[9]
	a10, a11, a12, a13, a14 := state[10], state[11], state[12], state[13], state[14]
	a15, a16, a17, a18, a19 := state[15], state[16], state[17], state[18], state[19]
	a20, a21, a22, a23, a24 := state[20], state[21], state[22], state[23], state[24]

	for r := 0; r < 24; r++ {
		c0 := a00 ^ a05 ^ a10 ^ a15 ^ a20
		c1 := a01 ^ a06 ^ a11 ^ a16 ^ a21
		c2 := a02 ^ a07 ^ a12 ^ a17 ^ a22
		c3 := a03 ^ a08 ^ a13 ^ a18 ^ a23
		c4 := a04 ^ a09 ^ a14 ^ a19 ^ a24

		d0 := c4 ^ bits.RotateLeft64(c1, 1)
		d1 := c0 ^ bits.RotateLeft64(c2, 1)
		d2 := c1 ^ bits.RotateLeft64(c3, 1)
		d3 := c2 ^ bits.RotateLeft64(c4, 1)
		d4 := c3 ^ bits.RotateLeft64(c0, 1)

		a00 ^= d0
		a05 ^= d0
		a10 ^= d0
		a15 ^= d0
		a20 ^= d0
		a01 ^= d1
		a06 ^= d1
		a11 ^= d1
		a16 ^= d1
		a21 ^= d1
		a02 ^= d2
		a07 ^= d2
		a12 ^= d2
		a17 ^= d2
		a22 ^= d2
		a03 ^= d3
		a08 ^= d3
		a13 ^= d3
		a18 ^= d3
		a23 ^= d3
		a04 ^= d4
		a09 ^= d4
		a14 ^= d4
		a19 ^= d4
		a24 ^= d4

		b00 := a00
		b10 := bits.RotateLeft64(a01, 1)
		b20 := bits.RotateLeft64(a02, 62)
		b05 := bits.RotateLeft64(a03, 28)
		b15 := bits.RotateLeft64(a04, 27)

		b16 := bits.RotateLeft64(a05, 36)
		b01 := bits.RotateLeft64(a06, 44)
		b11 := bits.RotateLeft64(a07, 6)
		b21 := bits.RotateLeft64(a08, 55)
		b06 := bits.RotateLeft64(a09, 20)

		b07 := bits.RotateLeft64(a10, 3)
		b17 := bits.RotateLeft64(a11, 10)
		b02 := bits.RotateLeft64(a12, 43)
		b12 := bits.RotateLeft64(a13, 25)
		b22 := bits.RotateLeft64(a14, 39)

		b23 := bits.RotateLeft64(a15, 41)
		b08 := bits.RotateLeft64(a16, 45)
		b18 := bits.RotateLeft64(a17, 15)
		b03 := bits.RotateLeft64(a18, 21)
		b13 := bits.RotateLeft64(a19, 8)

		b14 := bits.RotateLeft64(a20, 18)
		b24 := bits.RotateLeft64(a21, 2)
		b09 := bits.RotateLeft64(a22, 61)
		b19 := bits.RotateLeft64(a23, 56)
		b04 := bits.RotateLeft64(a24, 14)

		a00 = b00 ^ (^b01 & b02) ^ keccakRC[r]
		a01 = b01 ^ (^b02 & b03)
		a02 = b02 ^ (^b03 & b04)
		a03 = b03 ^ (^b04 & b00)
		a04 = b04 ^ (^b00 & b01)

		a05 = b05 ^ (^b06 & b07)
		a06 = b06 ^ (^b07 & b08)
		a07 = b07 ^ (^b08 & b09)
		a08 = b08 ^ (^b09 & b05)
		a09 = b09 ^ (^b05 & b06)

		a10 = b10 ^ (^b11 & b12)
		a11 = b11 ^ (^b12 & b13)
		a12 = b12 ^ (^b13 & b14)
		a13 = b13 ^ (^b14 & b10)
		a14 = b14 ^ (^b10 & b11)

		a15 = b15 ^ (^b16 & b17)
		a16 = b16 ^ (^b17 & b18)
		a17 = b17 ^ (^b18 & b19)
		a18 = b18 ^ (^b19 & b15)
		a19 = b19 ^ (^b15 & b16)

		a20 = b20 ^ (^b21 & b22)
		a21 = b21 ^ (^b22 & b23)
		a22 = b22 ^ (^b23 & b24)
		a23 = b23 ^ (^b24 & b20)
		a24 = b24 ^ (^b20 & b21)
	}

	state[0], state[1], state[2], state[3], state[4] = a00, a01, a02, a03, a04
	state[5], state[6], state[7], state[8], state[9] = a05, a06, a07, a08, a09
	state[10], state[11], state[12], state[13], state[14] = a10, a11, a12, a13, a14
	state[15], state[16], state[17], state[18], state[19] = a15, a16, a17, a18, a19
	state[20], state[21], state[22], state[23], state[24] = a20, a21, a22, a23, a24
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

// clmul64CT computes the 128-bit carry-less product of a and b over GF(2)[X]
// in constant time using 5-stride non-carrying integer multiplications.
func clmul64CT(a, b uint64) (lo, hi uint64) {
	// Stride-5 mask: bits {0, 5, 10, ..., 60} (13 bits set; max column sum 13 < 32, zero carry across 5-bit lanes).
	const m5 = uint64(0x1084210842108421)
	const m5Hi = m5 << 1

	a0 := a & m5
	a1 := (a >> 1) & m5
	a2 := (a >> 2) & m5
	a3 := (a >> 3) & m5
	a4 := (a >> 4) & m5

	b0 := b & m5
	b1 := (b >> 1) & m5
	b2 := (b >> 2) & m5
	b3 := (b >> 3) & m5
	b4 := (b >> 4) & m5

	var loAcc, hiAcc uint64

	accProd := func(x, y uint64, shift uint) {
		pHi, pLo := bits.Mul64(x, y)
		mLo := pLo & m5
		mHi := pHi & m5Hi
		if shift == 0 {
			loAcc ^= mLo
			hiAcc ^= mHi
		} else {
			loAcc ^= mLo << shift
			hiAcc ^= (mHi << shift) | (mLo >> (64 - shift))
		}
	}

	accProd(a0, b0, 0)
	accProd(a0, b1, 1)
	accProd(a0, b2, 2)
	accProd(a0, b3, 3)
	accProd(a0, b4, 4)

	accProd(a1, b0, 1)
	accProd(a1, b1, 2)
	accProd(a1, b2, 3)
	accProd(a1, b3, 4)
	accProd(a1, b4, 5)

	accProd(a2, b0, 2)
	accProd(a2, b1, 3)
	accProd(a2, b2, 4)
	accProd(a2, b3, 5)
	accProd(a2, b4, 6)

	accProd(a3, b0, 3)
	accProd(a3, b1, 4)
	accProd(a3, b2, 5)
	accProd(a3, b3, 6)
	accProd(a3, b4, 7)

	accProd(a4, b0, 4)
	accProd(a4, b1, 5)
	accProd(a4, b2, 6)
	accProd(a4, b3, 7)
	accProd(a4, b4, 8)

	return loAcc, hiAcc
}

func polyMulSchoolbook(dst, a, b []uint64, n int) {
	clear(dst[:2*n])
	for i := 0; i < n; i++ {
		ai := a[i]
		for j := 0; j < n; j++ {
			lo, hi := clmul64CT(ai, b[j])
			dst[i+j] ^= lo
			dst[i+j+1] ^= hi
		}
	}
}

// karatsubaMulRec computes the 2*n-word carry-less product of a[0..n-1] and
// b[0..n-1] into dst[0..2*n-1] using scratch buffer ws.
// Supports 3-way splits (when n is divisible by 3 and n >= 96) and 2-way splits
// (when n is even and n >= 8) with zero degree growth.
func karatsubaMulRec(dst, a, b []uint64, n int, ws []uint64) {
	if n <= 5 {
		polyMulSchoolbook(dst, a, b, n)
		return
	}
	h3 := int((uint64(n) * 0x55555556) >> 32)
	if n >= 96 && h3*3 == n {
		h := h3
		a0, a1, a2 := a[:h], a[h:2*h], a[2*h:3*h]
		b0, b1, b2 := b[:h], b[h:2*h], b[2*h:3*h]

		sa := ws[:h]
		sb := ws[h : 2*h]
		d0 := ws[2*h : 4*h]
		d1 := ws[4*h : 6*h]
		d2 := ws[6*h : 8*h]
		dt := ws[8*h : 10*h]
		nextWS := ws[10*h:]

		karatsubaMulRec(d0, a0, b0, h, nextWS)
		karatsubaMulRec(d1, a1, b1, h, nextWS)
		karatsubaMulRec(d2, a2, b2, h, nextWS)

		clear(dst[:2*n])
		for i := 0; i < 2*h; i++ {
			dst[i] ^= d0[i]
			dst[2*h+i] ^= d1[i]
			dst[4*h+i] ^= d2[i]
		}

		// D01 = mul(a0 ^ a1, b0 ^ b1) ^ d0 ^ d1
		for i := 0; i < h; i++ {
			sa[i] = a0[i] ^ a1[i]
			sb[i] = b0[i] ^ b1[i]
		}
		karatsubaMulRec(dt, sa, sb, h, nextWS)
		for i := 0; i < 2*h; i++ {
			dst[h+i] ^= dt[i] ^ d0[i] ^ d1[i]
		}

		// D02 = mul(a0 ^ a2, b0 ^ b2) ^ d0 ^ d2
		for i := 0; i < h; i++ {
			sa[i] = a0[i] ^ a2[i]
			sb[i] = b0[i] ^ b2[i]
		}
		karatsubaMulRec(dt, sa, sb, h, nextWS)
		for i := 0; i < 2*h; i++ {
			dst[2*h+i] ^= dt[i] ^ d0[i] ^ d2[i]
		}

		// D12 = mul(a1 ^ a2, b1 ^ b2) ^ d1 ^ d2
		for i := 0; i < h; i++ {
			sa[i] = a1[i] ^ a2[i]
			sb[i] = b1[i] ^ b2[i]
		}
		karatsubaMulRec(dt, sa, sb, h, nextWS)
		for i := 0; i < 2*h; i++ {
			dst[3*h+i] ^= dt[i] ^ d1[i] ^ d2[i]
		}
		return
	}

	if n&1 == 0 {
		h := n >> 1
		a0, a1 := a[:h], a[h:2*h]
		b0, b1 := b[:h], b[h:2*h]

		sa := ws[:h]
		sb := ws[h : 2*h]
		pm := ws[2*h : 4*h]
		nextWS := ws[4*h:]

		karatsubaMulRec(dst[:2*h], a0, b0, h, nextWS)
		karatsubaMulRec(dst[2*h:4*h], a1, b1, h, nextWS)

		for i := 0; i < h; i++ {
			sa[i] = a0[i] ^ a1[i]
			sb[i] = b0[i] ^ b1[i]
		}
		karatsubaMulRec(pm, sa, sb, h, nextWS)
		for i := 0; i < 2*h; i++ {
			pm[i] ^= dst[i] ^ dst[2*h+i]
		}
		for i := 0; i < 2*h; i++ {
			dst[h+i] ^= pm[i]
		}
		return
	}

	polyMulSchoolbook(dst, a, b, n)
}

func cyclicReduceModXnMinus1(out, prod []uint64, wCount, nBits int) {
	r := uint(nBits & 63)
	if r == 0 {
		for i := 0; i < wCount; i++ {
			var hi uint64
			if i+wCount < len(prod) {
				hi = prod[i+wCount]
			}
			out[i] = prod[i] ^ hi
		}
		return
	}
	vWords := wCount - 1
	topMask := (uint64(1) << r) - 1
	shiftL := 64 - r
	for i := 0; i < wCount; i++ {
		var hi0, hi1 uint64
		if i+vWords < len(prod) {
			hi0 = prod[i+vWords] >> r
		}
		if i+vWords+1 < len(prod) {
			hi1 = prod[i+vWords+1] << shiftL
		}
		out[i] = prod[i] ^ hi0 ^ hi1
	}
	out[wCount-1] &= topMask
}

func paddedKaratsubaLen(wCount int) int {
	switch {
	case wCount <= 288 && wCount > 192:
		return 288
	case wCount <= 576 && wCount > 288:
		return 576
	case wCount <= 960 && wCount > 576:
		return 960
	default:
		p := 1
		for p < wCount {
			p <<= 1
		}
		return p
	}
}

func polyMulModPureGo(out, a, b []uint64, wCount, nBits int) {
	polyMulModBody(out, a, b, wCount, nBits)
	wipeKernelStack()
}

//go:noinline
func polyMulModBody(out, a, b []uint64, wCount, nBits int) {
	if wCount <= 16 {
		var prod [32]uint64
		polyMulSchoolbook(prod[:2*wCount], a[:wCount], b[:wCount], wCount)
		cyclicReduceModXnMinus1(out, prod[:2*wCount], wCount, nBits)
		clear(prod[:])
		runtime.KeepAlive(&prod)
		_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
		return
	}

	// Fixed-size stack/arena path covering HQC-1 (288), HQC-3 (576), HQC-5 (960) with zero heap allocations.
	m := paddedKaratsubaLen(wCount)
	if m <= 960 {
		bufPtr := polyMulPool.Get().(*polyMulScratch)
		wsUsed := 5 * m
		if wsUsed > len(bufPtr.ws) {
			wsUsed = len(bufPtr.ws)
		}
		defer func() {
			clear(bufPtr.pa[:m])
			clear(bufPtr.pb[:m])
			clear(bufPtr.prod[:2*m])
			clear(bufPtr.ws[:wsUsed])
			runtime.KeepAlive(bufPtr)
			polyMulPool.Put(bufPtr)
			_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
		}()

		for i := 0; i < wCount; i++ {
			bufPtr.pa[i] = a[i]
			bufPtr.pb[i] = b[i]
		}
		for i := wCount; i < m; i++ {
			bufPtr.pa[i] = 0
			bufPtr.pb[i] = 0
		}
		karatsubaMulRec(bufPtr.prod[:2*m], bufPtr.pa[:m], bufPtr.pb[:m], m, bufPtr.ws[:wsUsed])
		cyclicReduceModXnMinus1(out, bufPtr.prod[:2*wCount], wCount, nBits)
		return
	}

	pa := make([]uint64, m)
	pb := make([]uint64, m)
	prod := make([]uint64, 2*m)
	ws := make([]uint64, 6*m)
	defer func() {
		clear(pa)
		clear(pb)
		clear(prod)
		clear(ws)
		runtime.KeepAlive(pa)
		runtime.KeepAlive(pb)
		runtime.KeepAlive(prod)
		runtime.KeepAlive(ws)
	}()
	for i := 0; i < wCount; i++ {
		pa[i] = a[i]
		pb[i] = b[i]
	}
	karatsubaMulRec(prod, pa, pb, m, ws)
	cyclicReduceModXnMinus1(out, prod[:2*wCount], wCount, nBits)
}

// multiplyHigh192 computes floor((w0 + w1*2^64 + w2*2^128) * bound / 2^192)
// in constant time using 3 64x64->128 multiplications and zero divisions.
func multiplyHigh192(stream []byte, bound uint64) uint64 {
	w0 := binary.LittleEndian.Uint64(stream[0:8])
	w1 := binary.LittleEndian.Uint64(stream[8:16])
	w2 := binary.LittleEndian.Uint64(stream[16:24])

	hi0, _ := bits.Mul64(w0, bound)
	hi1, lo1 := bits.Mul64(w1, bound)
	_, c1 := bits.Add64(lo1, hi0, 0)
	carry1 := hi1 + c1
	hi2, lo2 := bits.Mul64(w2, bound)
	_, c2 := bits.Add64(lo2, carry1, 0)
	return hi2 + c2
}

// ctSingleBit64 returns 1 << (bitPos & 63) using 6 constant-shift stages
// with zero secret-dependent shift counts.
func ctSingleBit64(bitPos uint32) uint64 {
	b := uint64(1)
	m := -uint64(bitPos & 1)
	b = (b &^ m) | ((b << 1) & m)
	m = -uint64((bitPos >> 1) & 1)
	b = (b &^ m) | ((b << 2) & m)
	m = -uint64((bitPos >> 2) & 1)
	b = (b &^ m) | ((b << 4) & m)
	m = -uint64((bitPos >> 3) & 1)
	b = (b &^ m) | ((b << 8) & m)
	m = -uint64((bitPos >> 4) & 1)
	b = (b &^ m) | ((b << 16) & m)
	m = -uint64((bitPos >> 5) & 1)
	b = (b &^ m) | ((b << 32) & m)
	return b
}

// batcherSortU32CT sorts a in place using Knuth's division-free bitmask
// formulation of Batcher's odd-even mergesort network sized to len(a)
// (zero hardware DIV/IDIV instructions and zero data-dependent branches or indices).
func batcherSortU32CT(a []uint32) {
	n := len(a)
	if n <= 1 {
		return
	}
	top := 1
	for top < n {
		top <<= 1
	}
	top >>= 1
	for p := top; p > 0; p >>= 1 {
		q := top
		r := 0
		d := p
		for {
			for i := 0; i+d < n; i++ {
				if (i & p) == r {
					ai := a[i]
					aj := a[i+d]
					gt := uint32(0) - uint32((uint64(aj)-uint64(ai))>>63)
					swap := (ai ^ aj) & gt
					a[i] = ai ^ swap
					a[i+d] = aj ^ swap
				}
			}
			if q == p {
				break
			}
			d = q - p
			q >>= 1
			r = p
		}
	}
}

const bfInvalidTag = uint32(0x80000000)

// scatterCoalesceAndCompactCT copies sorted (wIdx[0..omega-1], bitMask[0..omega-1])
// into (bfTag, bfMask), coalesces adjacent equal word indices right-to-left,
// compacts active strictly increasing entries into a prefix via LSB-first barrel
// routing, pads [omega..netN-1] with (bfInvalidTag, 0), and scrubs bfDist.
func scatterCoalesceAndCompactCT(bfMask *[1024]uint64, bfTag *[1024]uint32, bfDist *[256]uint32, wIdx []uint32, bitMask []uint64, netN int) {
	omega := len(wIdx)
	_ = bitMask[omega-1]

	for k := 0; k < omega; k++ {
		km := k & 1023
		bfTag[km] = wIdx[k]
		bfMask[km] = bitMask[k]
	}

	// 1. Backward adjacent-word coalescing (k = omega - 1 down to 1).
	for k := omega - 1; k > 0; k-- {
		k0 := (k - 1) & 1023
		k1 := k & 1023
		diff := bfTag[k1] ^ bfTag[k0]
		eq := uint32((uint64(diff) - 1) >> 63)
		m32 := -eq
		m64 := -uint64(eq)
		bfMask[k0] |= bfMask[k1] & m64
		bfMask[k1] &^= m64
		bfTag[k1] = (bfTag[k1] &^ m32) | (bfInvalidTag & m32)
	}

	// 2. Prefix hole count and LSB-first barrel stream compaction.
	var holes uint32
	for k := 0; k < omega; k++ {
		inv := bfTag[k&1023] >> 31
		valMask := -(inv ^ 1)
		bfDist[k&255] = holes & valMask
		holes += inv
	}
	for b := uint(0); (1 << (b & 31)) < omega; b++ {
		sh := b & 31
		step := 1 << sh
		step32 := uint32(step)
		for j := 0; j+step < omega; j++ {
			j0 := j & 1023
			js := (j + step) & 1023
			d0 := j & 255
			ds := (j + step) & 255
			mv := (bfDist[ds] >> sh) & 1
			m32 := -mv
			m64 := -uint64(mv)
			bfTag[j0] = (bfTag[j0] &^ m32) | (bfTag[js] & m32)
			bfMask[j0] = (bfMask[j0] &^ m64) | (bfMask[js] & m64)
			bfDist[d0] = (bfDist[d0] &^ m32) | ((bfDist[ds] ^ step32) & m32)
			bfTag[js] = (bfTag[js] &^ m32) | (bfInvalidTag & m32)
			bfMask[js] &^= m64
			bfDist[ds] &^= m32
		}
	}

	for k := omega; k < netN; k++ {
		km := k & 1023
		bfTag[km] = bfInvalidTag
		bfMask[km] = 0
	}
	clear(bfDist[:omega])
	runtime.KeepAlive(bfDist)
}

func scatterSupportDirectSweepPureGo(words []uint64, wIdx []uint32, bitMask []uint64) {
	wCount := len(words)
	omega := len(wIdx)
	w := 0
	for ; w+4 <= wCount; w += 4 {
		var acc0, acc1, acc2, acc3 uint64
		wu0 := uint32(w)
		wu1 := uint32(w + 1)
		wu2 := uint32(w + 2)
		wu3 := uint32(w + 3)
		for k := 0; k < omega; k++ {
			tw := wIdx[k]
			bm := bitMask[k]
			eq0 := -uint64((uint64(wu0^tw) - 1) >> 63)
			eq1 := -uint64((uint64(wu1^tw) - 1) >> 63)
			eq2 := -uint64((uint64(wu2^tw) - 1) >> 63)
			eq3 := -uint64((uint64(wu3^tw) - 1) >> 63)
			acc0 |= bm & eq0
			acc1 |= bm & eq1
			acc2 |= bm & eq2
			acc3 |= bm & eq3
		}
		words[w] = acc0
		words[w+1] = acc1
		words[w+2] = acc2
		words[w+3] = acc3
	}
	for ; w < wCount; w++ {
		var acc uint64
		wu := uint32(w)
		for k := 0; k < omega; k++ {
			tw := wIdx[k]
			bm := bitMask[k]
			eq := -uint64((uint64(wu^tw) - 1) >> 63)
			acc |= bm & eq
		}
		words[w] = acc
	}
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

// scatterSupportCTPureGo scatters (wIdx[0..omega-1], bitMask[0..omega-1]) into
// words[0..len(words)-1] in constant time.
// Requires wIdx[0..omega-1] sorted in non-decreasing order with wIdx[k] < len(words)
// (guaranteed by batcherSortU32CT).
func scatterSupportCTPureGo(words []uint64, wIdx []uint32, bitMask []uint64, sc *kemScratch) {
	scatterSupportPureGoBody(words, wIdx, bitMask, sc)
	wipeKernelStack()
}

//go:noinline
func scatterSupportPureGoBody(words []uint64, wIdx []uint32, bitMask []uint64, sc *kemScratch) {
	wCount := len(words)
	if wCount == 0 {
		return
	}
	omega := len(wIdx)
	if omega == 0 {
		clear(words)
		return
	}
	_ = bitMask[omega-1]

	if wCount <= 32 || wCount > 1024 || omega > 256 {
		scatterSupportDirectSweepPureGo(words, wIdx, bitMask)
		return
	}

	if sc == nil {
		sc = acquireKEMScratch()
		defer releaseKEMScratch(sc, nil)
	}

	logN := 10
	netN := 1024
	if wCount <= 512 {
		logN = 9
		netN = 512
	}

	bfMask := &sc.bfMask
	bfTag := &sc.bfTag

	scatterCoalesceAndCompactCT(bfMask, bfTag, &sc.bfDist, wIdx, bitMask, netN)

	// 3. MSB-to-LSB Nassimi-Sahni monotone butterfly expansion.
	for b := logN; b > 0; b-- {
		s := uint(b-1) & 31
		half := 1 << s
		step := half << 1
		if half >= omega {
			for base := 0; base < netN; base += step {
				for j := base; j < base+omega; j++ {
					jm := j & 1023
					um := (j + half) & 1023
					tj := bfTag[jm]
					sw := (tj >> (s & 31)) & 1
					m32 := -sw
					m64 := -uint64(sw)
					mj := bfMask[jm]
					bfTag[um] = (bfInvalidTag &^ m32) | (tj & m32)
					bfMask[um] = mj & m64
					bfTag[jm] = (tj &^ m32) | (bfInvalidTag & m32)
					bfMask[jm] = mj &^ m64
				}
			}
		} else {
			for base := 0; base < netN; base += step {
				for j := base; j < base+half; j++ {
					jm := j & 1023
					um := (j + half) & 1023
					tj := bfTag[jm]
					tu := bfTag[um]
					sw := ((tj >> (s & 31)) | ^((tu >> 31) | (tu >> (s & 31)))) & 1
					m32 := -sw
					m64 := -uint64(sw)
					dt := (tj ^ tu) & m32
					dm := (bfMask[jm] ^ bfMask[um]) & m64
					bfTag[jm] = tj ^ dt
					bfTag[um] = tu ^ dt
					bfMask[jm] ^= dm
					bfMask[um] ^= dm
				}
			}
		}
	}

	copy(words, bfMask[:wCount])
	clear(bfMask[:netN])
	clear(bfTag[:netN])
	runtime.KeepAlive(sc)
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

func rm17EncodeByteCT(b byte) (w0, w1 uint64) {
	w0 ^= rmBitMasks[0] & -uint64(b&1)
	w0 ^= rmBitMasks[1] & -uint64((b>>1)&1)
	w0 ^= rmBitMasks[2] & -uint64((b>>2)&1)
	w0 ^= rmBitMasks[3] & -uint64((b>>3)&1)
	w0 ^= rmBitMasks[4] & -uint64((b>>4)&1)
	w0 ^= rmBitMasks[5] & -uint64((b>>5)&1)
	w0 ^= -uint64((b >> 7) & 1)
	w1 = w0 ^ -uint64((b>>6)&1)
	return w0, w1
}

func fht128DecodePureGo(rxOut []byte, vWords []uint64, n1, mDup int) {
	fht128DecodeBody(rxOut, vWords, n1, mDup)
	wipeKernelStack()
}

//go:noinline
func fht128DecodeBody(rxOut []byte, vWords []uint64, n1, mDup int) {
	var h [128]int32
	wOff := 0
	for sym := 0; sym < n1; sym++ {
		clear(h[:])
		var lo0, hi0 uint64
		if mDup > 0 {
			lo0 = vWords[wOff]
			hi0 = vWords[wOff+1]
		}
		y0 := uint32(lo0 & 1)
		p := uint32(1) |
			uint32(lo0&6) |
			uint32((lo0>>1)&8) |
			uint32((lo0>>4)&16) |
			uint32((lo0>>11)&32) |
			uint32((lo0>>26)&64) |
			uint32((hi0&1)<<7)
		tieMask := p ^ ((0 - y0) & 0xFF)

		for rep := 0; rep < mDup; rep++ {
			lo := vWords[wOff]
			hi := vWords[wOff+1]
			wOff += 2
			for j := 0; j < 64; j++ {
				b0 := int32(lo & 1)
				b1 := int32(hi & 1)
				lo >>= 1
				hi >>= 1
				h[j] += 1 - 2*b0
				h[j+64] += 1 - 2*b1
			}
		}

		for step := 1; step <= 64; step <<= 1 {
			for i := 0; i < 128; i += 2 * step {
				for j := i; j < i+step; j++ {
					u := h[j]
					v := h[j+step]
					h[j] = u + v
					h[j+step] = u - v
				}
			}
		}

		var bestScore uint32
		for u := uint32(0); u < 128; u++ {
			val := h[u]
			negMask := val >> 31
			av := uint32((val ^ negMask) - negMask)
			negBit := uint32(val-int32(y0)) >> 31
			score := ((av << 8) | ((0x7F ^ u) << 1) | negBit) ^ tieMask
			_, borrow := bits.Sub32(bestScore, score, 0)
			gtMask := -borrow
			bestScore = (bestScore &^ gtMask) | (score & gtMask)
		}
		rawWin := bestScore ^ tieMask
		bestIdx := (^rawWin >> 1) & 0x7F
		bestNeg := rawWin & 1
		rxOut[sym] = byte(bestIdx | (bestNeg << 7))
	}
	clear(h[:])
	runtime.KeepAlive(&h)
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

func gf256MulCT(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		mask := -byte(b & 1)
		p ^= a & mask
		hi := -byte((a >> 7) & 1)
		a = (a << 1) ^ (0x1b & hi)
		b >>= 1
	}
	return p
}

func gf256InvCT(a byte) byte {
	a2 := gf256MulCT(a, a)
	a3 := gf256MulCT(a2, a)
	a6 := gf256MulCT(a3, a3)
	a12 := gf256MulCT(a6, a6)
	a15 := gf256MulCT(a12, a3)
	a30 := gf256MulCT(a15, a15)
	a60 := gf256MulCT(a30, a30)
	a63 := gf256MulCT(a60, a3)
	a126 := gf256MulCT(a63, a63)
	a252 := gf256MulCT(a126, a126)
	return gf256MulCT(a252, a2)
}

func rsEncodePureGo(cwOut, msg []byte, n1, k, delta int, genPoly []byte) {
	rsEncodeBody(cwOut, msg, n1, k, delta, genPoly)
	wipeKernelStack()
}

//go:noinline
func rsEncodeBody(cwOut, msg []byte, n1, k, delta int, genPoly []byte) {
	_ = delta
	red := n1 - k
	clear(cwOut[:n1])
	for i := 0; i < k; i++ {
		gate := msg[k-1-i] ^ cwOut[red-1]
		for j := red - 1; j > 0; j-- {
			cwOut[j] = cwOut[j-1] ^ gf256MulCT(gate, genPoly[j])
		}
		cwOut[0] = gf256MulCT(gate, genPoly[0])
	}
	copyBytesScalar(cwOut[red:n1], msg[:k])
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
}

func rsDecodeCTPureGo(msgOut, rx []byte, n1, k, delta int) uint32 {
	ok := rsDecodeCTBody(msgOut, rx, n1, k, delta)
	wipeKernelStack()
	return ok
}

//go:noinline
func rsDecodeCTBody(msgOut, rx []byte, n1, k, delta int) uint32 {
	twoD := 2 * delta
	var syn [60]byte
	var cPoly [60]byte
	var bPoly [60]byte
	var tPoly [60]byte
	var omega [32]byte
	var corr [96]byte

	for j := 0; j < twoD; j++ {
		aj := rsAlphaPow[j+1]
		var acc byte
		for u := n1 - 1; u >= 0; u-- {
			acc = gf256MulCT(acc, aj) ^ rx[u]
		}
		syn[j] = acc
	}

	cPoly[0] = 1
	bPoly[0] = 1
	var lDeg uint32
	bVal := byte(1)

	for n := 0; n < twoD; n++ {
		d := syn[n]
		for i := 1; i <= n; i++ {
			_, borrow := bits.Sub64(uint64(lDeg), uint64(i), 0)
			leMask := -byte(1 ^ borrow)
			d ^= gf256MulCT(cPoly[i], syn[n-i]) & leMask
		}

		for i := 0; i <= twoD; i++ {
			tPoly[i] = cPoly[i]
		}
		coef := gf256MulCT(d, gf256InvCT(bVal))
		for i := twoD; i > 0; i-- {
			bPoly[i] = bPoly[i-1]
		}
		bPoly[0] = 0

		dNonZero := byte((uint32(d) | (0 - uint32(d))) >> 31)
		dMask := -dNonZero
		for i := 0; i <= twoD; i++ {
			cPoly[i] ^= gf256MulCT(coef, bPoly[i]) & dMask
		}

		_, borrow := bits.Sub64(uint64(n), uint64(2*lDeg), 0)
		swapCond := dNonZero & byte(1^borrow)
		swapMask := -swapCond
		swapMask32 := -uint32(swapCond)

		for i := 0; i <= twoD; i++ {
			bPoly[i] = (bPoly[i] &^ swapMask) | (tPoly[i] & swapMask)
		}
		newL := uint32(n+1) - lDeg
		lDeg = (lDeg &^ swapMask32) | (newL & swapMask32)
		bVal = (bVal &^ swapMask) | (d & swapMask)
	}

	for j := 0; j < delta; j++ {
		var s byte
		for t := 0; t <= j; t++ {
			s ^= gf256MulCT(cPoly[t], syn[j-t])
		}
		omega[j] = s
	}

	var rootsFound uint32
	var denZero uint32
	for u := 0; u < n1; u++ {
		idx := 0
		if u > 0 {
			idx = 255 - u
		}
		xInv := rsAlphaPow[idx]
		var evalC byte
		for i := delta; i >= 0; i-- {
			evalC = gf256MulCT(evalC, xInv) ^ cPoly[i]
		}
		isRoot := uint32(1) ^ ((uint32(evalC) | (0 - uint32(evalC))) >> 31)
		rootsFound += isRoot

		var num byte
		for j := delta - 1; j >= 0; j-- {
			num = gf256MulCT(num, xInv) ^ omega[j]
		}

		xInvSq := gf256MulCT(xInv, xInv)
		var den byte
		xPow := byte(1)
		for i := 1; i <= delta; i += 2 {
			den ^= gf256MulCT(cPoly[i], xPow)
			xPow = gf256MulCT(xPow, xInvSq)
		}

		denIsZero := uint32(1) ^ ((uint32(den) | (0 - uint32(den))) >> 31)
		denZero |= isRoot & denIsZero
		errMag := gf256MulCT(num, gf256InvCT(den))
		applyMask := -byte(isRoot & (1 ^ denIsZero))
		corr[u] = rx[u] ^ (errMag & applyMask)
	}

	var synRe byte
	for j := 0; j < twoD; j++ {
		aj := rsAlphaPow[j+1]
		var acc byte
		for u := n1 - 1; u >= 0; u-- {
			acc = gf256MulCT(acc, aj) ^ corr[u]
		}
		synRe |= acc
	}

	_, degBorrow := bits.Sub64(uint64(delta), uint64(lDeg), 0)
	degOk := uint32(1 ^ degBorrow)
	cntDiff := rootsFound ^ lDeg
	cntOk := uint32(1) ^ ((cntDiff | (0 - cntDiff)) >> 31)
	denOk := uint32(1) ^ denZero
	synOk := uint32(1) ^ ((uint32(synRe) | (0 - uint32(synRe))) >> 31)

	copyBytesScalar(msgOut[:k], corr[n1-k:n1])

	clear(syn[:])
	clear(cPoly[:])
	clear(bPoly[:])
	clear(tPoly[:])
	clear(omega[:])
	clear(corr[:])
	runtime.KeepAlive(&syn)
	runtime.KeepAlive(&cPoly)
	runtime.KeepAlive(&bPoly)
	runtime.KeepAlive(&tPoly)
	runtime.KeepAlive(&omega)
	runtime.KeepAlive(&corr)
	res := degOk & cntOk & denOk & synOk
	_, _, _, _ = scrubGPRs(0, 0, 0, 0, 0, 0, 0, 0, 0)
	return res
}
