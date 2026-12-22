//go:build amd64 && !purego

package hqc

import (
	"runtime"
	"sync"

	"golang.org/x/sys/cpu"
)

//go:noescape
func clmulBatch8x8AVX512(dst, a, b *uint64, count int)

//go:noescape
func clmulBatch4x4VPCLMULAVX2(dst, a, b *uint64, count int)

//go:noescape
func clmulBatch4x4AVX2(dst, a, b *uint64, count int)

//go:noescape
func clmulBatch2x2PCLMUL(dst, a, b *uint64, count int)

//go:noescape
func polyXorWordsAVX512(dst, src *uint64, count int)

//go:noescape
func polyXorWordsAVX2(dst, src *uint64, count int)

//go:noescape
func polyXorWordsPCLMUL(dst, src *uint64, count int)

//go:noescape
func scatterSupportCTAVX512(words *uint64, wCount int, wIdx *uint32, bitMask *uint64, omega int)

//go:noescape
func scatterSupportCTAVX2(words *uint64, wCount int, wIdx *uint32, bitMask *uint64, omega int)

//go:noescape
func scatterSupportCTPCLMUL(words *uint64, wCount int, wIdx *uint32, bitMask *uint64, omega int)

//go:noescape
func fht128DecodeAVX512(rxOut *byte, vWords *uint64, n1, mDup int)

//go:noescape
func fht128DecodeAVX2(rxOut *byte, vWords *uint64, n1, mDup int)

//go:noescape
func fht128DecodePCLMUL(rxOut *byte, vWords *uint64, n1, mDup int)

//go:noescape
func rsEncodeGFNI(cwOut, msg *byte, k, red int, genTop64 *[64]byte)

//go:noescape
func rsEncodeGFNIAVX2(cwOut, msg *byte, k, red int, genTop *byte)

//go:noescape
func rsEncodeAVX2(cwOut, msg *byte, k, red int, genTop *byte)

//go:noescape
func rsEncodePCLMUL(cwOut, msg *byte, k, red int, genTop *byte)

//go:noescape
func rsDecodeCTGFNI(msgOut, rx *byte, n1, k, delta int) uint32

//go:noescape
func rsDecodeCTGFNIAVX2(msgOut, rx *byte, n1, k, delta int) uint32

//go:noescape
func gf256MulXorVec64AVX2(dst, src *[64]byte, scalar byte)

//go:noescape
func gf256MulXorVec64PCLMUL(dst, src *[64]byte, scalar byte)

//go:noescape
func gf256MulXorVecAVX2(dst, src *byte, scalar byte, chunks32 int)

//go:noescape
func gf256MulXorVecPCLMUL(dst, src *byte, scalar byte, chunks16 int)

//go:noescape
func keccakF1600AVX512(state *[25]uint64)

//go:noescape
func keccakF1600AVX2(state *[25]uint64)

//go:noescape
func keccakF1600PCLMUL(state *[25]uint64)

//go:noescape
func clobberScratchGPRs()

const (
	amd64Chunk32       = 6
	amd64LeafWordsA512 = amd64Chunk32 * 9 * 8   // 432
	amd64LeafWordsP512 = amd64Chunk32 * 9 * 16  // 864
	amd64LeafWordsA256 = amd64Chunk32 * 27 * 4  // 648
	amd64LeafWordsP256 = amd64Chunk32 * 27 * 8  // 1296
	amd64LeafWordsA128 = amd64Chunk32 * 81 * 2  // 972
	amd64LeafWordsP128 = amd64Chunk32 * 81 * 4  // 1944
)

type amd64PolyArena struct {
	leafA    [amd64LeafWordsA128]uint64
	leafB    [amd64LeafWordsA128]uint64
	leafP    [amd64LeafWordsP128]uint64
	expAM    [16]uint64
	expA8    [72]uint64
	expA4    [108]uint64
	recQ0    [32]uint64
	recQ1    [32]uint64
	recQM    [32]uint64
	recP16   [144]uint64
	recP8    [216]uint64
	m96A     [amd64Chunk32][32]uint64
	m96B     [amd64Chunk32][32]uint64
	m96P     [amd64Chunk32][64]uint64
	midTA96  [96]uint64
	midTB96  [96]uint64
	midTP192 [192]uint64
	l320TA   [160]uint64
	l320TB   [160]uint64
	l320TP   [320]uint64
	topTA    [320]uint64
	topTB    [320]uint64
	topTP    [640]uint64
	prod     [1920]uint64
}

var amd64PolyPool = sync.Pool{
	New: func() any {
		return new(amd64PolyArena)
	},
}

func polyXorAcc(dst, src *uint64, count int, tier TierID) {
	switch {
	case tier >= TierAVX512:
		polyXorWordsAVX512(dst, src, count)
	case tier >= TierAVX2:
		polyXorWordsAVX2(dst, src, count)
	default:
		polyXorWordsPCLMUL(dst, src, count)
	}
}

func xor32(dst, a, b *[32]uint64) {
	for i := 0; i < 32; i++ {
		dst[i] = a[i] ^ b[i]
	}
}

func xor96(dst, a, b *[96]uint64) {
	for i := 0; i < 96; i++ {
		dst[i] = a[i] ^ b[i]
	}
}

func xor160(dst, a, b *[160]uint64) {
	for i := 0; i < 160; i++ {
		dst[i] = a[i] ^ b[i]
	}
}

func expand16To8(dst *[24]uint64, src *[16]uint64) {
	for i := 0; i < 8; i++ {
		s0, s1 := src[i], src[8+i]
		dst[i] = s0
		dst[8+i] = s1
		dst[16+i] = s0 ^ s1
	}
}

func recon8To16(out *[32]uint64, lp *[48]uint64) {
	for i := 0; i < 8; i++ {
		p0l, p0h := lp[i], lp[8+i]
		p1l, p1h := lp[16+i], lp[24+i]
		pml, pmh := lp[32+i], lp[40+i]
		t := p0h ^ p1l
		out[i] = p0l
		out[8+i] = t ^ p0l ^ pml
		out[16+i] = t ^ p1h ^ pmh
		out[24+i] = p1h
	}
}

func expand32To8(la *[72]uint64, a *[32]uint64, ar *amd64PolyArena) {
	am := &ar.expAM
	for i := 0; i < 16; i += 4 {
		am[i+0] = a[i+0] ^ a[16+i+0]
		am[i+1] = a[i+1] ^ a[16+i+1]
		am[i+2] = a[i+2] ^ a[16+i+2]
		am[i+3] = a[i+3] ^ a[16+i+3]
	}
	expand16To8((*[24]uint64)(la[0:24]), (*[16]uint64)(a[0:16]))
	expand16To8((*[24]uint64)(la[24:48]), (*[16]uint64)(a[16:32]))
	expand16To8((*[24]uint64)(la[48:72]), am)
}

func recon8To32(out *[64]uint64, lp *[144]uint64, ar *amd64PolyArena) {
	q0 := &ar.recQ0
	q1 := &ar.recQ1
	qm := &ar.recQM
	for i := 0; i < 8; i++ {
		p0l, p0h := lp[i], lp[8+i]
		p1l, p1h := lp[16+i], lp[24+i]
		pml, pmh := lp[32+i], lp[40+i]
		t := p0h ^ p1l
		q0[i] = p0l
		q0[8+i] = t ^ p0l ^ pml
		q0[16+i] = t ^ p1h ^ pmh
		q0[24+i] = p1h
	}
	for i := 0; i < 8; i++ {
		p0l, p0h := lp[48+i], lp[56+i]
		p1l, p1h := lp[64+i], lp[72+i]
		pml, pmh := lp[80+i], lp[88+i]
		t := p0h ^ p1l
		q1[i] = p0l
		q1[8+i] = t ^ p0l ^ pml
		q1[16+i] = t ^ p1h ^ pmh
		q1[24+i] = p1h
	}
	for i := 0; i < 8; i++ {
		p0l, p0h := lp[96+i], lp[104+i]
		p1l, p1h := lp[112+i], lp[120+i]
		pml, pmh := lp[128+i], lp[136+i]
		t := p0h ^ p1l
		qm[i] = p0l
		qm[8+i] = t ^ p0l ^ pml
		qm[16+i] = t ^ p1h ^ pmh
		qm[24+i] = p1h
	}
	for i := 0; i < 16; i++ {
		q0l, q0h := q0[i], q0[16+i]
		q1l, q1h := q1[i], q1[16+i]
		qml, qmh := qm[i], qm[16+i]
		t := q0h ^ q1l
		out[i] = q0l
		out[16+i] = t ^ q0l ^ qml
		out[32+i] = t ^ q1h ^ qmh
		out[48+i] = q1h
	}
}

func expand8To4(dst *[12]uint64, src *[8]uint64) {
	s0, s1, s2, s3 := src[0], src[1], src[2], src[3]
	s4, s5, s6, s7 := src[4], src[5], src[6], src[7]
	dst[0], dst[1], dst[2], dst[3] = s0, s1, s2, s3
	dst[4], dst[5], dst[6], dst[7] = s4, s5, s6, s7
	dst[8], dst[9], dst[10], dst[11] = s0^s4, s1^s5, s2^s6, s3^s7
}

func recon4To8(out *[16]uint64, lp *[24]uint64) {
	for i := 0; i < 4; i++ {
		p0l, p0h := lp[i], lp[4+i]
		p1l, p1h := lp[8+i], lp[12+i]
		pml, pmh := lp[16+i], lp[20+i]
		t := p0h ^ p1l
		out[i] = p0l
		out[4+i] = t ^ p0l ^ pml
		out[8+i] = t ^ p1h ^ pmh
		out[12+i] = p1h
	}
}

func expand32To4(la *[108]uint64, a *[32]uint64, ar *amd64PolyArena) {
	a8 := &ar.expA8
	expand32To8(a8, a, ar)
	for k := 0; k < 9; k++ {
		src := (*[8]uint64)(a8[k*8 : k*8+8])
		dst := (*[12]uint64)(la[k*12 : k*12+12])
		s0, s1, s2, s3 := src[0], src[1], src[2], src[3]
		s4, s5, s6, s7 := src[4], src[5], src[6], src[7]
		dst[0], dst[1], dst[2], dst[3] = s0, s1, s2, s3
		dst[4], dst[5], dst[6], dst[7] = s4, s5, s6, s7
		dst[8], dst[9], dst[10], dst[11] = s0^s4, s1^s5, s2^s6, s3^s7
	}
}

func recon4To32(out *[64]uint64, lp *[216]uint64, ar *amd64PolyArena) {
	p16 := &ar.recP16
	for k := 0; k < 9; k++ {
		d := (*[16]uint64)(p16[k*16 : k*16+16])
		s := (*[24]uint64)(lp[k*24 : k*24+24])
		for i := 0; i < 4; i++ {
			p0l, p0h := s[i], s[4+i]
			p1l, p1h := s[8+i], s[12+i]
			pml, pmh := s[16+i], s[20+i]
			t := p0h ^ p1l
			d[i] = p0l
			d[4+i] = t ^ p0l ^ pml
			d[8+i] = t ^ p1h ^ pmh
			d[12+i] = p1h
		}
	}
	recon8To32(out, p16, ar)
}

func expand4To2(dst *[6]uint64, src *[4]uint64) {
	s0, s1, s2, s3 := src[0], src[1], src[2], src[3]
	dst[0], dst[1] = s0, s1
	dst[2], dst[3] = s2, s3
	dst[4], dst[5] = s0^s2, s1^s3
}

func recon2To4(out *[8]uint64, lp *[12]uint64) {
	p0_0, p0_1, p0_2, p0_3 := lp[0], lp[1], lp[2], lp[3]
	p1_0, p1_1, p1_2, p1_3 := lp[4], lp[5], lp[6], lp[7]
	pm_0, pm_1, pm_2, pm_3 := lp[8], lp[9], lp[10], lp[11]
	t0 := p0_2 ^ p1_0
	t1 := p0_3 ^ p1_1
	out[0] = p0_0
	out[1] = p0_1
	out[2] = t0 ^ p0_0 ^ pm_0
	out[3] = t1 ^ p0_1 ^ pm_1
	out[4] = t0 ^ p1_2 ^ pm_2
	out[5] = t1 ^ p1_3 ^ pm_3
	out[6] = p1_2
	out[7] = p1_3
}

func expand32To2(la *[162]uint64, a *[32]uint64, ar *amd64PolyArena) {
	a4 := &ar.expA4
	expand32To4(a4, a, ar)
	for k := 0; k < 27; k++ {
		expand4To2(
			(*[6]uint64)(la[k*6:k*6+6]),
			(*[4]uint64)(a4[k*4:k*4+4]),
		)
	}
}

func recon2To32(out *[64]uint64, lp *[324]uint64, ar *amd64PolyArena) {
	p8 := &ar.recP8
	for k := 0; k < 27; k++ {
		d := (*[8]uint64)(p8[k*8 : k*8+8])
		s := (*[12]uint64)(lp[k*12 : k*12+12])
		p0_0, p0_1, p0_2, p0_3 := s[0], s[1], s[2], s[3]
		p1_0, p1_1, p1_2, p1_3 := s[4], s[5], s[6], s[7]
		pm_0, pm_1, pm_2, pm_3 := s[8], s[9], s[10], s[11]
		t0 := p0_2 ^ p1_0
		t1 := p0_3 ^ p1_1
		d[0] = p0_0
		d[1] = p0_1
		d[2] = t0 ^ p0_0 ^ pm_0
		d[3] = t1 ^ p0_1 ^ pm_1
		d[4] = t0 ^ p1_2 ^ pm_2
		d[5] = t1 ^ p1_3 ^ pm_3
		d[6] = p1_2
		d[7] = p1_3
	}
	recon4To32(out, p8, ar)
}

func mulBatch32(out *[amd64Chunk32][64]uint64, a, b *[amd64Chunk32][32]uint64, chunk int, tier TierID, ar *amd64PolyArena) {
	if tier >= TierAVX512 {
		for k := 0; k < chunk; k++ {
			expand32To8((*[72]uint64)(ar.leafA[k*72:k*72+72]), &a[k], ar)
			expand32To8((*[72]uint64)(ar.leafB[k*72:k*72+72]), &b[k], ar)
		}
		clmulBatch8x8AVX512(&ar.leafP[0], &ar.leafA[0], &ar.leafB[0], chunk*9)
		for k := 0; k < chunk; k++ {
			recon8To32(&out[k], (*[144]uint64)(ar.leafP[k*144:k*144+144]), ar)
		}
		return
	}
	if tier >= TierAVX2 {
		for k := 0; k < chunk; k++ {
			expand32To4((*[108]uint64)(ar.leafA[k*108:k*108+108]), &a[k], ar)
			expand32To4((*[108]uint64)(ar.leafB[k*108:k*108+108]), &b[k], ar)
		}
		if hasVPCLMUL256 {
			clmulBatch4x4VPCLMULAVX2(&ar.leafP[0], &ar.leafA[0], &ar.leafB[0], chunk*27)
		} else {
			clmulBatch4x4AVX2(&ar.leafP[0], &ar.leafA[0], &ar.leafB[0], chunk*27)
		}
		for k := 0; k < chunk; k++ {
			recon4To32(&out[k], (*[216]uint64)(ar.leafP[k*216:k*216+216]), ar)
		}
		return
	}
	for k := 0; k < chunk; k++ {
		expand32To2((*[162]uint64)(ar.leafA[k*162:k*162+162]), &a[k], ar)
		expand32To2((*[162]uint64)(ar.leafB[k*162:k*162+162]), &b[k], ar)
	}
	clmulBatch2x2PCLMUL(&ar.leafP[0], &ar.leafA[0], &ar.leafB[0], chunk*81)
	for k := 0; k < chunk; k++ {
		recon2To32(&out[k], (*[324]uint64)(ar.leafP[k*324:k*324+324]), ar)
	}
}

func mul64x64(out *[128]uint64, a, b *[64]uint64, tier TierID, ar *amd64PolyArena) {
	ar.m96A[0] = *(*[32]uint64)(a[0:32])
	ar.m96B[0] = *(*[32]uint64)(b[0:32])
	ar.m96A[1] = *(*[32]uint64)(a[32:64])
	ar.m96B[1] = *(*[32]uint64)(b[32:64])
	xor32(&ar.m96A[2], (*[32]uint64)(a[0:32]), (*[32]uint64)(a[32:64]))
	xor32(&ar.m96B[2], (*[32]uint64)(b[0:32]), (*[32]uint64)(b[32:64]))

	mulBatch32(&ar.m96P, &ar.m96A, &ar.m96B, 3, tier, ar)

	p := &ar.m96P
	for i := 0; i < 32; i++ {
		p0l, p0h := p[0][i], p[0][32+i]
		p1l, p1h := p[1][i], p[1][32+i]
		pml, pmh := p[2][i], p[2][32+i]
		t := p0h ^ p1l
		out[i] = p0l
		out[32+i] = t ^ p0l ^ pml
		out[64+i] = t ^ p1h ^ pmh
		out[96+i] = p1h
	}
}

func mul96x96(out *[192]uint64, a, b *[96]uint64, tier TierID, ar *amd64PolyArena) {
	ar.m96A[0] = *(*[32]uint64)(a[0:32])
	ar.m96B[0] = *(*[32]uint64)(b[0:32])
	ar.m96A[1] = *(*[32]uint64)(a[32:64])
	ar.m96B[1] = *(*[32]uint64)(b[32:64])
	ar.m96A[2] = *(*[32]uint64)(a[64:96])
	ar.m96B[2] = *(*[32]uint64)(b[64:96])
	xor32(&ar.m96A[3], (*[32]uint64)(a[0:32]), (*[32]uint64)(a[32:64]))
	xor32(&ar.m96B[3], (*[32]uint64)(b[0:32]), (*[32]uint64)(b[32:64]))
	xor32(&ar.m96A[4], (*[32]uint64)(a[0:32]), (*[32]uint64)(a[64:96]))
	xor32(&ar.m96B[4], (*[32]uint64)(b[0:32]), (*[32]uint64)(b[64:96]))
	xor32(&ar.m96A[5], (*[32]uint64)(a[32:64]), (*[32]uint64)(a[64:96]))
	xor32(&ar.m96B[5], (*[32]uint64)(b[32:64]), (*[32]uint64)(b[64:96]))

	mulBatch32(&ar.m96P, &ar.m96A, &ar.m96B, 6, tier, ar)

	p := &ar.m96P
	for j := 0; j < 32; j++ {
		p0l := p[0][j]
		p0h := p[0][32+j]
		p1l := p[1][j]
		p1h := p[1][32+j]
		out[j] = p0l
		out[32+j] = p0h ^ p[3][j] ^ p0l ^ p1l
		d01h := p[3][32+j] ^ p0h ^ p1h

		p2l := p[2][j]
		p2h := p[2][32+j]
		out[64+j] = p1l ^ d01h ^ p[4][j] ^ p0l ^ p2l
		d02h := p[4][32+j] ^ p0h ^ p2h

		out[96+j] = p1h ^ d02h ^ p[5][j] ^ p1l ^ p2l
		out[128+j] = p2l ^ p[5][32+j] ^ p1h ^ p2h
		out[160+j] = p2h
	}
}

func mul288x288(out *[576]uint64, a, b *[288]uint64, tier TierID, ar *amd64PolyArena) {
	ta := &ar.midTA96
	tb := &ar.midTB96
	tp := &ar.midTP192

	mul96x96(tp, (*[96]uint64)(a[0:96]), (*[96]uint64)(b[0:96]), tier, ar)
	*(*[192]uint64)(out[0:192]) = *tp
	clear(out[192:576])
	polyXorAcc(&out[96], &tp[0], 192, tier)
	polyXorAcc(&out[192], &tp[0], 192, tier)

	mul96x96(tp, (*[96]uint64)(a[96:192]), (*[96]uint64)(b[96:192]), tier, ar)
	polyXorAcc(&out[96], &tp[0], 192, tier)
	polyXorAcc(&out[192], &tp[0], 192, tier)
	polyXorAcc(&out[288], &tp[0], 192, tier)

	mul96x96(tp, (*[96]uint64)(a[192:288]), (*[96]uint64)(b[192:288]), tier, ar)
	polyXorAcc(&out[192], &tp[0], 192, tier)
	polyXorAcc(&out[288], &tp[0], 192, tier)
	polyXorAcc(&out[384], &tp[0], 192, tier)

	xor96(ta, (*[96]uint64)(a[0:96]), (*[96]uint64)(a[96:192]))
	xor96(tb, (*[96]uint64)(b[0:96]), (*[96]uint64)(b[96:192]))
	mul96x96(tp, ta, tb, tier, ar)
	polyXorAcc(&out[96], &tp[0], 192, tier)

	xor96(ta, (*[96]uint64)(a[0:96]), (*[96]uint64)(a[192:288]))
	xor96(tb, (*[96]uint64)(b[0:96]), (*[96]uint64)(b[192:288]))
	mul96x96(tp, ta, tb, tier, ar)
	polyXorAcc(&out[192], &tp[0], 192, tier)

	xor96(ta, (*[96]uint64)(a[96:192]), (*[96]uint64)(a[192:288]))
	xor96(tb, (*[96]uint64)(b[96:192]), (*[96]uint64)(b[192:288]))
	mul96x96(tp, ta, tb, tier, ar)
	polyXorAcc(&out[288], &tp[0], 192, tier)
}

func mul160x160(out *[320]uint64, a, b *[160]uint64, tier TierID, ar *amd64PolyArena) {
	ta := &ar.midTA96
	tb := &ar.midTB96
	pm := &ar.midTP192

	mul96x96((*[192]uint64)(out[0:192]), (*[96]uint64)(a[0:96]), (*[96]uint64)(b[0:96]), tier, ar)
	mul64x64((*[128]uint64)(out[192:320]), (*[64]uint64)(a[96:160]), (*[64]uint64)(b[96:160]), tier, ar)

	for i := 0; i < 64; i += 4 {
		ta[i+0] = a[i+0] ^ a[96+i+0]
		ta[i+1] = a[i+1] ^ a[96+i+1]
		ta[i+2] = a[i+2] ^ a[96+i+2]
		ta[i+3] = a[i+3] ^ a[96+i+3]
		tb[i+0] = b[i+0] ^ b[96+i+0]
		tb[i+1] = b[i+1] ^ b[96+i+1]
		tb[i+2] = b[i+2] ^ b[96+i+2]
		tb[i+3] = b[i+3] ^ b[96+i+3]
	}
	*(*[32]uint64)(ta[64:96]) = *(*[32]uint64)(a[64:96])
	*(*[32]uint64)(tb[64:96]) = *(*[32]uint64)(b[64:96])

	mul96x96(pm, ta, tb, tier, ar)
	polyXorAcc(&pm[0], &out[0], 160, tier)
	polyXorAcc(&pm[0], &out[192], 128, tier)
	polyXorAcc(&out[96], &pm[0], 160, tier)
}

func mul320x320(out *[640]uint64, a, b *[320]uint64, tier TierID, ar *amd64PolyArena) {
	ta := &ar.l320TA
	tb := &ar.l320TB
	tp := &ar.l320TP

	mul160x160((*[320]uint64)(out[0:320]), (*[160]uint64)(a[0:160]), (*[160]uint64)(b[0:160]), tier, ar)
	mul160x160((*[320]uint64)(out[320:640]), (*[160]uint64)(a[160:320]), (*[160]uint64)(b[160:320]), tier, ar)

	xor160(ta, (*[160]uint64)(a[0:160]), (*[160]uint64)(a[160:320]))
	xor160(tb, (*[160]uint64)(b[0:160]), (*[160]uint64)(b[160:320]))
	mul160x160(tp, ta, tb, tier, ar)
	polyXorAcc(&tp[0], &out[0], 320, tier)
	polyXorAcc(&tp[0], &out[320], 320, tier)
	polyXorAcc(&out[160], &tp[0], 320, tier)
}

func loadPadded288(dst *[288]uint64, s []uint64, off, wCount int) {
	rem := wCount - off
	if rem >= 288 {
		*dst = *(*[288]uint64)(s[off : off+288])
		return
	}
	if rem > 0 {
		copy(dst[:rem], s[off:wCount])
		clear(dst[rem:])
		return
	}
	clear(dst[:])
}

func loadPadded320(dst *[320]uint64, s []uint64, off, wCount int) {
	rem := wCount - off
	if rem >= 320 {
		*dst = *(*[320]uint64)(s[off : off+320])
		return
	}
	if rem > 0 {
		copy(dst[:rem], s[off:wCount])
		clear(dst[rem:])
		return
	}
	clear(dst[:])
}

func xorPadded320(dst *[320]uint64, s []uint64, off0, off1, wCount int, tier TierID) {
	loadPadded320(dst, s, off0, wCount)
	rem1 := wCount - off1
	if rem1 > 320 {
		rem1 = 320
	}
	if rem1 > 0 {
		polyXorAcc(&dst[0], &s[off1], rem1, tier)
	}
}

func reduceCyclicFast(out, prod []uint64, wCount, nBits int) {
	r := uint(nBits) & 63
	if r == 0 {
		lo := prod[:wCount]
		hi := prod[wCount : 2*wCount]
		out = out[:wCount]
		for i := 0; i < wCount; i++ {
			out[i] = lo[i] ^ hi[i]
		}
		return
	}
	vWords := wCount - 1
	topMask := (uint64(1) << r) - 1
	shiftL := (64 - r) & 63
	lo := prod[:wCount]
	hi := prod[vWords : 2*wCount]
	out = out[:wCount]
	_ = hi[wCount]
	for i := 0; i < wCount; i++ {
		out[i] = lo[i] ^ (hi[i] >> r) ^ (hi[i+1] << shiftL)
	}
	out[vWords] &= topMask
}

func dispatchScatterSupportCT(words []uint64, wIdx []uint32, bitMask []uint64, sc *kemScratch) {
	if len(words) == 0 {
		return
	}
	if len(wIdx) == 0 {
		clear(words)
		return
	}
	switch TierCode() {
	case TierAVX512:
		scatterSupportCTAVX512(&words[0], len(words), &wIdx[0], &bitMask[0], len(wIdx))
	case TierAVX2:
		scatterSupportCTAVX2(&words[0], len(words), &wIdx[0], &bitMask[0], len(wIdx))
	case TierPCLMUL:
		scatterSupportCTPCLMUL(&words[0], len(words), &wIdx[0], &bitMask[0], len(wIdx))
	default:
		scatterSupportCTPureGo(words, wIdx, bitMask, sc)
		clobberScratchGPRs()
	}
}

func dispatchPolyMulMod(out, a, b []uint64, wCount, nBits int) {
	tier := TierCode()
	if tier < TierPCLMUL || wCount <= 16 {
		polyMulModPureGo(out, a, b, wCount, nBits)
		clobberScratchGPRs()
		return
	}
	m := paddedKaratsubaLen(wCount)
	if m != 288 && m != 576 && m != 960 {
		polyMulModPureGo(out, a, b, wCount, nBits)
		clobberScratchGPRs()
		return
	}

	polyMulModAMD64Body(out, a, b, wCount, nBits, m, tier)
	wipeKernelStack()
	clobberScratchGPRs()
}

//go:noinline
func polyMulModAMD64Body(out, a, b []uint64, wCount, nBits, m int, tier TierID) {
	ar := amd64PolyPool.Get().(*amd64PolyArena)

	switch m {
	case 288:
		ta := (*[288]uint64)(ar.topTA[:288])
		tb := (*[288]uint64)(ar.topTB[:288])
		loadPadded288(ta, a, 0, wCount)
		loadPadded288(tb, b, 0, wCount)
		mul288x288((*[576]uint64)(ar.prod[:576]), ta, tb, tier, ar)

	case 576:
		ta := (*[288]uint64)(ar.topTA[:288])
		tb := (*[288]uint64)(ar.topTB[:288])
		tp := (*[576]uint64)(ar.topTP[:576])

		*ta = *(*[288]uint64)(a[0:288])
		*tb = *(*[288]uint64)(b[0:288])
		mul288x288((*[576]uint64)(ar.prod[0:576]), ta, tb, tier, ar)

		loadPadded288(ta, a, 288, wCount)
		loadPadded288(tb, b, 288, wCount)
		mul288x288((*[576]uint64)(ar.prod[576:1152]), ta, tb, tier, ar)

		polyXorAcc(&ta[0], &a[0], 288, tier)
		polyXorAcc(&tb[0], &b[0], 288, tier)
		mul288x288(tp, ta, tb, tier, ar)

		polyXorAcc(&tp[0], &ar.prod[0], 576, tier)
		polyXorAcc(&tp[0], &ar.prod[576], 576, tier)
		polyXorAcc(&ar.prod[288], &tp[0], 576, tier)

	case 960:
		ta := &ar.topTA
		tb := &ar.topTB
		tp := &ar.topTP
		prod := &ar.prod

		*ta = *(*[320]uint64)(a[0:320])
		*tb = *(*[320]uint64)(b[0:320])
		mul320x320(tp, ta, tb, tier, ar)
		*(*[640]uint64)(prod[0:640]) = *tp
		clear(prod[640:1920])
		polyXorAcc(&prod[320], &tp[0], 640, tier)
		polyXorAcc(&prod[640], &tp[0], 640, tier)

		loadPadded320(ta, a, 320, wCount)
		loadPadded320(tb, b, 320, wCount)
		mul320x320(tp, ta, tb, tier, ar)
		polyXorAcc(&prod[320], &tp[0], 640, tier)
		polyXorAcc(&prod[640], &tp[0], 640, tier)
		polyXorAcc(&prod[960], &tp[0], 640, tier)

		loadPadded320(ta, a, 640, wCount)
		loadPadded320(tb, b, 640, wCount)
		mul320x320(tp, ta, tb, tier, ar)
		polyXorAcc(&prod[640], &tp[0], 640, tier)
		polyXorAcc(&prod[960], &tp[0], 640, tier)
		polyXorAcc(&prod[1280], &tp[0], 640, tier)

		xorPadded320(ta, a, 0, 320, wCount, tier)
		xorPadded320(tb, b, 0, 320, wCount, tier)
		mul320x320(tp, ta, tb, tier, ar)
		polyXorAcc(&prod[320], &tp[0], 640, tier)

		xorPadded320(ta, a, 0, 640, wCount, tier)
		xorPadded320(tb, b, 0, 640, wCount, tier)
		mul320x320(tp, ta, tb, tier, ar)
		polyXorAcc(&prod[640], &tp[0], 640, tier)

		xorPadded320(ta, a, 320, 640, wCount, tier)
		xorPadded320(tb, b, 320, 640, wCount, tier)
		mul320x320(tp, ta, tb, tier, ar)
		polyXorAcc(&prod[960], &tp[0], 640, tier)
	}

	reduceCyclicFast(out, ar.prod[:2*wCount], wCount, nBits)

	switch {
	case tier >= TierAVX512:
		clear(ar.leafA[:amd64LeafWordsA512])
		clear(ar.leafB[:amd64LeafWordsA512])
		clear(ar.leafP[:amd64LeafWordsP512])
	case tier >= TierAVX2:
		clear(ar.leafA[:amd64LeafWordsA256])
		clear(ar.leafB[:amd64LeafWordsA256])
		clear(ar.leafP[:amd64LeafWordsP256])
		clear(ar.expA8[:])
		clear(ar.recP16[:])
	default:
		clear(ar.leafA[:])
		clear(ar.leafB[:])
		clear(ar.leafP[:])
		clear(ar.expA8[:])
		clear(ar.expA4[:])
		clear(ar.recP16[:])
		clear(ar.recP8[:])
	}
	clear(ar.expAM[:])
	clear(ar.recQ0[:])
	clear(ar.recQ1[:])
	clear(ar.recQM[:])
	clear(ar.m96A[:])
	clear(ar.m96B[:])
	clear(ar.m96P[:])
	clear(ar.midTA96[:])
	clear(ar.midTB96[:])
	clear(ar.midTP192[:])
	switch m {
	case 288:
		clear(ar.topTA[:288])
		clear(ar.topTB[:288])
		clear(ar.prod[:576])
	case 576:
		clear(ar.topTA[:288])
		clear(ar.topTB[:288])
		clear(ar.topTP[:576])
		clear(ar.prod[:1152])
	case 960:
		clear(ar.l320TA[:])
		clear(ar.l320TB[:])
		clear(ar.l320TP[:])
		clear(ar.topTA[:])
		clear(ar.topTB[:])
		clear(ar.topTP[:])
		clear(ar.prod[:])
	}
	runtime.KeepAlive(ar)
	amd64PolyPool.Put(ar)
}

func dispatchFHT128Decode(rxOut []byte, vWords []uint64, n1, mDup int) {
	if n1 <= 0 || mDup <= 0 || len(rxOut) < n1 || len(vWords) < 2*n1*mDup {
		fht128DecodePureGo(rxOut, vWords, n1, mDup)
		clobberScratchGPRs()
		return
	}
	switch TierCode() {
	case TierAVX512:
		if mDup <= 63 {
			fht128DecodeAVX512(&rxOut[0], &vWords[0], n1, mDup)
		} else {
			fht128DecodePureGo(rxOut, vWords, n1, mDup)
			clobberScratchGPRs()
		}
	case TierAVX2:
		if mDup <= 63 {
			fht128DecodeAVX2(&rxOut[0], &vWords[0], n1, mDup)
		} else {
			fht128DecodePureGo(rxOut, vWords, n1, mDup)
			clobberScratchGPRs()
		}
	case TierPCLMUL:
		if mDup <= 8 {
			fht128DecodePCLMUL(&rxOut[0], &vWords[0], n1, mDup)
		} else {
			fht128DecodePureGo(rxOut, vWords, n1, mDup)
			clobberScratchGPRs()
		}
	default:
		fht128DecodePureGo(rxOut, vWords, n1, mDup)
		clobberScratchGPRs()
	}
}

// Precomputed top-aligned 64-byte and 32-byte Reed-Solomon generator tables
// (g[0..red-1] placed at the top bytes [N-red .. N-1] so SIMD LFSR kernels load
// the aligned generator vector directly with zero runtime byte-shift loops).
var kRSGenTop64_15 = [64]byte{
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x4a, 0x51, 0xe0, 0x72, 0xdd, 0x73, 0x6e, 0x58, 0x5b, 0x97, 0x8b, 0x97, 0x54, 0xb8,
	0x15, 0xf2, 0x61, 0xc7, 0x57, 0x71, 0x68, 0xb8, 0xc5, 0x6f, 0x59, 0x51, 0x9c, 0x47, 0x80, 0xd9,
}

var kRSGenTop64_16 = [64]byte{
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x38, 0xb4, 0x91, 0x1e, 0x83, 0x69, 0x1c, 0x3c, 0x6b, 0x21, 0xce, 0xb8, 0x9b, 0xf9, 0x99, 0xe7,
	0x70, 0x0b, 0xe7, 0x01, 0x90, 0xc9, 0x47, 0x3e, 0x08, 0x96, 0x8e, 0xf6, 0x21, 0xd6, 0x1a, 0x96,
}

var kRSGenTop64_29 = [64]byte{
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23, 0xcb, 0x23, 0x34, 0xa5, 0x79, 0x7d, 0x49, 0x88, 0x2a,
	0xeb, 0x52, 0xe8, 0x7a, 0x43, 0x62, 0x33, 0xbc, 0xe6, 0x52, 0xa4, 0x75, 0x67, 0xb8, 0xd1, 0xda,
	0xf4, 0xb5, 0x7a, 0x0a, 0x19, 0x8a, 0xd8, 0xb6, 0xe1, 0x91, 0x64, 0xf4, 0x05, 0x8e, 0xd5, 0xee,
	0x0f, 0x96, 0x3b, 0x1c, 0xf4, 0xde, 0xfc, 0x55, 0x7d, 0x3b, 0x34, 0xd7, 0xb4, 0x22, 0xad, 0xd0,
}

var kRSGenTop32_15 = [32]byte{
	0x00, 0x00, 0x4a, 0x51, 0xe0, 0x72, 0xdd, 0x73, 0x6e, 0x58, 0x5b, 0x97, 0x8b, 0x97, 0x54, 0xb8,
	0x15, 0xf2, 0x61, 0xc7, 0x57, 0x71, 0x68, 0xb8, 0xc5, 0x6f, 0x59, 0x51, 0x9c, 0x47, 0x80, 0xd9,
}

var kRSGenTop32_16 = [32]byte{
	0x38, 0xb4, 0x91, 0x1e, 0x83, 0x69, 0x1c, 0x3c, 0x6b, 0x21, 0xce, 0xb8, 0x9b, 0xf9, 0x99, 0xe7,
	0x70, 0x0b, 0xe7, 0x01, 0x90, 0xc9, 0x47, 0x3e, 0x08, 0x96, 0x8e, 0xf6, 0x21, 0xd6, 0x1a, 0x96,
}

func dispatchRSEncode(cwOut, msg []byte, n1, k, delta int, genPoly []byte) {
	red := n1 - k
	if k <= 0 || red <= 0 || len(cwOut) < n1 || len(msg) < k || len(genPoly) < red {
		rsEncodePureGo(cwOut, msg, n1, k, delta, genPoly)
		clobberScratchGPRs()
		return
	}
	var top64 *[64]byte
	var topVar *byte
	switch {
	case delta == 15 && red == 30:
		top64 = &kRSGenTop64_15
		topVar = &kRSGenTop32_15[0]
	case delta == 16 && red == 32:
		top64 = &kRSGenTop64_16
		topVar = &kRSGenTop32_16[0]
	case delta == 29 && red == 58:
		top64 = &kRSGenTop64_29
		topVar = &kRSGenTop64_29[0]
	default:
		rsEncodePureGo(cwOut, msg, n1, k, delta, genPoly)
		clobberScratchGPRs()
		return
	}
	switch TierCode() {
	case TierAVX512:
		rsEncodeGFNI(&cwOut[0], &msg[0], k, red, top64)
	case TierAVX2:
		if hasGFNI {
			rsEncodeGFNIAVX2(&cwOut[0], &msg[0], k, red, topVar)
		} else {
			rsEncodeAVX2(&cwOut[0], &msg[0], k, red, topVar)
		}
	case TierPCLMUL:
		rsEncodePCLMUL(&cwOut[0], &msg[0], k, red, topVar)
	default:
		rsEncodePureGo(cwOut, msg, n1, k, delta, genPoly)
		clobberScratchGPRs()
	}
}

func rsDecodeCTVectorBM(msgOut, rx []byte, n1, k, delta int, useAVX2 bool) uint32 {
	res := rsDecodeCTVectorBMBody(msgOut, rx, n1, k, delta, useAVX2)
	wipeKernelStack()
	return res
}

//go:noinline
func rsDecodeCTVectorBMBody(msgOut, rx []byte, n1, k, delta int, useAVX2 bool) uint32 {
	twoD := 2 * delta
	nChunks32 := (n1 + 31) / 32
	nChunks16 := (n1 + 15) / 16

	var syn [64]byte
	var cPoly [64]byte
	var bPoly [64]byte
	var tPoly [64]byte
	var omega [64]byte
	var evalC [96]byte
	var numV [96]byte
	var denV [96]byte
	var corr [96]byte
	var synReVec [64]byte

	// Phase 1: Vectorized syndrome evaluation across all 2*delta roots
	if useAVX2 {
		for u := 0; u < n1; u++ {
			gf256MulXorVec64AVX2(&syn, &rsSynPowVec[u], rx[u])
		}
	} else {
		for u := 0; u < n1; u++ {
			gf256MulXorVec64PCLMUL(&syn, &rsSynPowVec[u], rx[u])
		}
	}
	clear(syn[twoD:])

	// Phase 2: Constant-time Berlekamp-Massey
	cPoly[0] = 1
	bPoly[0] = 1
	var lDeg uint32
	bVal := byte(1)

	for n := 0; n < twoD; n++ {
		d := syn[n]
		for i := 1; i <= n; i++ {
			leMask := -byte(uint32(int32(i-1-int(lDeg))>>31) & 1)
			d ^= gf256MulCT(cPoly[i], syn[n-i]) & leMask
		}

		tPoly = cPoly
		coef := gf256MulCT(d, gf256InvCT(bVal))
		for i := twoD; i > 0; i-- {
			bPoly[i] = bPoly[i-1]
		}
		bPoly[0] = 0

		if useAVX2 {
			gf256MulXorVec64AVX2(&cPoly, &bPoly, coef)
		} else {
			gf256MulXorVec64PCLMUL(&cPoly, &bPoly, coef)
		}

		dNonZero := byte((uint32(d) | (0 - uint32(d))) >> 31)
		twoLLeN := byte(uint32(int32(int(2*lDeg)-1-n)>>31) & 1)
		swapCond := dNonZero & twoLLeN
		swapMask := -swapCond
		swapMask32 := -uint32(swapCond)

		for i := 0; i <= twoD; i++ {
			bPoly[i] = (bPoly[i] &^ swapMask) | (tPoly[i] & swapMask)
		}
		newL := uint32(n+1) - lDeg
		lDeg = (lDeg &^ swapMask32) | (newL & swapMask32)
		bVal = (bVal &^ swapMask) | (d & swapMask)
	}

	// Phase 3: Error evaluator omega = (C * syn) mod X^delta
	tPoly = syn
	for t := 0; t < delta; t++ {
		if useAVX2 {
			gf256MulXorVec64AVX2(&omega, &tPoly, cPoly[t])
		} else {
			gf256MulXorVec64PCLMUL(&omega, &tPoly, cPoly[t])
		}
		for i := delta - 1; i > 0; i-- {
			tPoly[i] = tPoly[i-1]
		}
		tPoly[0] = 0
	}

	// Phase 4: Vectorized Chien search & Forney evaluation
	if useAVX2 {
		for i := 0; i <= delta; i++ {
			gf256MulXorVecAVX2(&evalC[0], &rsXInvPowVec[i][0], cPoly[i], nChunks32)
		}
		for j := 0; j < delta; j++ {
			gf256MulXorVecAVX2(&numV[0], &rsXInvPowVec[j][0], omega[j], nChunks32)
		}
		for i := 1; i <= delta; i += 2 {
			gf256MulXorVecAVX2(&denV[0], &rsXInvPowVec[i-1][0], cPoly[i], nChunks32)
		}
	} else {
		for i := 0; i <= delta; i++ {
			gf256MulXorVecPCLMUL(&evalC[0], &rsXInvPowVec[i][0], cPoly[i], nChunks16)
		}
		for j := 0; j < delta; j++ {
			gf256MulXorVecPCLMUL(&numV[0], &rsXInvPowVec[j][0], omega[j], nChunks16)
		}
		for i := 1; i <= delta; i += 2 {
			gf256MulXorVecPCLMUL(&denV[0], &rsXInvPowVec[i-1][0], cPoly[i], nChunks16)
		}
	}

	var rootsFound uint32
	var denZero uint32
	for u := 0; u < n1; u++ {
		ec := evalC[u]
		isRoot := uint32(1) ^ ((uint32(ec) | (0 - uint32(ec))) >> 31)
		rootsFound += isRoot

		dn := denV[u]
		denIsZero := uint32(1) ^ ((uint32(dn) | (0 - uint32(dn))) >> 31)
		denZero |= isRoot & denIsZero

		errMag := gf256MulCT(numV[u], gf256InvCT(dn))
		applyMask := -byte(isRoot & (1 ^ denIsZero))
		corr[u] = rx[u] ^ (errMag & applyMask)
	}

	// Phase 5: Vectorized re-syndrome verification
	if useAVX2 {
		for u := 0; u < n1; u++ {
			gf256MulXorVec64AVX2(&synReVec, &rsSynPowVec[u], corr[u])
		}
	} else {
		for u := 0; u < n1; u++ {
			gf256MulXorVec64PCLMUL(&synReVec, &rsSynPowVec[u], corr[u])
		}
	}

	var synRe byte
	for j := 0; j < twoD; j++ {
		synRe |= synReVec[j]
	}

	degOk := uint32(int32(int(lDeg)-1-delta)>>31) & 1
	cntDiff := rootsFound ^ lDeg
	cntOk := uint32(1) ^ ((cntDiff | (0 - uint32(cntDiff))) >> 31)
	denOk := uint32(1) ^ denZero
	synOk := uint32(1) ^ ((uint32(synRe) | (0 - uint32(synRe))) >> 31)

	copyBytesScalar(msgOut[:k], corr[n1-k:n1])

	clear(syn[:])
	clear(cPoly[:])
	clear(bPoly[:])
	clear(tPoly[:])
	clear(omega[:])
	clear(evalC[:])
	clear(numV[:])
	clear(denV[:])
	clear(corr[:])
	clear(synReVec[:])
	runtime.KeepAlive(&syn)
	runtime.KeepAlive(&cPoly)
	runtime.KeepAlive(&bPoly)
	runtime.KeepAlive(&tPoly)
	runtime.KeepAlive(&omega)
	runtime.KeepAlive(&evalC)
	runtime.KeepAlive(&numV)
	runtime.KeepAlive(&denV)
	runtime.KeepAlive(&corr)
	runtime.KeepAlive(&synReVec)

	return degOk & cntOk & denOk & synOk
}

func dispatchRSDecodeCT(msgOut, rx []byte, n1, k, delta int) uint32 {
	twoD := 2 * delta
	if k <= 0 || delta <= 0 || twoD > 58 || n1 > 90 || n1 <= k || len(msgOut) < k || len(rx) < n1 {
		res := rsDecodeCTPureGo(msgOut, rx, n1, k, delta)
		clobberScratchGPRs()
		return res
	}
	switch TierCode() {
	case TierAVX512:
		return rsDecodeCTGFNI(&msgOut[0], &rx[0], n1, k, delta)
	case TierAVX2:
		if hasGFNI {
			return rsDecodeCTGFNIAVX2(&msgOut[0], &rx[0], n1, k, delta)
		}
		return rsDecodeCTVectorBM(msgOut, rx, n1, k, delta, true)
	case TierPCLMUL:
		return rsDecodeCTVectorBM(msgOut, rx, n1, k, delta, false)
	default:
		res := rsDecodeCTPureGo(msgOut, rx, n1, k, delta)
		clobberScratchGPRs()
		return res
	}
}

func dispatchKeccakF1600(state *[25]uint64) {
	switch TierCode() {
	case TierAVX512:
		keccakF1600AVX512(state)
	case TierAVX2:
		if cpu.X86.HasBMI1 {
			keccakF1600AVX2(state)
		} else {
			keccakF1600PCLMUL(state)
		}
	case TierPCLMUL:
		keccakF1600PCLMUL(state)
	default:
		keccakF1600PureGo(state)
		clobberScratchGPRs()
	}
}

func dispatchKeccakF1600Raw(state *[25]uint64) {
	switch TierCode() {
	case TierAVX512:
		keccakF1600AVX512(state)
	case TierAVX2:
		if cpu.X86.HasBMI1 {
			keccakF1600AVX2(state)
		} else {
			keccakF1600PCLMUL(state)
		}
	case TierPCLMUL:
		keccakF1600PCLMUL(state)
	default:
		keccakF1600Body(state)
	}
}

func wipePureGoKernelStack() {
	if TierCode() == TierPureGo {
		wipeKernelStack()
		clobberScratchGPRs()
	}
}
