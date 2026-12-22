package hqc

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
)

// Errors returned by HQC key parsing, encapsulation, and decapsulation functions.
var (
	ErrInvalidParamSet   = errors.New("hqc: invalid parameter set")
	ErrInvalidPublicKey  = errors.New("hqc: invalid or non-canonical public key")
	ErrInvalidSeedLength = errors.New("hqc: invalid seed or coins length")
	ErrInvalidCiphertext = errors.New("hqc: invalid ciphertext length")
	ErrClosed            = errors.New("hqc: expanded secret key has been closed")
)

// ParamSet identifies an HQC security category parameter set.
type ParamSet uint8

const (
	HQC1 ParamSet = 1
	HQC3 ParamSet = 3
	HQC5 ParamSet = 5
)

type paramSpec struct {
	id         ParamSet
	name       string
	n          int
	w          int
	topBits    uint
	topMask    uint64
	uBytes     int
	unusedMask byte
	omega      int
	omegaR     int
	omegaE     int
	n1         int
	k          int
	delta      int
	mDup       int
	vWords     int
	vBytes     int
	pkBytes    int
	ctBytes    int
	coinsBytes int
	rsGen      []byte
}

var (
	specHQC1 = paramSpec{
		id:         HQC1,
		name:       "HQC-1",
		n:          17669,
		w:          277,
		topBits:    5,
		topMask:    0x1f,
		uBytes:     2209,
		unusedMask: 0xe0,
		omega:      67,
		omegaR:     76,
		omegaE:     76,
		n1:         46,
		k:          16,
		delta:      15,
		mDup:       3,
		vWords:     276,
		vBytes:     2208,
		pkBytes:    HQC1PublicKeySize,
		ctBytes:    HQC1CiphertextSize,
		coinsBytes: HQC1CoinsSize,
		rsGen:      rsGen15[:],
	}
	specHQC3 = paramSpec{
		id:         HQC3,
		name:       "HQC-3",
		n:          35851,
		w:          561,
		topBits:    11,
		topMask:    0x7ff,
		uBytes:     4482,
		unusedMask: 0xf8,
		omega:      101,
		omegaR:     114,
		omegaE:     114,
		n1:         56,
		k:          24,
		delta:      16,
		mDup:       5,
		vWords:     560,
		vBytes:     4480,
		pkBytes:    HQC3PublicKeySize,
		ctBytes:    HQC3CiphertextSize,
		coinsBytes: HQC3CoinsSize,
		rsGen:      rsGen16[:],
	}
	specHQC5 = paramSpec{
		id:         HQC5,
		name:       "HQC-5",
		n:          57637,
		w:          901,
		topBits:    37,
		topMask:    0x1fffffffff,
		uBytes:     7205,
		unusedMask: 0xe0,
		omega:      132,
		omegaR:     150,
		omegaE:     150,
		n1:         90,
		k:          32,
		delta:      29,
		mDup:       5,
		vWords:     900,
		vBytes:     7200,
		pkBytes:    HQC5PublicKeySize,
		ctBytes:    HQC5CiphertextSize,
		coinsBytes: HQC5CoinsSize,
		rsGen:      rsGen29[:],
	}
)

func getSpec(ps ParamSet) (*paramSpec, error) {
	switch ps {
	case HQC1:
		return &specHQC1, nil
	case HQC3:
		return &specHQC3, nil
	case HQC5:
		return &specHQC5, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Valid reports whether ps is a recognized HQC parameter set.
func (ps ParamSet) Valid() bool {
	_, err := getSpec(ps)
	return err == nil
}

// String returns the canonical ASCII parameter tag ("HQC-1", "HQC-3", or "HQC-5").
func (ps ParamSet) String() string {
	s, err := getSpec(ps)
	if err != nil {
		return fmt.Sprintf("ParamSet(%d)", uint8(ps))
	}
	return s.name
}

// PublicKeySize returns the encoded public key size in bytes for ps.
func (ps ParamSet) PublicKeySize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.pkBytes
}

// CiphertextSize returns the encoded ciphertext size in bytes for ps.
func (ps ParamSet) CiphertextSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.ctBytes
}

// CoinsSize returns the derandomized encapsulation coins length in bytes for ps.
func (ps ParamSet) CoinsSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.coinsBytes
}

// MessageSize returns the internal message size k in bytes for ps.
func (ps ParamSet) MessageSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.k
}

// SecretKeySeedSize returns the secret key seed size in bytes (32).
func (ps ParamSet) SecretKeySeedSize() int {
	if !ps.Valid() {
		return 0
	}
	return SecretKeySeedSize
}

// SharedSecretSize returns the shared secret size in bytes (32).
func (ps ParamSet) SharedSecretSize() int {
	if !ps.Valid() {
		return 0
	}
	return SharedSecretSize
}

// Test-only white-box hook verifying unconditional FO re-encryption in Decaps.
var (
	countReencrypts atomic.Bool
	reencryptCalls  atomic.Uint64
)

// Pooled scratch arenas (wiped before returning to sync.Pool).
type polyMulScratch struct {
	pa   [960]uint64
	pb   [960]uint64
	prod [1920]uint64
	ws   [5760]uint64
}

var polyMulPool = sync.Pool{
	New: func() any {
		return new(polyMulScratch)
	},
}

type kemScratch struct {
	p1     [901]uint64
	p2     [901]uint64
	p3     [901]uint64
	p4     [901]uint64
	p5     [901]uint64
	raw1   [7208]byte
	raw3   [7208]byte
	raw4   [7208]byte
	stream [3840]byte
	cw     [96]byte
	rx     [96]byte
	bfMask [1024]uint64
	bfTag  [1024]uint32
	bfDist [256]uint32
}

// Immutable precomputed GF(2^8) root-power and inverse-root-power tables for vectorized RS decode.
var (
	rsSynPowVec  [90][64]byte
	rsXInvPowVec [60][96]byte
)

func init() {
	for j := 0; j < 60; j++ {
		aj := rsAlphaPow[j+1]
		p := byte(1)
		for u := 0; u < 90; u++ {
			rsSynPowVec[u][j] = p
			p = gf256MulCT(p, aj)
		}
	}
	for u := 0; u < 90; u++ {
		idx := 0
		if u > 0 {
			idx = 255 - u
		}
		xInv := rsAlphaPow[idx]
		p := byte(1)
		for i := 0; i < 60; i++ {
			rsXInvPowVec[i][u] = p
			p = gf256MulCT(p, xInv)
		}
	}
}

func acquireKEMScratch() *kemScratch {
	return kemScratchPool.Get().(*kemScratch)
}

func releaseKEMScratch(sc *kemScratch, spec *paramSpec) {
	if spec != nil {
		clear(sc.p1[:spec.w])
		clear(sc.p2[:spec.w])
		clear(sc.p3[:spec.w])
		clear(sc.p4[:spec.w])
		clear(sc.p5[:spec.w])
		clear(sc.raw1[:spec.uBytes])
		clear(sc.raw3[:spec.uBytes])
		clear(sc.raw4[:spec.vBytes])
		clear(sc.stream[:24*spec.omegaR])
		clear(sc.cw[:spec.n1])
		clear(sc.rx[:spec.n1])
		netN := 1024
		if spec.w <= 512 {
			netN = 512
		}
		clear(sc.bfMask[:netN])
		clear(sc.bfTag[:netN])
		clear(sc.bfDist[:])
	} else {
		clear(sc.bfMask[:])
		clear(sc.bfTag[:])
		clear(sc.bfDist[:])
	}
	runtime.KeepAlive(sc)
	kemScratchPool.Put(sc)
}

var kemScratchPool = sync.Pool{
	New: func() any {
		return new(kemScratch)
	},
}

type seedKeyScratch struct {
	pkRaw [HQC5PublicKeySize]byte
	h     [901]uint64
	s     [901]uint64
	x     [901]uint64
	y     [901]uint64
	hEK   [32]byte
	sigma [HQC5MessageSize]byte
}

var seedKeyPool = sync.Pool{
	New: func() any {
		return new(seedKeyScratch)
	},
}

func keccakAbsorbBlockRate(st *[25]uint64, block []byte, rateWords int) {
	for i := 0; i < rateWords; i++ {
		st[i] ^= binary.LittleEndian.Uint64(block[i*8 : i*8+8])
	}
	dispatchKeccakF1600Raw(st)
}

func keccakExtractBlockRate(dst []byte, st *[25]uint64, rateWords int) {
	for i := 0; i < rateWords; i++ {
		binary.LittleEndian.PutUint64(dst[i*8:i*8+8], st[i])
	}
}

// Internal zero-allocation stateful SHAKE256 XOF sponge (FIPS 202, rate = 136).
type shake256State struct {
	st        [25]uint64
	buf       [shake256Rate]byte
	pos       int
	squeezing bool
}

func (s *shake256State) write(p []byte) {
	if s.squeezing {
		panic("hqc: write after squeeze on shake256State")
	}
	if s.pos > 0 {
		k := copyBytesScalar(s.buf[s.pos:], p)
		s.pos += k
		p = p[k:]
		if s.pos == shake256Rate {
			keccakAbsorbBlockRate(&s.st, s.buf[:], shake256Rate/8)
			clear(s.buf[:])
			s.pos = 0
		}
	}
	for len(p) >= shake256Rate {
		keccakAbsorbBlockRate(&s.st, p[:shake256Rate], shake256Rate/8)
		p = p[shake256Rate:]
	}
	if len(p) > 0 {
		s.pos += copyBytesScalar(s.buf[s.pos:], p)
	}
}

func (s *shake256State) writeByte(b byte) {
	var one [1]byte
	one[0] = b
	s.write(one[:])
	one[0] = 0
	runtime.KeepAlive(&one)
}

func (s *shake256State) finalize() {
	clear(s.buf[s.pos:])
	s.buf[s.pos] = 0x1f
	s.buf[shake256Rate-1] |= 0x80
	keccakAbsorbBlockRate(&s.st, s.buf[:], shake256Rate/8)
	keccakExtractBlockRate(s.buf[:], &s.st, shake256Rate/8)
	s.pos = 0
	s.squeezing = true
}

func (s *shake256State) squeeze(dst []byte) {
	if !s.squeezing {
		s.finalize()
	}
	for len(dst) > 0 {
		if s.pos == shake256Rate {
			dispatchKeccakF1600Raw(&s.st)
			keccakExtractBlockRate(s.buf[:], &s.st, shake256Rate/8)
			s.pos = 0
		}
		avail := shake256Rate - s.pos
		if avail >= len(dst) {
			n := copyBytesScalar(dst, s.buf[s.pos:s.pos+len(dst)])
			clear(s.buf[s.pos : s.pos+n])
			s.pos += n
			return
		}
		if avail > 0 {
			copyBytesScalar(dst[:avail], s.buf[s.pos:shake256Rate])
			clear(s.buf[s.pos:shake256Rate])
			dst = dst[avail:]
			s.pos = shake256Rate
		}
		for len(dst) >= shake256Rate {
			dispatchKeccakF1600Raw(&s.st)
			keccakExtractBlockRate(dst[:shake256Rate], &s.st, shake256Rate/8)
			dst = dst[shake256Rate:]
			s.pos = shake256Rate
		}
	}
}

func (s *shake256State) wipe() {
	clear(s.st[:])
	clear(s.buf[:])
	s.pos = 0
	s.squeezing = false
	runtime.KeepAlive(s)
	wipePureGoKernelStack()
}

func shake256Into(dst []byte, parts ...[]byte) {
	var st shake256State
	for _, p := range parts {
		st.write(p)
	}
	st.squeeze(dst)
	st.wipe()
}

// Internal zero-allocation SHA-3 sponge (FIPS 202, pad 0x06) for SHA3-256 and SHA3-512.
type sha3Sponge struct {
	st   [25]uint64
	buf  [sha3_256Rate]byte
	pos  int
	rate int
}

func (s *sha3Sponge) init(rate int) {
	s.rate = rate
	s.pos = 0
}

func (s *sha3Sponge) write(p []byte) {
	rate := s.rate
	rateWords := rate / 8
	if s.pos > 0 {
		k := copyBytesScalar(s.buf[s.pos:rate], p)
		s.pos += k
		p = p[k:]
		if s.pos == rate {
			keccakAbsorbBlockRate(&s.st, s.buf[:rate], rateWords)
			clear(s.buf[:rate])
			s.pos = 0
		}
	}
	for len(p) >= rate {
		keccakAbsorbBlockRate(&s.st, p[:rate], rateWords)
		p = p[rate:]
	}
	if len(p) > 0 {
		s.pos += copyBytesScalar(s.buf[s.pos:rate], p)
	}
}

func (s *sha3Sponge) writeByte(b byte) {
	var one [1]byte
	one[0] = b
	s.write(one[:])
	one[0] = 0
	runtime.KeepAlive(&one)
}

func (s *sha3Sponge) sumAndWipe(dst []byte) {
	rate := s.rate
	clear(s.buf[s.pos:rate])
	s.buf[s.pos] = 0x06
	s.buf[rate-1] |= 0x80
	keccakAbsorbBlockRate(&s.st, s.buf[:rate], rate/8)

	outWords := len(dst) / 8
	for i := 0; i < outWords; i++ {
		binary.LittleEndian.PutUint64(dst[i*8:i*8+8], s.st[i])
	}

	clear(s.st[:])
	clear(s.buf[:])
	s.pos = 0
	s.rate = 0
	runtime.KeepAlive(s)
	wipePureGoKernelStack()
}

func sha3_256Into(out *[32]byte, parts ...[]byte) {
	var sp sha3Sponge
	sp.init(sha3_256Rate)
	for _, p := range parts {
		sp.write(p)
	}
	sp.sumAndWipe(out[:])
}

func sha3_512Into(out *[64]byte, parts ...[]byte) {
	var sp sha3Sponge
	sp.init(sha3_512Rate)
	for _, p := range parts {
		sp.write(p)
	}
	sp.sumAndWipe(out[:])
}

// HQC v5.1 Section 3.1 / Table 2 domain-separated FIPS 202 hash functions:
//   G(x) = SHA3-512(x || 0x00)
//   H(x) = SHA3-256(x || 0x01)
//   I(x) = SHA3-512(x || 0x02)
//   J(x) = SHA3-256(x || 0x03)

func hashG(kOut, thetaOut *[32]byte, hEK *[32]byte, m, salt []byte) {
	var sp sha3Sponge
	var dig [64]byte
	sp.init(sha3_512Rate)
	sp.write(hEK[:])
	sp.write(m)
	sp.write(salt)
	sp.writeByte(0x00)
	sp.sumAndWipe(dig[:])
	copyBytesScalar(kOut[:], dig[:32])
	copyBytesScalar(thetaOut[:], dig[32:64])
	clear(dig[:])
	runtime.KeepAlive(&dig)
}

func hashH(hEKOut *[32]byte, ekKEM []byte) {
	var sp sha3Sponge
	sp.init(sha3_256Rate)
	sp.write(ekKEM)
	sp.writeByte(0x01)
	sp.sumAndWipe(hEKOut[:])
}

func hashI(seedDKOut, seedEKOut *[32]byte, seedPKE *[32]byte) {
	var sp sha3Sponge
	var dig [64]byte
	sp.init(sha3_512Rate)
	sp.write(seedPKE[:])
	sp.writeByte(0x02)
	sp.sumAndWipe(dig[:])
	copyBytesScalar(seedDKOut[:], dig[:32])
	copyBytesScalar(seedEKOut[:], dig[32:64])
	clear(dig[:])
	runtime.KeepAlive(&dig)
}

func hashJ(kBarOut *[32]byte, hEK *[32]byte, sigma, cKEM []byte) {
	var sp sha3Sponge
	sp.init(sha3_256Rate)
	sp.write(hEK[:])
	sp.write(sigma)
	sp.write(cKEM)
	sp.writeByte(0x03)
	sp.sumAndWipe(kBarOut[:])
}

// GF256Mul returns the constant-time product a * b in GF(2)[z]/(z^8 + z^4 + z^3 + z + 1) (0x11B).
func GF256Mul(a, b byte) byte {
	return gf256MulCT(a, b)
}

// GF256Inv returns the constant-time multiplicative inverse a^254 in GF(2^8) modulo 0x11B (with 0 -> 0).
func GF256Inv(a byte) byte {
	return gf256InvCT(a)
}

func packPolyNInto(dst []byte, words []uint64, uBytes int) {
	full := uBytes / 8
	for i := 0; i < full; i++ {
		binary.LittleEndian.PutUint64(dst[i*8:i*8+8], words[i])
	}
	rem := uBytes - full*8
	if rem > 0 {
		w := words[full]
		base := full * 8
		for b := 0; b < rem; b++ {
			dst[base+b] = byte(w >> (8 * b))
		}
	}
}

func unpackPolyNInto(words []uint64, buf []byte, wCount int, topMask uint64) {
	full := len(buf) / 8
	for i := 0; i < full; i++ {
		words[i] = binary.LittleEndian.Uint64(buf[i*8 : i*8+8])
	}
	for i := full; i < wCount; i++ {
		words[i] = 0
	}
	rem := len(buf) - full*8
	if rem > 0 {
		var w uint64
		base := full * 8
		for b := 0; b < rem; b++ {
			w |= uint64(buf[base+b]) << (8 * b)
		}
		words[full] = w
	}
	words[wCount-1] &= topMask
}

func packWordsExactInto(dst []byte, words []uint64) {
	for i, w := range words {
		binary.LittleEndian.PutUint64(dst[i*8:i*8+8], w)
	}
}

func unpackWordsExactInto(words []uint64, buf []byte, vWords int) {
	for i := 0; i < vWords; i++ {
		words[i] = binary.LittleEndian.Uint64(buf[i*8 : i*8+8])
	}
}

func expandHInto(hWords []uint64, seedEK []byte, spec *paramSpec, sc *kemScratch) {
	var ctxEK shake256State
	ctxEK.write(seedEK[:32])
	ctxEK.squeeze(sc.raw1[:spec.uBytes])
	ctxEK.wipe()
	unpackPolyNInto(hWords[:spec.w], sc.raw1[:spec.uBytes], spec.w, spec.topMask)
}

func sampleFixedWeightFromXOF(words []uint64, xof *shake256State, n, omega, wCount int, sc *kemScratch) {
	need := 24 * omega
	var stream []byte
	var posBuf [160]uint32
	var wIdxBuf [160]uint32
	var bitMaskBuf [160]uint64
	var pos, wIdx []uint32
	var bitMask []uint64
	if omega <= len(posBuf) {
		stream = sc.stream[:need]
		pos = posBuf[:omega]
		wIdx = wIdxBuf[:omega]
		bitMask = bitMaskBuf[:omega]
	} else {
		stream = make([]byte, need)
		pos = make([]uint32, omega)
		wIdx = make([]uint32, omega)
		bitMask = make([]uint64, omega)
		defer func() {
			clear(stream)
			clear(pos)
			clear(wIdx)
			clear(bitMask)
			runtime.KeepAlive(stream)
			runtime.KeepAlive(pos)
			runtime.KeepAlive(wIdx)
			runtime.KeepAlive(bitMask)
		}()
	}
	xof.squeeze(stream)

	for k := 0; k < omega; k++ {
		m := uint64(n - omega + k)
		r := uint32(multiplyHigh192(stream[k*24:k*24+24], m+1))
		var found uint32
		for j := 0; j < k; j++ {
			diff := pos[j] ^ r
			eq := uint32((uint64(diff) - 1) >> 63)
			found |= eq
		}
		mask := -found
		pos[k] = (r &^ mask) | (uint32(m) & mask)
	}

	batcherSortU32CT(pos)

	for k := 0; k < omega; k++ {
		pk := pos[k]
		wIdx[k] = pk >> 6
		bitMask[k] = ctSingleBit64(pk & 63)
	}

	dispatchScatterSupportCT(words[:wCount], wIdx, bitMask, sc)

	clear(stream)
	if omega <= len(posBuf) {
		clear(posBuf[:omega])
		clear(wIdxBuf[:omega])
		clear(bitMaskBuf[:omega])
		runtime.KeepAlive(&posBuf)
		runtime.KeepAlive(&wIdxBuf)
		runtime.KeepAlive(&bitMaskBuf)
	}
}

func encodeRSRMIntoWords(vWords []uint64, m []byte, spec *paramSpec, cwBuf []byte) {
	cw := cwBuf[:spec.n1]
	dispatchRSEncode(cw, m[:spec.k], spec.n1, spec.k, spec.delta, spec.rsGen)
	off := 0
	for sym := 0; sym < spec.n1; sym++ {
		w0, w1 := rm17EncodeByteCT(cw[sym])
		for rep := 0; rep < spec.mDup; rep++ {
			vWords[off] = w0
			vWords[off+1] = w1
			off += 2
		}
	}
}

func pkeEncryptCore(uRawOut, vRawOut []byte, hWords, sWords []uint64, m []byte, theta *[32]byte, spec *paramSpec, sc *kemScratch) {
	if countReencrypts.Load() {
		reencryptCalls.Add(1)
	}

	var ctxTheta shake256State
	ctxTheta.write(theta[:])
	r2 := sc.p2[:spec.w]
	e := sc.p3[:spec.w]
	r1 := sc.p1[:spec.w]
	sampleFixedWeightFromXOF(r2, &ctxTheta, spec.n, spec.omegaR, spec.w, sc)
	sampleFixedWeightFromXOF(e, &ctxTheta, spec.n, spec.omegaE, spec.w, sc)
	sampleFixedWeightFromXOF(r1, &ctxTheta, spec.n, spec.omegaR, spec.w, sc)
	ctxTheta.wipe()

	// u = (r1 ^ (h * r2 mod (X^n - 1))) & topMask
	hr2 := sc.p4[:spec.w]
	dispatchPolyMulMod(hr2, hWords[:spec.w], r2, spec.w, spec.n)
	for i := 0; i < spec.w; i++ {
		hr2[i] ^= r1[i]
	}
	hr2[spec.w-1] &= spec.topMask
	packPolyNInto(uRawOut[:spec.uBytes], hr2, spec.uBytes)

	// v = C.Encode(m) ^ Truncate((s * r2 mod (X^n - 1)) ^ e, vBytes)
	mEnc := sc.p1[:spec.vWords]
	encodeRSRMIntoWords(mEnc, m[:spec.k], spec, sc.cw[:])

	sr2 := sc.p4[:spec.w]
	dispatchPolyMulMod(sr2, sWords[:spec.w], r2, spec.w, spec.n)
	for i := 0; i < spec.vWords; i++ {
		mEnc[i] ^= sr2[i] ^ e[i]
	}
	packWordsExactInto(vRawOut[:spec.vBytes], mEnc)
}

func keygenCore(pkOut []byte, hOut, sOut, xOut, yOut []uint64, hEKOut *[32]byte, sigmaOut []byte, dkSeed *[32]byte, spec *paramSpec) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenBody(pkOut, hOut, sOut, xOut, yOut, hEKOut, sigmaOut, dkSeed, spec)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func keygenBody(pkOut []byte, hOut, sOut, xOut, yOut []uint64, hEKOut *[32]byte, sigmaOut []byte, dkSeed *[32]byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	var ctxKEM shake256State
	ctxKEM.write(dkSeed[:])
	ctxKEM.writeByte(byte(spec.k))
	var seedPKE [32]byte
	ctxKEM.squeeze(seedPKE[:])
	ctxKEM.squeeze(sigmaOut[:spec.k])
	ctxKEM.wipe()

	var seedDK, seedEK [32]byte
	hashI(&seedDK, &seedEK, &seedPKE)

	var ctxDK shake256State
	ctxDK.write(seedDK[:])
	sampleFixedWeightFromXOF(yOut[:spec.w], &ctxDK, spec.n, spec.omega, spec.w, sc)
	sampleFixedWeightFromXOF(xOut[:spec.w], &ctxDK, spec.n, spec.omega, spec.w, sc)
	ctxDK.wipe()

	expandHInto(hOut[:spec.w], seedEK[:], spec, sc)

	hy := sc.p1[:spec.w]
	dispatchPolyMulMod(hy, hOut[:spec.w], yOut[:spec.w], spec.w, spec.n)
	for i := 0; i < spec.w; i++ {
		sOut[i] = xOut[i] ^ hy[i]
	}
	sOut[spec.w-1] &= spec.topMask

	copyBytesScalar(pkOut[:32], seedEK[:])
	packPolyNInto(pkOut[32:spec.pkBytes], sOut[:spec.w], spec.uBytes)
	hashH(hEKOut, pkOut[:spec.pkBytes])

	clear(seedPKE[:])
	clear(seedDK[:])
	clear(seedEK[:])
	runtime.KeepAlive(&seedPKE)
	runtime.KeepAlive(&seedDK)
	runtime.KeepAlive(&seedEK)
}

func keygenPublicOnlyCore(pkOut []byte, dkSeed *[32]byte, spec *paramSpec) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenPublicOnlyBody(pkOut, dkSeed, spec)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func keygenPublicOnlyBody(pkOut []byte, dkSeed *[32]byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	var ctxKEM shake256State
	ctxKEM.write(dkSeed[:])
	ctxKEM.writeByte(byte(spec.k))
	var seedPKE [32]byte
	ctxKEM.squeeze(seedPKE[:])
	ctxKEM.wipe()

	var seedDK, seedEK [32]byte
	hashI(&seedDK, &seedEK, &seedPKE)

	h := sc.p2[:spec.w]
	x := sc.p3[:spec.w]
	y := sc.p4[:spec.w]

	var ctxDK shake256State
	ctxDK.write(seedDK[:])
	sampleFixedWeightFromXOF(y, &ctxDK, spec.n, spec.omega, spec.w, sc)
	sampleFixedWeightFromXOF(x, &ctxDK, spec.n, spec.omega, spec.w, sc)
	ctxDK.wipe()

	expandHInto(h, seedEK[:], spec, sc)

	hy := sc.p1[:spec.w]
	dispatchPolyMulMod(hy, h, y, spec.w, spec.n)
	for i := 0; i < spec.w; i++ {
		hy[i] ^= x[i]
	}
	hy[spec.w-1] &= spec.topMask

	copyBytesScalar(pkOut[:32], seedEK[:])
	packPolyNInto(pkOut[32:spec.pkBytes], hy, spec.uBytes)

	clear(seedPKE[:])
	clear(seedDK[:])
	clear(seedEK[:])
	runtime.KeepAlive(&seedPKE)
	runtime.KeepAlive(&seedDK)
	runtime.KeepAlive(&seedEK)
}

func decapsFromSeedCore(ssOut *[32]byte, dkSeed *[32]byte, ctBytes []byte, spec *paramSpec) error {
	if len(ctBytes) != spec.ctBytes {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	decapsFromSeedBody(ssOut, dkSeed, ctBytes, spec)
	wipeSoftwareStack([9][8]uint64{})
	return nil
}

//go:noinline
func decapsFromSeedBody(ssOut *[32]byte, dkSeed *[32]byte, ctBytes []byte, spec *paramSpec) {
	ks := seedKeyPool.Get().(*seedKeyScratch)
	defer func() {
		clear(ks.pkRaw[:spec.pkBytes])
		clear(ks.h[:spec.w])
		clear(ks.s[:spec.w])
		clear(ks.x[:spec.w])
		clear(ks.y[:spec.w])
		clear(ks.hEK[:])
		clear(ks.sigma[:spec.k])
		runtime.KeepAlive(ks)
		seedKeyPool.Put(ks)
	}()
	keygenBody(ks.pkRaw[:spec.pkBytes], ks.h[:spec.w], ks.s[:spec.w], ks.x[:spec.w], ks.y[:spec.w], &ks.hEK, ks.sigma[:spec.k], dkSeed, spec)
	decapsExpandedBody(ssOut, ks.h[:spec.w], ks.s[:spec.w], ks.y[:spec.w], &ks.hEK, ks.sigma[:spec.k], ctBytes, spec)
}

func parsePKCore(pkOut []byte, hEKOut *[32]byte, hOut, sOut []uint64, pkBytes []byte, spec *paramSpec) error {
	if len(pkBytes) != spec.pkBytes {
		return ErrInvalidPublicKey
	}
	if (pkBytes[spec.pkBytes-1] & spec.unusedMask) != 0 {
		return ErrInvalidPublicKey
	}
	sc := acquireKEMScratch()
	defer func() {
		clear(sc.raw1[:spec.uBytes])
		runtime.KeepAlive(sc)
		kemScratchPool.Put(sc)
	}()

	copy(pkOut[:spec.pkBytes], pkBytes)
	expandHInto(hOut[:spec.w], pkBytes[:32], spec, sc)
	unpackPolyNInto(sOut[:spec.w], pkBytes[32:spec.pkBytes], spec.w, spec.topMask)
	hashH(hEKOut, pkBytes[:spec.pkBytes])
	return nil
}

func encapsParsedCore(ctOut []byte, ssOut *[32]byte, hWords, sWords []uint64, hEK *[32]byte, coins []byte, spec *paramSpec) {
	preGrowSoftwareStack([9][8]uint64{})
	encapsParsedBody(ctOut, ssOut, hWords, sWords, hEK, coins, spec)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func encapsParsedBody(ctOut []byte, ssOut *[32]byte, hWords, sWords []uint64, hEK *[32]byte, coins []byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	m := coins[:spec.k]
	salt := coins[spec.k : spec.k+SaltSize]

	var theta [32]byte
	hashG(ssOut, &theta, hEK, m, salt)

	uRaw := ctOut[:spec.uBytes]
	vRaw := ctOut[spec.uBytes : spec.uBytes+spec.vBytes]
	pkeEncryptCore(uRaw, vRaw, hWords, sWords, m, &theta, spec, sc)
	copyBytesScalar(ctOut[spec.uBytes+spec.vBytes:spec.ctBytes], salt)

	clear(theta[:])
	runtime.KeepAlive(&theta)
}

func decapsExpandedCore(ssOut *[32]byte, hWords, sWords, yWords []uint64, hEK *[32]byte, sigma, ctBytes []byte, spec *paramSpec) error {
	if len(ctBytes) != spec.ctBytes {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	decapsExpandedBody(ssOut, hWords, sWords, yWords, hEK, sigma, ctBytes, spec)
	wipeSoftwareStack([9][8]uint64{})
	return nil
}

//go:noinline
func decapsExpandedBody(ssOut *[32]byte, hWords, sWords, yWords []uint64, hEK *[32]byte, sigma, ctBytes []byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	uRaw := ctBytes[:spec.uBytes]
	vRaw := ctBytes[spec.uBytes : spec.uBytes+spec.vBytes]
	salt := ctBytes[spec.uBytes+spec.vBytes : spec.ctBytes]

	nonCanon := uint32(uRaw[spec.uBytes-1] & spec.unusedMask)
	canonOk := uint32(1) ^ ((nonCanon | (0 - nonCanon)) >> 31)

	uWords := sc.p5[:spec.w]
	unpackPolyNInto(uWords, uRaw, spec.w, spec.topMask)

	// yu = u * y mod (X^n - 1); w = v ^ Truncate(yu, vBytes)
	yuWords := sc.p4[:spec.w]
	dispatchPolyMulMod(yuWords, yWords[:spec.w], uWords, spec.w, spec.n)

	wWords := sc.p5[:spec.vWords]
	unpackWordsExactInto(wWords, vRaw, spec.vWords)
	for i := 0; i < spec.vWords; i++ {
		wWords[i] ^= yuWords[i]
	}

	rx := sc.rx[:spec.n1]
	dispatchFHT128Decode(rx, wWords, spec.n1, spec.mDup)

	var mPrime [32]byte
	rsOk := dispatchRSDecodeCT(mPrime[:spec.k], rx, spec.n1, spec.k, spec.delta)

	var kCand, thetaPrime [32]byte
	hashG(&kCand, &thetaPrime, hEK, mPrime[:spec.k], salt)

	// Unconditional FO re-encryption
	uP := sc.raw3[:spec.uBytes]
	vP := sc.raw4[:spec.vBytes]
	pkeEncryptCore(uP, vP, hWords, sWords, mPrime[:spec.k], &thetaPrime, spec, sc)

	var kBar [32]byte
	hashJ(&kBar, hEK, sigma[:spec.k], ctBytes)

	uEq := uint32(subtle.ConstantTimeCompare(uRaw, uP))
	vEq := uint32(subtle.ConstantTimeCompare(vRaw, vP))
	valid := uEq & vEq & canonOk & rsOk

	selMask := -byte(valid)
	for i := 0; i < SharedSecretSize; i++ {
		ssOut[i] = (kBar[i] &^ selMask) | (kCand[i] & selMask)
	}

	clear(mPrime[:])
	clear(kCand[:])
	clear(thetaPrime[:])
	clear(kBar[:])
	runtime.KeepAlive(&mPrime)
	runtime.KeepAlive(&kCand)
	runtime.KeepAlive(&thetaPrime)
	runtime.KeepAlive(&kBar)
}

// ============================================================================
// Strongly-Typed HQC-1 Key Types & Functions
// ============================================================================

// PublicKey1 holds a parsed, canonicality-verified HQC-1 public key with
// pre-expanded public polynomial h and cached H(ek_KEM) digest for repeated
// low-latency encapsulations.
type PublicKey1 struct {
	raw [HQC1PublicKeySize]byte
	hEK [32]byte
	h   [277]uint64
	s   [277]uint64
}

// Bytes returns a copy of the serialized 2,241-byte HQC-1 public key.
func (pk *PublicKey1) Bytes() []byte {
	out := make([]byte, HQC1PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey1) EncapsDerandInto(ctOut *[HQC1CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[HQC1CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.h[:], pk.s[:], &pk.hEK, coins[:], &specHQC1)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey1) EncapsDerand(coins *[HQC1CoinsSize]byte) (ct [HQC1CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps generates fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey1) Encaps() (ct [HQC1CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [HQC1CoinsSize]byte
	if _, err = rand.Read(coins[:]); err != nil {
		Zeroize(coins[:])
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	Zeroize(coins[:])
	return ct, ss, nil
}

// ParsePublicKey1 parses and strictly validates a 2,241-byte HQC-1 public key,
// rejecting non-canonical high bits in the final polynomial byte.
func ParsePublicKey1(pkBytes []byte) (*PublicKey1, error) {
	pk := new(PublicKey1)
	if err := parsePKCore(pk.raw[:], &pk.hEK, pk.h[:], pk.s[:], pkBytes, &specHQC1); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey1 holds an expanded HQC-1 secret key in memory for fast,
// goroutine-safe repeated decapsulations. Call Close when finished.
type ExpandedSecretKey1 struct {
	mu     sync.RWMutex
	closed bool
	pub    PublicKey1
	x      [277]uint64
	y      [277]uint64
	sigma  [HQC1MessageSize]byte
}

// PublicKey returns a copy of the associated HQC-1 public key.
func (sk *ExpandedSecretKey1) PublicKey() *PublicKey1 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 2,241-byte HQC-1 public key.
func (sk *ExpandedSecretKey1) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, HQC1PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates an HQC-1 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey1) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.h[:], sk.pub.s[:], sk.y[:], &sk.pub.hEK, sk.sigma[:], ct, &specHQC1)
}

// Decaps decapsulates an HQC-1 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey1) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey1) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	clear(sk.x[:])
	clear(sk.y[:])
	clear(sk.sigma[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey1 expands a 32-byte HQC-1 secret key seed into an ExpandedSecretKey1.
func ExpandSecretKey1(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey1 {
	sk := new(ExpandedSecretKey1)
	keygenCore(sk.pub.raw[:], sk.pub.h[:], sk.pub.s[:], sk.x[:], sk.y[:], &sk.pub.hEK, sk.sigma[:], dkSeed, &specHQC1)
	return sk
}

// KeyGenDerand1 deterministically generates an HQC-1 keypair from a 32-byte seed.
func KeyGenDerand1(seed *[SecretKeySeedSize]byte) (pk [HQC1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeed[:], seed[:])
	keygenPublicOnlyCore(pk[:], &dkSeed, &specHQC1)
	return pk, dkSeed
}

// KeyGen1 generates a fresh HQC-1 keypair using crypto/rand.
func KeyGen1() (pk [HQC1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], &dkSeed, &specHQC1)
	return pk, dkSeed, nil
}

// DecapsFromSeed1 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed1(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specHQC1)
	return ss, err
}

// ============================================================================
// Strongly-Typed HQC-3 Key Types & Functions
// ============================================================================

// PublicKey3 holds a parsed, canonicality-verified HQC-3 public key.
type PublicKey3 struct {
	raw [HQC3PublicKeySize]byte
	hEK [32]byte
	h   [561]uint64
	s   [561]uint64
}

// Bytes returns a copy of the serialized 4,514-byte HQC-3 public key.
func (pk *PublicKey3) Bytes() []byte {
	out := make([]byte, HQC3PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey3) EncapsDerandInto(ctOut *[HQC3CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[HQC3CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.h[:], pk.s[:], &pk.hEK, coins[:], &specHQC3)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey3) EncapsDerand(coins *[HQC3CoinsSize]byte) (ct [HQC3CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps generates fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey3) Encaps() (ct [HQC3CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [HQC3CoinsSize]byte
	if _, err = rand.Read(coins[:]); err != nil {
		Zeroize(coins[:])
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	Zeroize(coins[:])
	return ct, ss, nil
}

// ParsePublicKey3 parses and strictly validates a 4,514-byte HQC-3 public key.
func ParsePublicKey3(pkBytes []byte) (*PublicKey3, error) {
	pk := new(PublicKey3)
	if err := parsePKCore(pk.raw[:], &pk.hEK, pk.h[:], pk.s[:], pkBytes, &specHQC3); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey3 holds an expanded HQC-3 secret key in memory. Call Close when finished.
type ExpandedSecretKey3 struct {
	mu     sync.RWMutex
	closed bool
	pub    PublicKey3
	x      [561]uint64
	y      [561]uint64
	sigma  [HQC3MessageSize]byte
}

// PublicKey returns a copy of the associated HQC-3 public key.
func (sk *ExpandedSecretKey3) PublicKey() *PublicKey3 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 4,514-byte HQC-3 public key.
func (sk *ExpandedSecretKey3) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, HQC3PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates an HQC-3 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey3) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.h[:], sk.pub.s[:], sk.y[:], &sk.pub.hEK, sk.sigma[:], ct, &specHQC3)
}

// Decaps decapsulates an HQC-3 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey3) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey3) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	clear(sk.x[:])
	clear(sk.y[:])
	clear(sk.sigma[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey3 expands a 32-byte HQC-3 secret key seed into an ExpandedSecretKey3.
func ExpandSecretKey3(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey3 {
	sk := new(ExpandedSecretKey3)
	keygenCore(sk.pub.raw[:], sk.pub.h[:], sk.pub.s[:], sk.x[:], sk.y[:], &sk.pub.hEK, sk.sigma[:], dkSeed, &specHQC3)
	return sk
}

// KeyGenDerand3 deterministically generates an HQC-3 keypair from a 32-byte seed.
func KeyGenDerand3(seed *[SecretKeySeedSize]byte) (pk [HQC3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeed[:], seed[:])
	keygenPublicOnlyCore(pk[:], &dkSeed, &specHQC3)
	return pk, dkSeed
}

// KeyGen3 generates a fresh HQC-3 keypair using crypto/rand.
func KeyGen3() (pk [HQC3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], &dkSeed, &specHQC3)
	return pk, dkSeed, nil
}

// DecapsFromSeed3 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed3(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specHQC3)
	return ss, err
}

// ============================================================================
// Strongly-Typed HQC-5 Key Types & Functions
// ============================================================================

// PublicKey5 holds a parsed, canonicality-verified HQC-5 public key.
type PublicKey5 struct {
	raw [HQC5PublicKeySize]byte
	hEK [32]byte
	h   [901]uint64
	s   [901]uint64
}

// Bytes returns a copy of the serialized 7,237-byte HQC-5 public key.
func (pk *PublicKey5) Bytes() []byte {
	out := make([]byte, HQC5PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey5) EncapsDerandInto(ctOut *[HQC5CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[HQC5CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.h[:], pk.s[:], &pk.hEK, coins[:], &specHQC5)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey5) EncapsDerand(coins *[HQC5CoinsSize]byte) (ct [HQC5CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps generates fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey5) Encaps() (ct [HQC5CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [HQC5CoinsSize]byte
	if _, err = rand.Read(coins[:]); err != nil {
		Zeroize(coins[:])
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	Zeroize(coins[:])
	return ct, ss, nil
}

// ParsePublicKey5 parses and strictly validates a 7,237-byte HQC-5 public key.
func ParsePublicKey5(pkBytes []byte) (*PublicKey5, error) {
	pk := new(PublicKey5)
	if err := parsePKCore(pk.raw[:], &pk.hEK, pk.h[:], pk.s[:], pkBytes, &specHQC5); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey5 holds an expanded HQC-5 secret key in memory. Call Close when finished.
type ExpandedSecretKey5 struct {
	mu     sync.RWMutex
	closed bool
	pub    PublicKey5
	x      [901]uint64
	y      [901]uint64
	sigma  [HQC5MessageSize]byte
}

// PublicKey returns a copy of the associated HQC-5 public key.
func (sk *ExpandedSecretKey5) PublicKey() *PublicKey5 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 7,237-byte HQC-5 public key.
func (sk *ExpandedSecretKey5) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, HQC5PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates an HQC-5 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey5) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.h[:], sk.pub.s[:], sk.y[:], &sk.pub.hEK, sk.sigma[:], ct, &specHQC5)
}

// Decaps decapsulates an HQC-5 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey5) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey5) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	clear(sk.x[:])
	clear(sk.y[:])
	clear(sk.sigma[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey5 expands a 32-byte HQC-5 secret key seed into an ExpandedSecretKey5.
func ExpandSecretKey5(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey5 {
	sk := new(ExpandedSecretKey5)
	keygenCore(sk.pub.raw[:], sk.pub.h[:], sk.pub.s[:], sk.x[:], sk.y[:], &sk.pub.hEK, sk.sigma[:], dkSeed, &specHQC5)
	return sk
}

// KeyGenDerand5 deterministically generates an HQC-5 keypair from a 32-byte seed.
func KeyGenDerand5(seed *[SecretKeySeedSize]byte) (pk [HQC5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeed[:], seed[:])
	keygenPublicOnlyCore(pk[:], &dkSeed, &specHQC5)
	return pk, dkSeed
}

// KeyGen5 generates a fresh HQC-5 keypair using crypto/rand.
func KeyGen5() (pk [HQC5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], &dkSeed, &specHQC5)
	return pk, dkSeed, nil
}

// DecapsFromSeed5 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed5(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specHQC5)
	return ss, err
}

// ============================================================================
// Polymorphic ParamSet API
// ============================================================================

// PublicKey wraps a parsed HQC-1, HQC-3, or HQC-5 public key.
type PublicKey struct {
	ps  ParamSet
	pk1 *PublicKey1
	pk3 *PublicKey3
	pk5 *PublicKey5
}

// ParamSet returns the parameter set of pk.
func (pk *PublicKey) ParamSet() ParamSet { return pk.ps }

// Bytes returns a copy of the serialized public key bytes.
func (pk *PublicKey) Bytes() []byte {
	switch pk.ps {
	case HQC1:
		return pk.pk1.Bytes()
	case HQC3:
		return pk.pk3.Bytes()
	case HQC5:
		return pk.pk5.Bytes()
	default:
		return nil
	}
}

// Encaps generates random coins and encapsulates a 32-byte shared secret.
func (pk *PublicKey) Encaps() (ct, ss []byte, err error) {
	switch pk.ps {
	case HQC1:
		var coins [HQC1CoinsSize]byte
		if _, err = rand.Read(coins[:]); err != nil {
			Zeroize(coins[:])
			return nil, nil, err
		}
		ct = make([]byte, HQC1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[HQC1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		Zeroize(coins[:])
		return ct, ss, nil
	case HQC3:
		var coins [HQC3CoinsSize]byte
		if _, err = rand.Read(coins[:]); err != nil {
			Zeroize(coins[:])
			return nil, nil, err
		}
		ct = make([]byte, HQC3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[HQC3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		Zeroize(coins[:])
		return ct, ss, nil
	case HQC5:
		var coins [HQC5CoinsSize]byte
		if _, err = rand.Read(coins[:]); err != nil {
			Zeroize(coins[:])
			return nil, nil, err
		}
		ct = make([]byte, HQC5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[HQC5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		Zeroize(coins[:])
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error) {
	switch pk.ps {
	case HQC1:
		if len(coins) != HQC1CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [HQC1CoinsSize]byte
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, HQC1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[HQC1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		Zeroize(cArr[:])
		return ct, ss, nil
	case HQC3:
		if len(coins) != HQC3CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [HQC3CoinsSize]byte
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, HQC3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[HQC3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		Zeroize(cArr[:])
		return ct, ss, nil
	case HQC5:
		if len(coins) != HQC5CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [HQC5CoinsSize]byte
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, HQC5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[HQC5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		Zeroize(cArr[:])
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// ParsePublicKey parses and strictly validates a serialized public key for ps.
func ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error) {
	switch ps {
	case HQC1:
		p, err := ParsePublicKey1(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: HQC1, pk1: p}, nil
	case HQC3:
		p, err := ParsePublicKey3(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: HQC3, pk3: p}, nil
	case HQC5:
		p, err := ParsePublicKey5(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: HQC5, pk5: p}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// ExpandedSecretKey wraps an expanded HQC-1, HQC-3, or HQC-5 secret key.
type ExpandedSecretKey struct {
	ps  ParamSet
	sk1 *ExpandedSecretKey1
	sk3 *ExpandedSecretKey3
	sk5 *ExpandedSecretKey5
}

// ParamSet returns the parameter set of sk.
func (sk *ExpandedSecretKey) ParamSet() ParamSet { return sk.ps }

// PublicKey returns the associated polymorphic PublicKey.
func (sk *ExpandedSecretKey) PublicKey() *PublicKey {
	switch sk.ps {
	case HQC1:
		return &PublicKey{ps: HQC1, pk1: sk.sk1.PublicKey()}
	case HQC3:
		return &PublicKey{ps: HQC3, pk3: sk.sk3.PublicKey()}
	case HQC5:
		return &PublicKey{ps: HQC5, pk5: sk.sk5.PublicKey()}
	default:
		return nil
	}
}

// Decaps decapsulates ct in constant time and returns a 32-byte shared secret.
func (sk *ExpandedSecretKey) Decaps(ct []byte) ([]byte, error) {
	switch sk.ps {
	case HQC1:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk1.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case HQC3:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk3.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case HQC5:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk5.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Close scrubs all secret key material in place.
func (sk *ExpandedSecretKey) Close() {
	switch sk.ps {
	case HQC1:
		if sk.sk1 != nil {
			sk.sk1.Close()
		}
	case HQC3:
		if sk.sk3 != nil {
			sk.sk3.Close()
		}
	case HQC5:
		if sk.sk5 != nil {
			sk.sk5.Close()
		}
	}
}

// ExpandSecretKey expands a 32-byte secret key seed for ps.
func ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error) {
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	var seedArr [SecretKeySeedSize]byte
	copyBytesScalar(seedArr[:], dkSeed)
	defer Zeroize(seedArr[:])

	switch ps {
	case HQC1:
		return &ExpandedSecretKey{ps: HQC1, sk1: ExpandSecretKey1(&seedArr)}, nil
	case HQC3:
		return &ExpandedSecretKey{ps: HQC3, sk3: ExpandSecretKey3(&seedArr)}, nil
	case HQC5:
		return &ExpandedSecretKey{ps: HQC5, sk5: ExpandSecretKey5(&seedArr)}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// KeyGen generates a fresh keypair for ps using crypto/rand.
func KeyGen(ps ParamSet) (pk, dkSeed []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	if _, err = rand.Read(dkSeed); err != nil {
		Zeroize(dkSeed)
		return nil, nil, err
	}
	pk = make([]byte, spec.pkBytes)
	keygenPublicOnlyCore(pk, (*[SecretKeySeedSize]byte)(dkSeed), spec)
	return pk, dkSeed, nil
}

// KeyGenDerand deterministically generates a keypair for ps from a 32-byte seed.
func KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(seed) != SecretKeySeedSize {
		return nil, nil, ErrInvalidSeedLength
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	copyBytesScalar(dkSeed, seed)
	pk = make([]byte, spec.pkBytes)
	keygenPublicOnlyCore(pk, (*[SecretKeySeedSize]byte)(dkSeed), spec)
	return pk, dkSeed, nil
}

func encapsRawDerandSpec(spec *paramSpec, pk, coins []byte) (ct, ss []byte) {
	ks := seedKeyPool.Get().(*seedKeyScratch)
	defer func() {
		clear(ks.h[:spec.w])
		clear(ks.s[:spec.w])
		clear(ks.hEK[:])
		runtime.KeepAlive(ks)
		seedKeyPool.Put(ks)
	}()

	sc := acquireKEMScratch()
	expandHInto(ks.h[:spec.w], pk[:32], spec, sc)
	clear(sc.raw1[:spec.uBytes])
	runtime.KeepAlive(sc)
	kemScratchPool.Put(sc)

	unpackPolyNInto(ks.s[:spec.w], pk[32:spec.pkBytes], spec.w, spec.topMask)
	hashH(&ks.hEK, pk[:spec.pkBytes])

	ct = make([]byte, spec.ctBytes)
	ss = make([]byte, SharedSecretSize)
	encapsParsedCore(ct, (*[SharedSecretSize]byte)(ss), ks.h[:spec.w], ks.s[:spec.w], &ks.hEK, coins[:spec.coinsBytes], spec)
	return ct, ss
}

// Encaps parses pk, generates fresh random coins, and encapsulates a 32-byte shared secret.
func Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes || (pk[spec.pkBytes-1]&spec.unusedMask) != 0 {
		return nil, nil, ErrInvalidPublicKey
	}
	var coinsBuf [HQC5CoinsSize]byte
	defer Zeroize(coinsBuf[:])
	coins := coinsBuf[:spec.coinsBytes]
	if _, err := rand.Read(coins); err != nil {
		return nil, nil, err
	}
	ct, ss = encapsRawDerandSpec(spec, pk, coins)
	return ct, ss, nil
}

// EncapsDerand parses pk and deterministically encapsulates a 32-byte shared secret under coins.
func EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes || (pk[spec.pkBytes-1]&spec.unusedMask) != 0 {
		return nil, nil, ErrInvalidPublicKey
	}
	if len(coins) != spec.coinsBytes {
		return nil, nil, ErrInvalidSeedLength
	}
	var coinsBuf [HQC5CoinsSize]byte
	copyBytesScalar(coinsBuf[:spec.coinsBytes], coins)
	defer Zeroize(coinsBuf[:spec.coinsBytes])
	ct, ss = encapsRawDerandSpec(spec, pk, coinsBuf[:spec.coinsBytes])
	return ct, ss, nil
}

// DecapsFromSeed expands dkSeed, decapsulates ct, and scrubs the expanded key.
func DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, err
	}
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	if len(ct) != spec.ctBytes {
		return nil, ErrInvalidCiphertext
	}
	var seedArr [SecretKeySeedSize]byte
	copyBytesScalar(seedArr[:], dkSeed)
	defer Zeroize(seedArr[:])

	ss = make([]byte, SharedSecretSize)
	if err = decapsFromSeedCore((*[SharedSecretSize]byte)(ss), &seedArr, ct, spec); err != nil {
		Zeroize(ss)
		return nil, err
	}
	return ss, nil
}

// SelfTest executes a deterministic Known-Answer Self-Test (CAST) on the active
// execution tier covering GF(2^8) inversion and an HQC-1 KeyGen/Encaps/Decaps
// and implicit-rejection KAT check.
func SelfTest() error {
	// 1. GF(2^8) inverse check
	if GF256Inv(0) != 0 {
		return errors.New("hqc: SelfTest GF256Inv(0) != 0")
	}
	for x := 1; x < 256; x++ {
		xb := byte(x)
		if GF256Mul(xb, GF256Inv(xb)) != 1 {
			return errors.New("hqc: SelfTest GF256Mul/GF256Inv identity failed")
		}
	}

	// 2. HQC-1 KAT #0 check (honest roundtrip + tampered u[0] implicit rejection)
	dkSeed := [32]byte{
		0x05, 0x12, 0x1f, 0x2c, 0x39, 0x46, 0x53, 0x60,
		0x6d, 0x7a, 0x87, 0x94, 0xa1, 0xae, 0xbb, 0xc8,
		0xd5, 0xe2, 0xef, 0xfc, 0x09, 0x16, 0x23, 0x30,
		0x3d, 0x4a, 0x57, 0x64, 0x71, 0x7e, 0x8b, 0x98,
	}
	coins := [32]byte{
		0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
		0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
		0x20, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97,
		0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1f,
	}
	wantSS := [32]byte{
		0x46, 0xe2, 0x9b, 0x3a, 0x6b, 0xea, 0x0f, 0x0f,
		0x11, 0x2f, 0x39, 0xb3, 0x6d, 0xa9, 0xdf, 0xc7,
		0xf7, 0x70, 0xbb, 0xe5, 0x19, 0x02, 0xbc, 0x35,
		0xf6, 0x1b, 0x28, 0x18, 0xfc, 0x58, 0x02, 0xca,
	}
	wantRejU0 := [32]byte{
		0xa5, 0x4d, 0xef, 0x68, 0xe6, 0x9a, 0x57, 0x47,
		0x6b, 0x65, 0x9d, 0x73, 0x8f, 0x99, 0x04, 0xeb,
		0xbf, 0xa3, 0x88, 0x6f, 0x7c, 0x00, 0x9e, 0xd9,
		0x2b, 0x3a, 0x37, 0x68, 0xcf, 0xbd, 0x64, 0xda,
	}
	defer func() {
		Zeroize(dkSeed[:])
		Zeroize(coins[:])
	}()

	sk := ExpandSecretKey1(&dkSeed)
	defer sk.Close()
	pk := sk.PublicKey()
	var ct [HQC1CiphertextSize]byte
	var ssEnc, ssDec, ssRej [SharedSecretSize]byte
	defer func() {
		Zeroize(ssEnc[:])
		Zeroize(ssDec[:])
		Zeroize(ssRej[:])
	}()
	pk.EncapsDerandInto(&ct, &ssEnc, &coins)
	if ssEnc != wantSS {
		return errors.New("hqc: SelfTest HQC-1 EncapsDerand KAT mismatch")
	}
	if err := sk.DecapsInto(&ssDec, ct[:]); err != nil || ssDec != wantSS {
		return errors.New("hqc: SelfTest HQC-1 Decaps KAT mismatch")
	}
	ct[0] ^= 0x01
	if err := sk.DecapsInto(&ssRej, ct[:]); err != nil || ssRej != wantRejU0 {
		return errors.New("hqc: SelfTest HQC-1 implicit rejection KAT mismatch")
	}

	return nil
}
