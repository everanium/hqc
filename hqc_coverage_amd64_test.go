//go:build amd64 && !purego

package hqc

import "testing"

func TestAMD64InternalHelpersCoverage(t *testing.T) {
	defer func() { _ = SetTier("auto") }()

	var l48 [48]uint64
	var o32 [32]uint64
	l48[0], l48[24] = 1, 1
	recon8To16(&o32, &l48)

	var s8 [8]uint64
	var d12 [12]uint64
	s8[0], s8[4] = 3, 5
	expand8To4(&d12, &s8)

	var l24 [24]uint64
	var o16 [16]uint64
	recon4To8(&o16, &l24)

	var l12 [12]uint64
	var o8 [8]uint64
	recon2To4(&o8, &l12)

	var dst288 [288]uint64
	var src300 [300]uint64
	src300[0] = 7
	loadPadded288(&dst288, src300[:], 0, 300)
	loadPadded288(&dst288, src300[:], 300, 300)

	var dst320 [320]uint64
	var src330 [330]uint64
	loadPadded320(&dst320, src330[:], 330, 330)

	var out4 [4]uint64
	var prod8 [8]uint64
	prod8[0], prod8[4] = 0xAA, 0x55
	reduceCyclicFast(out4[:], prod8[:], 4, 256)
	if out4[0] != 0xFF {
		t.Fatalf("reduceCyclicFast r==0 got %x, want 0xff", out4[0])
	}

	dispatchScatterSupportCT(nil, nil, nil, nil)
	dispatchScatterSupportCT(out4[:], nil, nil, nil)

	var polyOut, polyA, polyB [32]uint64
	polyA[0], polyB[0] = 3, 5
	dispatchPolyMulMod(polyOut[:], polyA[:], polyB[:], 32, 2000)

	var rx [4]byte
	var vw [8]uint64
	dispatchFHT128Decode(rx[:], vw[:], 0, 0)
	for _, tierName := range []string{"pclmul", "avx2", "avx512"} {
		if err := SetTier(tierName); err == nil {
			var rx64 [1]byte
			var vw128 [128]uint64
			dispatchFHT128Decode(rx64[:], vw128[:], 1, 64)
			_ = SetTier("auto")
		}
	}

	dispatchRSEncode(nil, nil, 0, 0, 0, nil)
	var cwCustom [20]byte
	var msgCustom [10]byte
	dispatchRSEncode(cwCustom[:], msgCustom[:], 20, 10, 5, rsGen15[:10])
	dispatchRSDecodeCT(nil, nil, 0, 0, 0)

	var cw [46]byte
	var msg [16]byte
	for i := range msg {
		msg[i] = byte(i + 1)
	}
	rsEncodePureGo(cw[:], msg[:], 46, 16, 15, rsGen15[:])
	cw[3] ^= 0x5A
	var dec [16]byte
	if hasAVX2 {
		ok := rsDecodeCTVectorBM(dec[:], cw[:], 46, 16, 15, true)
		if ok != 1 || dec != msg {
			t.Fatalf("rsDecodeCTVectorBM(useAVX2=true) failed: ok=%d", ok)
		}
	}
	if hasPCLMUL {
		ok := rsDecodeCTVectorBM(dec[:], cw[:], 46, 16, 15, false)
		if ok != 1 || dec != msg {
			t.Fatalf("rsDecodeCTVectorBM(useAVX2=false) failed: ok=%d", ok)
		}
	}
}
